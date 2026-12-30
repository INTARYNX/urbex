//! HTTP Event Collector: Splunk's collector, on its own port, with the tokens of
//! `inputs.conf`.

use crate::accuses::{Accuses, Cle};
use anyhow::{Context, Result as Resultat};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use urbex_core::config::{ConfTree, HecConfig, JetonHec, ServerSettings};
use urbex_core::event::FieldValue;
use urbex_core::index::IndexStore;
use urbex_core::ingest::{EventMeta, IngestPipeline, RawLine};
use urbex_core::time::now_millis;

/// Maximum size of a sending, Splunk's (`max_content_length`).
const TAILLE_MAX: usize = 838_860_800;

pub struct Collecte {
    pub store: Arc<IndexStore>,
    pub pipeline: Arc<IngestPipeline>,
    pub jetons: RwLock<Vec<JetonHec>>,
    pub accuses: Arc<Accuses>,
}

/// The collector and its port, which follow `inputs.conf` without restarting.
pub struct Service {
    hote: String,
    etc: PathBuf,
    /// For the certificate: the collector takes that of the server.
    settings: ServerSettings,
    collecte: Arc<Collecte>,
    ecoute: tokio::sync::Mutex<Option<Ecoute>>,
    ouverte: AtomicBool,
}

struct Ecoute {
    port: u16,
    tls: bool,
    poignee: axum_server::Handle<SocketAddr>,
}

impl Service {
    pub fn new(hote: String, etc: PathBuf, settings: ServerSettings, c: Collecte) -> Service {
        Service {
            hote,
            etc,
            settings: ServerSettings {
                tls: true,
                ..settings
            },
            collecte: Arc::new(c),
            ecoute: Default::default(),
            ouverte: AtomicBool::new(false),
        }
    }

    pub fn ouverte(&self) -> bool {
        self.ouverte.load(Ordering::SeqCst)
    }

    fn prendre(&self, port: u16) -> Resultat<TcpListener> {
        let adresse = format!("{}:{port}", self.hote);
        let a = adresse.to_socket_addrs()?.next();
        let a = a.with_context(|| format!("adresse d'ecoute invalide : {adresse}"))?;
        TcpListener::bind(a).with_context(|| format!("ecoute sur {adresse}"))
    }

    /// Refuses a port another program occupies.
    pub fn libre(&self, port: u16) -> Resultat<()> {
        let sien = self.ecoute.try_lock();
        let sien = sien.is_ok_and(|e| e.as_ref().is_some_and(|e| e.port == port));
        match sien {
            true => Ok(()),
            false => self.prendre(port).map(drop),
        }
    }

    /// Rereads the tokens, and opens, closes or moves the port if it changed.
    pub async fn appliquer(&self) -> Resultat<()> {
        let mut ecoute = self.ecoute.lock().await;
        let conf = ConfTree::load_etc(&self.etc)?.merged("inputs.conf");
        let conf = HecConfig::lire(&conf);
        let voulue = conf.as_ref().map(|c| (c.port, c.tls));
        *self.collecte.jetons.write().unwrap() = conf.map(|c| c.jetons).unwrap_or_default();
        if ecoute.as_ref().map(|e| (e.port, e.tls)) == voulue {
            return Ok(());
        }
        if let Some(e) = ecoute.take() {
            self.ouverte.store(false, Ordering::SeqCst);
            e.poignee.graceful_shutdown(Some(Duration::from_secs(5)));
            tracing::info!("collecte HTTP fermee sur le port {}", e.port);
        }
        let Some((port, tls)) = voulue else {
            return Ok(());
        };
        // The previous listener finishes freeing the port.
        let mut essais = 20;
        let prise = loop {
            match self.prendre(port) {
                Err(_) if essais > 0 => essais -= 1,
                r => break r?,
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let poignee = axum_server::Handle::new();
        let routes = router(self.collecte.clone());
        let service = routes.into_make_service_with_connect_info::<SocketAddr>();
        let h = poignee.clone();
        if tls {
            self.settings.preparer_certificat(&self.etc)?;
            let pem = &self.settings.certificat;
            // `serverCert` joins the certificate, its key and its intermediates.
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(pem, pem)
                .await
                .with_context(|| format!("serverCert illisible ({})", pem.display()))?;
            let s = axum_server::from_tcp_rustls(prise, tls)?.handle(h);
            tokio::spawn(async move { finie(s.serve(service).await) });
        } else {
            let s = axum_server::from_tcp(prise)?.handle(h);
            tokio::spawn(async move { finie(s.serve(service).await) });
        }
        let schema = if tls { "https" } else { "http" };
        tracing::info!("collecte HTTP sur {schema}://{}:{port}", self.hote);
        *ecoute = Some(Ecoute { port, tls, poignee });
        self.ouverte.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Closes the port, then waits for everything received to be written.
    pub async fn arreter(&self) {
        if let Some(e) = self.ecoute.lock().await.take() {
            e.poignee.shutdown();
        }
        if let Err(e) = self.collecte.pipeline.enregistrer().await {
            tracing::error!("collecte HTTP : {e:#}");
        }
    }
}

fn finie(r: std::io::Result<()>) {
    if let Err(e) = r {
        tracing::error!("collecte HTTP arretee : {e}");
    }
}

pub fn router(c: Arc<Collecte>) -> Router {
    Router::new()
        .route("/services/collector", post(evenements))
        .route("/services/collector/event", post(evenements))
        .route("/services/collector/event/1.0", post(evenements))
        .route("/services/collector/raw", post(brut))
        .route("/services/collector/raw/1.0", post(brut))
        .route("/services/collector/health", get(sante))
        .route("/services/collector/health/1.0", get(sante))
        .route("/services/collector/ack", post(accuse))
        .layer(DefaultBodyLimit::max(TAILLE_MAX))
        .with_state(c)
}

fn reponse(status: StatusCode, code: u32, texte: &str) -> Response {
    (status, Json(json!({ "text": texte, "code": code }))).into_response()
}

fn refus(code: u32, texte: &str, evenement: usize) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "text": texte, "code": code, "invalid-event-number": evenement })),
    )
        .into_response()
}

fn succes() -> Response {
    reponse(StatusCode::OK, 0, "Success")
}

impl Collecte {
    /// Token of the `Splunk <token>` header, or password of a `Basic`.
    fn jeton(&self, h: &HeaderMap) -> Result<JetonHec, Response> {
        let Some(v) = h.get("authorization").and_then(|v| v.to_str().ok()) else {
            return Err(reponse(StatusCode::UNAUTHORIZED, 2, "Token is required"));
        };
        let recu = match v.trim().strip_prefix("Splunk ") {
            Some(j) => j.trim().to_string(),
            None => match crate::api::basic(h) {
                Some((_, j)) => j,
                None => {
                    return Err(reponse(
                        StatusCode::UNAUTHORIZED,
                        3,
                        "Invalid authorization",
                    ))
                }
            },
        };
        let jetons = self.jetons.read().unwrap();
        jetons
            .iter()
            .find(|j| j.token.eq_ignore_ascii_case(&recu))
            .cloned()
            .ok_or_else(|| reponse(StatusCode::FORBIDDEN, 4, "Invalid token"))
    }

    /// Indexes where this token may write, noted once per sending.
    fn permis(&self, j: &JetonHec) -> HashSet<String> {
        let mut l: HashSet<String> = self.store.index_names().into_iter().collect();
        l.retain(|i| j.indexes.is_empty() || j.indexes.contains(i));
        l
    }

    /// Completes the metadata with that of the token. `None`: index refused.
    fn meta(
        &self,
        permis: &HashSet<String>,
        j: &JetonHec,
        h: &HeaderMap,
        lu: impl Fn(&str) -> Option<String>,
    ) -> Option<EventMeta> {
        let ou = |champ: &str, du_jeton: &str, defaut: String| {
            lu(champ)
                .filter(|v| !v.is_empty())
                .or_else(|| (!du_jeton.is_empty()).then(|| du_jeton.to_string()))
                .unwrap_or(defaut)
        };
        let hote = h.get("host").and_then(|v| v.to_str().ok());
        let index = ou("index", &j.index, "main".into());
        permis.contains(&index).then(|| EventMeta {
            index,
            host: ou("host", &j.host, hote.unwrap_or("localhost").to_string()),
            source: ou("source", &j.source, format!("http:{}", j.nom)),
            sourcetype: ou("sourcetype", &j.sourcetype, "httpevent".into()),
        })
    }

    /// Channel of a token with acknowledgements: the `X-Splunk-Request-Channel` header,
    /// or the `channel` parameter. `None` if the token does not want any.
    fn canal(
        &self,
        j: &JetonHec,
        h: &HeaderMap,
        params: &HashMap<String, String>,
    ) -> Result<Option<Cle>, Response> {
        if !j.accuses {
            return Ok(None);
        }
        let entete = h.get("x-splunk-request-channel");
        let canal = match entete {
            Some(v) => v.to_str().unwrap_or("?").to_string(),
            None => params.get("channel").cloned().unwrap_or_default(),
        };
        if canal.is_empty() {
            return Err(reponse(
                StatusCode::BAD_REQUEST,
                10,
                "Data channel is missing",
            ));
        }
        if !est_un_guid(&canal) {
            return Err(reponse(StatusCode::BAD_REQUEST, 11, "Invalid data channel"));
        }
        Ok(Some((j.token.clone(), canal.to_lowercase())))
    }

    async fn soumettre(&self, lignes: Vec<RawLine>, canal: Option<Cle>) -> Response {
        let occupe = || reponse(StatusCode::SERVICE_UNAVAILABLE, 9, "Server is busy");
        let mut accuse = None;
        if let Some(cle) = canal {
            let Some((numero, temoin)) = self.accuses.ouvrir(&cle) else {
                return occupe();
            };
            accuse = Some((numero, temoin));
        }
        if self.pipeline.soumettre(lignes).await.is_err() {
            return occupe();
        }
        if let Some((_, temoin)) = accuse {
            if self.pipeline.temoin(temoin).await.is_err() {
                return occupe();
            }
        }
        match accuse {
            Some((n, _)) => {
                Json(json!({ "text": "Success", "code": 0, "ackId": n })).into_response()
            }
            None => succes(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Evenement {
    time: Option<Value>,
    host: Option<String>,
    source: Option<String>,
    sourcetype: Option<String>,
    index: Option<String>,
    /// Text or object: the JSON of an object is kept as it is.
    event: Option<Box<RawValue>>,
    fields: Option<BTreeMap<String, Value>>,
}

/// A channel is a GUID: 8-4-4-4-12 hexadecimal digits.
fn est_un_guid(v: &str) -> bool {
    let groupes: Vec<&str> = v.split('-').collect();
    groupes.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groupes.concat().chars().all(|c| c.is_ascii_hexdigit())
}

/// Instant in seconds, number or text; in milliseconds if it is too large for
/// seconds.
fn instant(v: &Value) -> Option<i64> {
    let t = v.as_f64().or_else(|| v.as_str()?.trim().parse().ok())?;
    Some(if t.abs() > 1e12 { t } else { t * 1000.0 }.round() as i64)
}

/// `/services/collector/event`: JSON objects one after the other. Everything is read
/// before indexing: a refused sending is not half taken.
async fn evenements(
    State(c): State<Arc<Collecte>>,
    Query(params): Query<HashMap<String, String>>,
    h: HeaderMap,
    corps: Bytes,
) -> Response {
    let jeton = match c.jeton(&h) {
        Ok(j) => j,
        Err(r) => return r,
    };
    let canal = match c.canal(&jeton, &h, &params) {
        Ok(canal) => canal,
        Err(r) => return r,
    };
    let texte = String::from_utf8_lossy(&corps);
    if texte.trim().is_empty() {
        return reponse(StatusCode::BAD_REQUEST, 5, "No data");
    }
    let permis = c.permis(&jeton);
    let mut lignes = Vec::new();
    let lus = serde_json::Deserializer::from_str(&texte).into_iter::<Evenement>();
    for (i, e) in lus.enumerate() {
        let Ok(e) = e else {
            return refus(6, "Invalid data format", i);
        };
        let Some(event) = &e.event else {
            return refus(12, "Event field is required", i);
        };
        let brut =
            serde_json::from_str::<String>(event.get()).unwrap_or_else(|_| event.get().to_string());
        if brut.trim().is_empty() {
            return refus(13, "Event field cannot be blank", i);
        }
        let meta = c.meta(&permis, &jeton, &h, |champ| match champ {
            "index" => e.index.clone(),
            "host" => e.host.clone(),
            "source" => e.source.clone(),
            _ => e.sourcetype.clone(),
        });
        let Some(meta) = meta else {
            return refus(7, "Incorrect index", i + 1);
        };
        let champs = e.fields.unwrap_or_default();
        if champs.values().any(Value::is_object) {
            return refus(15, "Error in handling indexed fields", i);
        }
        lignes.push(RawLine {
            fields: champs
                .iter()
                .map(|(k, v)| (k.clone(), FieldValue::from_json(v)))
                .collect(),
            entier: true,
            time: Some(e.time.as_ref().and_then(instant).unwrap_or_else(now_millis)),
            ..RawLine::new(brut, meta)
        });
    }
    c.soumettre(lignes, canal).await
}

/// `/services/collector/raw`: the text follows the `props.conf` rules.
async fn brut(
    State(c): State<Arc<Collecte>>,
    Query(params): Query<HashMap<String, String>>,
    h: HeaderMap,
    corps: Bytes,
) -> Response {
    let jeton = match c.jeton(&h) {
        Ok(j) => j,
        Err(r) => return r,
    };
    let canal = match c.canal(&jeton, &h, &params) {
        Ok(canal) => canal,
        Err(r) => return r,
    };
    let texte = String::from_utf8_lossy(&corps);
    if texte.trim().is_empty() {
        return reponse(StatusCode::BAD_REQUEST, 5, "No data");
    }
    let Some(meta) = c.meta(&c.permis(&jeton), &jeton, &h, |champ| {
        params.get(champ).cloned()
    }) else {
        return refus(7, "Incorrect index", 1);
    };
    c.soumettre(vec![RawLine::new(texte, meta)], canal).await
}

async fn sante() -> Response {
    reponse(StatusCode::OK, 17, "HEC is healthy")
}

#[derive(Deserialize)]
struct Demande {
    acks: Vec<u64>,
}

/// `/services/collector/ack`: which sendings of the channel are on disk.
async fn accuse(
    State(c): State<Arc<Collecte>>,
    Query(params): Query<HashMap<String, String>>,
    h: HeaderMap,
    corps: Bytes,
) -> Response {
    let jeton = match c.jeton(&h) {
        Ok(j) => j,
        Err(r) => return r,
    };
    let cle = match c.canal(&jeton, &h, &params) {
        Ok(Some(cle)) => cle,
        Ok(None) => return reponse(StatusCode::BAD_REQUEST, 14, "ACK is disabled"),
        Err(r) => return r,
    };
    if corps.trim_ascii().is_empty() {
        return reponse(StatusCode::BAD_REQUEST, 5, "No data");
    }
    let demande = match serde_json::from_slice::<Demande>(&corps) {
        Ok(d) if !d.acks.is_empty() => d,
        _ => return reponse(StatusCode::BAD_REQUEST, 6, "Invalid data format"),
    };
    let accuses = c.accuses.clone();
    // The response waits for the disk.
    let etats = tokio::task::spawn_blocking(move || accuses.interroger(&cle, &demande.acks)).await;
    match etats {
        Ok(acks) => Json(json!({ "acks": acks })).into_response(),
        Err(_) => reponse(
            StatusCode::INTERNAL_SERVER_ERROR,
            8,
            "Internal server error",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l_instant_accepte_secondes_et_millisecondes() {
        assert_eq!(instant(&json!(1_700_000_000.25)), Some(1_700_000_000_250));
        assert_eq!(instant(&json!("1700000000")), Some(1_700_000_000_000));
        assert_eq!(
            instant(&json!(1_700_000_000_250_i64)),
            Some(1_700_000_000_250)
        );
        assert_eq!(instant(&json!("hier")), None);
    }

    #[test]
    fn un_canal_est_un_guid() {
        assert!(est_un_guid("FE0ECFAD-13D5-401B-847D-77833BD77131"));
        for faux in [
            "",
            "x",
            "fe0ecfad13d5401b847d77833bd77131",
            "ge0ecfad-13d5-401b-847d-77833bd77131",
        ] {
            assert!(!est_un_guid(faux), "{faux}");
        }
    }
}

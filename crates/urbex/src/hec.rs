//! HTTP Event Collector : la collecte de Splunk, sur son propre port, avec
//! les jetons de `inputs.conf`.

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
use std::sync::Arc;
use urbex_core::config::JetonHec;
use urbex_core::event::FieldValue;
use urbex_core::index::IndexStore;
use urbex_core::ingest::{EventMeta, IngestPipeline, RawLine};
use urbex_core::time::now_millis;

/// Taille maximale d'un envoi, celle de Splunk (`max_content_length`).
const TAILLE_MAX: usize = 838_860_800;

pub struct Collecte {
    pub store: Arc<IndexStore>,
    pub pipeline: Arc<IngestPipeline>,
    pub jetons: Vec<JetonHec>,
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
    /// Jeton de l'en-tete `Splunk <jeton>`, ou mot de passe d'un `Basic`.
    fn jeton(&self, h: &HeaderMap) -> Result<&JetonHec, Response> {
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
        self.jetons
            .iter()
            .find(|j| j.token.eq_ignore_ascii_case(&recu))
            .ok_or_else(|| reponse(StatusCode::FORBIDDEN, 4, "Invalid token"))
    }

    /// Index ou ce jeton peut ecrire, releves une fois par envoi.
    fn permis(&self, j: &JetonHec) -> HashSet<String> {
        let mut l: HashSet<String> = self.store.index_names().into_iter().collect();
        l.retain(|i| j.indexes.is_empty() || j.indexes.contains(i));
        l
    }

    /// Complete les metadonnees par celles du jeton. `None` : index refuse.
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

    async fn soumettre(&self, lignes: Vec<RawLine>) -> Response {
        for l in lignes {
            if self.pipeline.submit(l).await.is_err() {
                return reponse(StatusCode::SERVICE_UNAVAILABLE, 9, "Server is busy");
            }
        }
        succes()
    }
}

#[derive(Debug, Deserialize)]
struct Evenement {
    time: Option<Value>,
    host: Option<String>,
    source: Option<String>,
    sourcetype: Option<String>,
    index: Option<String>,
    /// Texte ou objet : le JSON d'un objet est conserve tel quel.
    event: Option<Box<RawValue>>,
    fields: Option<BTreeMap<String, Value>>,
}

/// Instant en secondes, nombre ou texte ; en millisecondes s'il est trop
/// grand pour des secondes.
fn instant(v: &Value) -> Option<i64> {
    let t = v.as_f64().or_else(|| v.as_str()?.trim().parse().ok())?;
    Some(if t.abs() > 1e12 { t } else { t * 1000.0 }.round() as i64)
}

/// `/services/collector/event` : des objets JSON a la suite. Tout est lu
/// avant d'indexer : un envoi refuse n'est pas a moitie pris.
async fn evenements(State(c): State<Arc<Collecte>>, h: HeaderMap, corps: Bytes) -> Response {
    let jeton = match c.jeton(&h) {
        Ok(j) => j,
        Err(r) => return r,
    };
    let texte = String::from_utf8_lossy(&corps);
    if texte.trim().is_empty() {
        return reponse(StatusCode::BAD_REQUEST, 5, "No data");
    }
    let permis = c.permis(jeton);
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
        let meta = c.meta(&permis, jeton, &h, |champ| match champ {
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
    c.soumettre(lignes).await
}

/// `/services/collector/raw` : le texte suit les regles de `props.conf`.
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
    let texte = String::from_utf8_lossy(&corps);
    if texte.trim().is_empty() {
        return reponse(StatusCode::BAD_REQUEST, 5, "No data");
    }
    let Some(meta) = c.meta(&c.permis(jeton), jeton, &h, |champ| {
        params.get(champ).cloned()
    }) else {
        return refus(7, "Incorrect index", 1);
    };
    c.soumettre(vec![RawLine::new(texte, meta)]).await
}

async fn sante() -> Response {
    reponse(StatusCode::OK, 17, "HEC is healthy")
}

/// Les accuses de reception (`useACK`) ne sont pas proposes.
async fn accuse(State(c): State<Arc<Collecte>>, h: HeaderMap) -> Response {
    match c.jeton(&h) {
        Ok(_) => reponse(StatusCode::BAD_REQUEST, 14, "ACK is disabled"),
        Err(r) => r,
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
}

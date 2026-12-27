//! Roles distribues : le search head interroge les indexeurs, le manager
//! coordonne les pairs, un pair indexe et copie ses buckets.

use crate::api::AppState;
use crate::rest::{Appel, Entree, Reponse};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use urbex_core::auth::Identity;
use urbex_core::backend::{Backend, SearchRequest};
use urbex_core::cluster::{pack_dir, Battement, ClusterConfig, Mode, Registre, Reseau};
use urbex_core::config::ServerSettings;
use urbex_core::context::SplContext;
use urbex_core::event::Event;
use urbex_core::index::IndexStore;
use urbex_core::time::now_millis;

/// Ce qu'un noeud sait des autres.
pub struct Noeud {
    pub guid: String,
    pub nom: String,
    pub cluster: ClusterConfig,
    pub registre: Registre,
    reseau: Reseau,
    /// Adresse annoncee au manager.
    uri: String,
    /// `distsearch.conf`
    pairs_recherche: Vec<String>,
    /// Derniere liste de pairs rendue par le manager.
    connus: Mutex<Vec<String>>,
    /// Derniere issue de chaque indexeur interroge.
    etats: Mutex<BTreeMap<String, bool>>,
}

impl Noeud {
    pub fn new(s: &ServerSettings, guid: String) -> anyhow::Result<Noeud> {
        let autorite = match &s.autorite {
            Some(p) => Some(std::fs::read(p)?),
            None => None,
        };
        let schema = if s.tls.is_some() { "https" } else { "http" };
        let adresse = s.cluster.adresse.clone().unwrap_or_else(|| {
            // Une ecoute sur toutes les adresses n'en designe aucune : le
            // manager completera par celle d'ou vient l'appel.
            s.bind.replace("0.0.0.0:", ":").replace("[::]:", ":")
        });
        if !s.pairs_recherche.is_empty() && s.cluster.secret.is_none() {
            tracing::warn!("distsearch.conf : sans pass4SymmKey, les indexeurs refuseront");
        }
        Ok(Noeud {
            guid,
            nom: s.nom.clone(),
            registre: Registre::default(),
            reseau: Reseau {
                secret: s.cluster.secret.clone(),
                autorite,
            },
            uri: format!("{schema}://{adresse}"),
            pairs_recherche: s.pairs_recherche.clone(),
            connus: Mutex::default(),
            etats: Mutex::default(),
            cluster: s.cluster.clone(),
        })
    }

    /// Indexeurs a interroger, et le message d'un manager injoignable.
    fn indexeurs(&self) -> (BTreeSet<String>, Option<String>) {
        let mut uris: BTreeSet<String> = self.pairs_recherche.iter().cloned().collect();
        let mut avis = None;
        match self.cluster.mode {
            Mode::Manager => {
                let actifs = self.registre.actifs(&self.cluster, now_millis());
                uris.extend(actifs.into_values().map(|p| p.uri));
            }
            Mode::SearchHead => {
                let manager = &self.cluster.manager_uri;
                let mut connus = self.connus.lock().unwrap();
                match self.reseau.pairs(manager) {
                    Ok(l) => *connus = l,
                    // Les pairs repondent encore sans leur manager.
                    Err(e) => {
                        tracing::warn!("manager {manager} injoignable : {e:#}");
                        avis = Some(format!(
                            "Unable to reach the cluster manager {manager}: search results might be incomplete."
                        ));
                    }
                }
                uris.extend(connus.iter().cloned());
            }
            Mode::Peer | Mode::Disabled => {}
        }
        (uris, avis)
    }

    /// Vrai si l'appel porte le secret du cluster.
    fn reconnait(&self, en_tetes: &HeaderMap) -> bool {
        let Some(secret) = &self.cluster.secret else {
            return false;
        };
        let recu = en_tetes
            .get("authorization")
            .and_then(|v| v.to_str().ok()?.strip_prefix("Splunk "))
            .unwrap_or_default();
        // Comparaison en temps constant.
        recu.len() == secret.len()
            && recu
                .bytes()
                .zip(secret.bytes())
                .fold(0, |d, (a, b)| d | (a ^ b))
                == 0
    }
}

/// Les index vus par une recherche : ceux du noeud et ceux des indexeurs,
/// dans la limite des droits du compte.
pub struct Grappe {
    pub store: Arc<IndexStore>,
    pub noeud: Arc<Noeud>,
    /// Sans compte, aucune restriction : recherches du systeme.
    pub id: Option<Identity>,
    pub avis: Mutex<Vec<String>>,
}

impl Grappe {
    pub fn new(store: Arc<IndexStore>, noeud: Arc<Noeud>, id: Option<Identity>) -> Grappe {
        Grappe {
            store,
            noeud,
            id,
            avis: Mutex::default(),
        }
    }
}

impl Backend for Grappe {
    fn context(&self) -> Option<Arc<SplContext>> {
        self.store.context()
    }

    fn index_defaut(&self) -> Vec<String> {
        // Un role sans index par defaut ne cherche rien sans `index=`.
        self.id.as_ref().map_or_else(Vec::new, |id| {
            if id.index_defaut.is_empty() {
                vec![String::new()]
            } else {
                id.index_defaut.iter().cloned().collect()
            }
        })
    }

    fn collect(&self, index: &str, events: &[Event]) -> anyhow::Result<()> {
        self.store.collect(index, events)
    }

    fn search(&self, req: &SearchRequest) -> anyhow::Result<Vec<Event>> {
        let mut req = req.clone();
        if let Some(id) = &self.id {
            if id.index_permis.is_empty() {
                return Ok(Vec::new());
            }
            req.permis = id.index_permis.iter().cloned().collect();
        }
        let (uris, avis) = self.noeud.indexeurs();
        self.avis.lock().unwrap().extend(avis);
        let mut events = self.store.search(&req)?;
        if uris.is_empty() {
            return Ok(events);
        }
        let recus = std::thread::scope(|s| {
            let fils: Vec<_> = uris
                .iter()
                .map(|uri| (uri, s.spawn(|| self.noeud.reseau.chercher(uri, &req))))
                .collect();
            fils.into_iter()
                .map(|(uri, f)| (uri, f.join()))
                .collect::<Vec<_>>()
        });
        for (uri, recu) in recus {
            let recu = recu.unwrap_or_else(|_| Err(anyhow::anyhow!("recherche interrompue")));
            let mut etats = self.noeud.etats.lock().unwrap();
            etats.insert(uri.clone(), recu.is_ok());
            match recu {
                Ok(mut l) => events.append(&mut l),
                Err(e) => {
                    tracing::warn!("indexeur {uri} : {e:#}");
                    self.avis.lock().unwrap().push(format!(
                        "Unable to distribute to peer {uri}: search results might be incomplete."
                    ));
                }
            }
        }
        events.sort_by_key(|e| std::cmp::Reverse(e.time));
        events.truncate(req.limit.max(1));
        Ok(events)
    }
}

// --------------------------------------------------------------- routes

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/streams/search", post(chercher))
        .route(
            "/services/cluster/manager/peers",
            get(lister_pairs).post(battre),
        )
        .route("/services/cluster/manager/generation", post(generation))
        .route(
            "/services/cluster/peer/buckets/{index}/{bucket}",
            post(recevoir).layer(DefaultBodyLimit::disable()),
        )
        .route("/services/search/distributed/peers", get(lister_indexeurs))
}

fn refuse() -> Response {
    crate::rest::erreur(
        StatusCode::UNAUTHORIZED,
        "Unauthorized",
        &Default::default(),
    )
}

fn echec(code: StatusCode, e: impl std::fmt::Display) -> Response {
    crate::rest::erreur(code, &e.to_string(), &Default::default())
}

/// Un indexeur rend ses evenements au search head.
async fn chercher(State(app): App, h: HeaderMap, Json(req): Json<SearchRequest>) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let store = app.store.clone();
    let events = tokio::task::spawn_blocking(move || store.search(&req))
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(events).into_response())
}

fn manager(app: &AppState, h: &HeaderMap) -> Result<(), Response> {
    if !app.noeud.reconnait(h) {
        return Err(refuse());
    }
    if app.noeud.cluster.mode != Mode::Manager {
        return Err(echec(StatusCode::SERVICE_UNAVAILABLE, PAS_MANAGER));
    }
    Ok(())
}

const PAS_MANAGER: &str = "Cluster manager is not enabled on this node.";

async fn battre(
    State(app): App,
    ConnectInfo(de): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(mut b): Json<Battement>,
) -> Reponse {
    manager(&app, &h)?;
    if b.uri.contains("://:") {
        let ip = match de.ip() {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        b.uri = b.uri.replacen("://:", &format!("://{ip}:"), 1);
    }
    let consignes = app
        .noeud
        .registre
        .battre(&app.noeud.cluster, b, now_millis());
    Ok(Json(consignes).into_response())
}

async fn generation(State(app): App, h: HeaderMap) -> Reponse {
    manager(&app, &h)?;
    let actifs = app.noeud.registre.actifs(&app.noeud.cluster, now_millis());
    let uris: Vec<String> = actifs.into_values().map(|p| p.uri).collect();
    Ok(Json(uris).into_response())
}

async fn recevoir(
    State(app): App,
    AxPath((index, bucket)): AxPath<(String, String)>,
    h: HeaderMap,
    archive: Bytes,
) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let store = app.store.clone();
    tokio::task::spawn_blocking(move || store.receive_bucket(&index, &bucket, &archive))
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map_err(|e| echec(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(json!({ "messages": [] })).into_response())
}

async fn lister_pairs(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "list_indexer_cluster")?;
    let n = &app.noeud;
    if n.cluster.mode != Mode::Manager {
        return Err(a.erreur(StatusCode::SERVICE_UNAVAILABLE, PAS_MANAGER));
    }
    let actifs = n.registre.actifs(&n.cluster, now_millis());
    let entrees = n.registre.tous().into_iter().map(|(guid, p)| {
        let present = actifs.contains_key(&guid);
        let adresse = p.uri.split("://").last().unwrap_or_default().to_string();
        Entree::systeme(
            guid,
            json!({
                "label": p.nom,
                "host_port_pair": adresse,
                "register_search_address": adresse,
                "status": if present { "Up" } else { "Down" },
                "is_searchable": present,
                "bucket_count": p.buckets.len(),
                "last_heartbeat": p.vu_ms / 1000,
            }),
        )
    });
    Ok(a.liste("/services/cluster/manager/peers", entrees.collect()))
}

async fn lister_indexeurs(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "edit_search_server")?;
    let noeud = app.noeud.clone();
    let uris = tokio::task::spawn_blocking(move || noeud.indexeurs().0)
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let etats = app.noeud.etats.lock().unwrap().clone();
    let entrees = uris.into_iter().map(|uri| {
        let adresse = uri.split("://").last().unwrap_or_default().to_string();
        let status = match etats.get(&uri) {
            Some(false) => "Down",
            Some(true) => "Up",
            None => "Initial",
        };
        Entree::systeme(
            adresse.clone(),
            json!({ "peerName": adresse, "status": status, "disabled": false }),
        )
    });
    Ok(a.liste("/services/search/distributed/peers", entrees.collect()))
}

// ----------------------------------------------------------------- pair

/// Tache d'un pair : annonce ses buckets, applique les consignes du manager.
pub fn suivre_manager(store: Arc<IndexStore>, noeud: Arc<Noeud>) {
    let manager = noeud.cluster.manager_uri.clone();
    let mut joignable = true;
    loop {
        let b = Battement {
            guid: noeud.guid.clone(),
            nom: noeud.nom.clone(),
            uri: noeud.uri.clone(),
            buckets: store.bucket_ids(),
        };
        match noeud.reseau.battre(&manager, &b) {
            Ok(c) => {
                if !joignable {
                    tracing::info!("manager {manager} de nouveau joignable");
                }
                joignable = true;
                store.set_secondaires(c.secondaires);
                for copie in c.copies {
                    copier(&store, &noeud, &copie.bucket, &copie.vers);
                }
            }
            Err(e) => {
                if joignable {
                    tracing::warn!("manager {manager} injoignable : {e:#}");
                }
                joignable = false;
            }
        }
        std::thread::sleep(Duration::from_secs(noeud.cluster.heartbeat_period));
    }
}

/// Copie un bucket. Un echec est rattrape : le manager redemandera la copie.
fn copier(store: &IndexStore, noeud: &Noeud, cle: &(String, String), vers: &[String]) {
    let buckets = store.immutable_buckets();
    let Some((_, _, chemin)) = buckets.iter().find(|b| b.0 == cle.0 && b.1 == cle.1) else {
        return;
    };
    let archive = match pack_dir(chemin) {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!("lecture du bucket {}/{} : {e:#}", cle.0, cle.1);
            return;
        }
    };
    for uri in vers {
        match noeud.reseau.envoyer(uri, cle, &archive) {
            Ok(()) => tracing::info!("bucket {}/{} copie vers {uri}", cle.0, cle.1),
            Err(e) => tracing::warn!("copie de {}/{} : {e:#}", cle.0, cle.1),
        }
    }
}

//! Distributed roles: the search head queries the indexers, the manager coordinates
//! the peers, a peer indexes and copies its buckets.

use crate::api::AppState;
use crate::objets::Objets;
use crate::paquets::Paquets;
use crate::rest::{Appel, Entree, Reponse};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use urbex_core::auth::Identity;
use urbex_core::backend::{
    Backend, Compte, DemandeDeComptes, InfoBucket, RefJob, ResumeDeBucket, SearchRequest,
};
use urbex_core::bases::mongodb::{self, Collection};
use urbex_core::bases::objets::{Consultation, Sortie};
use urbex_core::bases::opensearch::{Client, Documents};
use urbex_core::bases::Base;
use urbex_core::cluster::{pack_dir, Battement, ClusterConfig, Mode, Registre, Reseau};
use urbex_core::config::ServerSettings;
use urbex_core::connaissances::Cles;
use urbex_core::context::Contexte;
use urbex_core::event::Event;
use urbex_core::index::{EtendueDesResumes, IndexStore};
use urbex_core::langage::resumes::{DemandeDeResumes, Etat, GroupesDeResumes};
use urbex_core::langage::Resultat;
use urbex_core::paquet::composer;
use urbex_core::time::now_millis;

/// What a node knows about the others.
pub struct Noeud {
    pub guid: String,
    pub nom: String,
    pub cluster: ClusterConfig,
    pub registre: Registre,
    reseau: Reseau,
    /// Address announced to the manager.
    uri: String,
    /// `distsearch.conf`
    pairs_recherche: Vec<String>,
    /// Last list of peers returned by the manager.
    connus: Mutex<Vec<String>>,
    /// Last outcome of each queried indexer.
    etats: Mutex<BTreeMap<String, bool>>,
    /// What search heads entrust to this node.
    pub paquets: Paquets,
}

impl Noeud {
    pub fn new(s: &ServerSettings, guid: String, data: &std::path::Path) -> anyhow::Result<Noeud> {
        let schema = if s.tls { "https" } else { "http" };
        let adresse = s.cluster.adresse.clone().unwrap_or_else(|| {
            // Listening on all addresses designates none: the manager will complete with that
            // the call comes from.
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
                confiance: s.confiance()?,
            },
            uri: format!("{schema}://{adresse}"),
            pairs_recherche: s.pairs_recherche.clone(),
            connus: Mutex::default(),
            etats: Mutex::default(),
            cluster: s.cluster.clone(),
            paquets: Paquets::ouvrir(data.join("searchpeers")),
        })
    }

    /// Sends the indexers the accelerated data models of here, so that they keep their
    /// summaries.
    pub fn confier_les_modeles(&self, c: &Contexte) {
        let (uris, _) = self.indexeurs();
        if uris.is_empty() {
            return;
        }
        let paquet = match composer(c) {
            Ok(p) => p,
            Err(e) => return tracing::warn!("data models a confier : {e:#}"),
        };
        let confier = |uri: &str| self.reseau.confier(uri, &self.guid, paquet.as_ref());
        for (uri, fait) in interroger(&uris, confier) {
            if let Err(e) = fait {
                tracing::debug!("data models non confies a {uri} : {e:#}");
            }
        }
    }

    /// Adds to each state the summaries of the indexers; returns those that do not
    /// answer.
    pub fn completer_les_etats(&self, etats: &mut [Etat]) -> Vec<String> {
        let mut vises: Vec<&mut Etat> = etats.iter_mut().filter(|e| e.cible.is_some()).collect();
        let cibles: Vec<_> = vises.iter().filter_map(|e| e.cible.clone()).collect();
        let (uris, _) = self.indexeurs();
        if cibles.is_empty() || uris.is_empty() {
            return Vec::new();
        }
        let mut muets = Vec::new();
        for (uri, recu) in interroger(&uris, |uri| self.reseau.etendues(uri, &cibles)) {
            match recu {
                Ok(l) => {
                    for (etat, e) in vises.iter_mut().zip(l) {
                        etat.etendue += e;
                    }
                }
                Err(e) => {
                    tracing::warn!("resumes de {uri} : {e:#}");
                    muets.push(uri.clone());
                }
            }
        }
        muets
    }

    /// Indexers to query, and the message of an unreachable manager.
    /// True if this node has no other indexer to ask.
    fn seul(&self) -> bool {
        matches!(self.cluster.mode, Mode::Peer | Mode::Disabled) && self.pairs_recherche.is_empty()
    }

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
                    // The peers still answer without their manager.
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

    /// True if the call carries the cluster secret.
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

/// The indexes a search sees: those of the node and those of the indexers, within
/// the limits of the account's rights.
pub struct Grappe {
    pub store: Arc<IndexStore>,
    pub noeud: Arc<Noeud>,
    /// Without an account, no restriction: searches of the system.
    pub id: Option<Identity>,
    pub avis: Mutex<Vec<String>>,
    pub infos: Mutex<Vec<String>>,
    objets: Arc<Objets>,
    /// Absent on the command line: neither jobs nor API.
    app: Option<Arc<AppState>>,
}

impl Grappe {
    pub fn new(
        store: Arc<IndexStore>,
        noeud: Arc<Noeud>,
        objets: Arc<Objets>,
        id: Option<Identity>,
    ) -> Grappe {
        Grappe {
            store,
            noeud,
            id,
            avis: Mutex::default(),
            infos: Mutex::default(),
            objets,
            app: None,
        }
    }

    pub fn du_serveur(app: &Arc<AppState>, id: Option<Identity>) -> Grappe {
        Grappe {
            app: Some(app.clone()),
            ..Grappe::new(app.store.clone(), app.noeud.clone(), app.objets.clone(), id)
        }
    }

    /// Object of a `.conf`: that of the account, otherwise that of an application.
    fn objet(&self, fichier: &str, nom: &str) -> Option<Cles> {
        let compte = self.id.as_ref().map(|id| id.username.as_str());
        self.objets.chercher(fichier, compte, nom)
    }
}

impl Grappe {
    /// The request, limited to the indexes the account can read; nothing if it reads
    /// none.
    fn restreindre(&self, req: &SearchRequest) -> Option<SearchRequest> {
        let mut req = req.clone();
        if let Some(id) = &self.id {
            if id.droits.index_permis.is_empty() {
                return None;
            }
            req.permis = id.droits.index_permis.iter().cloned().collect();
            req.interdits = id.droits.index_interdits.iter().cloned().collect();
        }
        Some(req)
    }

    /// A search reads several pages: each notice appears there only once.
    fn signaler_les_illisibles(&self, req: &SearchRequest) {
        let mut avis = self.avis.lock().unwrap();
        for texte in self.store.avis(req) {
            if !avis.contains(&texte) {
                avis.push(texte);
            }
        }
    }

    /// Answers of the indexers, asked together; those that do not answer leave a
    /// notice.
    fn distribuer<T: Send>(&self, appel: impl Fn(&str) -> anyhow::Result<T> + Sync) -> Vec<T> {
        let (uris, avis) = self.noeud.indexeurs();
        self.avis.lock().unwrap().extend(avis);
        let mut out = Vec::new();
        for (uri, recu) in interroger(&uris, appel) {
            let mut etats = self.noeud.etats.lock().unwrap();
            etats.insert(uri.clone(), recu.is_ok());
            match recu {
                Ok(l) => out.push(l),
                Err(e) => {
                    tracing::warn!("indexeur {uri} : {e:#}");
                    self.avis.lock().unwrap().push(format!(
                        "Unable to distribute to peer {uri}: search results might be incomplete."
                    ));
                }
            }
        }
        out
    }
}

/// Buckets of this node, signed with its name and its guid.
fn buckets_du_noeud(
    store: &IndexStore,
    noeud: &Noeud,
    req: &SearchRequest,
    examiner: bool,
) -> anyhow::Result<Vec<InfoBucket>> {
    let mut l = store.buckets(req, examiner)?;
    for b in &mut l {
        b.serveur = noeud.nom.clone();
        if b.guid.is_empty() {
            b.guid = noeud.guid.clone();
        }
    }
    Ok(l)
}

/// Reads an address of the API, in the name of an account, without going through the
/// network.
async fn lire_api(
    app: Arc<AppState>,
    id: Identity,
    adresse: &str,
) -> anyhow::Result<Result<serde_json::Value, String>> {
    use tower::ServiceExt;
    let lien = if adresse.contains('?') { '&' } else { '?' };
    let mut requete = axum::extract::Request::builder()
        .uri(format!("{adresse}{lien}output_mode=json"))
        .body(axum::body::Body::empty())?;
    requete.extensions_mut().insert(id);
    let reponse = crate::api::router(app).oneshot(requete).await?;
    let code = reponse.status();
    if !code.is_success() {
        let raison = code.canonical_reason().unwrap_or_default();
        return Ok(Err(format!("code={}, {raison}", code.as_u16())));
    }
    let corps = axum::body::to_bytes(reponse.into_body(), usize::MAX).await?;
    Ok(Ok(serde_json::from_slice(&corps).unwrap_or_default()))
}

/// Asks all the indexers the same question, in parallel.
fn interroger<T: Send>(
    uris: &BTreeSet<String>,
    question: impl Fn(&str) -> anyhow::Result<T> + Sync,
) -> Vec<(&String, anyhow::Result<T>)> {
    std::thread::scope(|s| {
        let question = &question;
        let fils: Vec<_> = uris
            .iter()
            .map(|uri| (uri, s.spawn(move || question(uri))))
            .collect();
        let interrompue = |_| Err(anyhow::anyhow!("recherche interrompue"));
        fils.into_iter()
            .map(|(uri, f)| (uri, f.join().unwrap_or_else(interrompue)))
            .collect()
    })
}

impl Backend for Grappe {
    fn context(&self) -> Option<Arc<Contexte>> {
        self.store.context()
    }

    fn peut(&self, capacite: &str) -> bool {
        self.id.as_ref().is_none_or(|id| id.can(capacite))
    }

    fn index_defaut(&self) -> Vec<String> {
        // A role without a default index searches nothing without `index=`.
        self.id.as_ref().map_or_else(Vec::new, |id| {
            if id.droits.index_defaut.is_empty() {
                vec![String::new()]
            } else {
                id.droits.index_defaut.iter().cloned().collect()
            }
        })
    }

    fn filtre(&self) -> Option<String> {
        self.id.as_ref()?.droits.filtre()
    }

    fn macro_de(&self, stanza: &str) -> Option<Cles> {
        self.objet(crate::objets::MACROS, stanza)
    }

    fn recherche_sauvegardee(&self, nom: &str) -> Option<Cles> {
        self.objet(crate::objets::RECHERCHES, nom)
    }

    fn job(&self, job: &RefJob) -> Option<Arc<Resultat>> {
        let app = self.app.as_ref()?;
        let j = match *job {
            RefJob::Sid(sid) => app.jobs.get(sid)?,
            RefJob::Sauvegardee {
                compte,
                app: a,
                nom,
                rang,
            } => {
                let jobs = app.jobs.list().into_iter().filter(|j| {
                    let origine = j.origine.as_ref();
                    j.resultat.is_some()
                        && origine.is_some_and(|(c, x, n)| c == compte && x == a && n == nom)
                });
                jobs.into_iter().nth(rang)?
            }
        };
        let lisible = |id: &Identity| crate::recherche::visible(&j, id);
        self.id
            .as_ref()
            .is_none_or(lisible)
            .then(|| j.resultat.clone())?
    }

    fn rest(&self, adresse: &str) -> anyhow::Result<(String, Result<serde_json::Value, String>)> {
        let (Some(app), Some(id)) = (&self.app, &self.id) else {
            anyhow::bail!("The rest command needs a running server and a user.");
        };
        // The engine already runs outside the asynchronous threads.
        let corps = tokio::runtime::Handle::current().block_on(lire_api(
            app.clone(),
            id.clone(),
            adresse,
        ))?;
        Ok((self.noeud.nom.clone(), corps))
    }

    fn index_lisible(&self, index: &str) -> bool {
        self.id.as_ref().is_none_or(|id| id.droits.lit(index))
    }

    fn base(&self, nom: &str, delai: u64) -> anyhow::Result<Box<dyn Base>> {
        let contexte = self
            .context()
            .ok_or_else(|| anyhow::anyhow!("No database connection is available."))?;
        let roles = self.id.as_ref().map(|id| &id.tous_les_roles);
        contexte.bases().ouvrir(nom, roles, delai)
    }

    fn source_de_documents(&self, d: &Documents, delai: u64) -> anyhow::Result<Client> {
        let contexte = self
            .context()
            .ok_or_else(|| anyhow::anyhow!("No federated source is available."))?;
        let roles = self.id.as_ref().map(|id| &id.tous_les_roles);
        contexte.bases().joindre_documents(d, roles, delai)
    }

    fn joindre_collection(&self, c: &Collection, delai: u64) -> anyhow::Result<mongodb::Client> {
        let contexte = self
            .context()
            .ok_or_else(|| anyhow::anyhow!("No federated source is available."))?;
        let roles = self.id.as_ref().map(|id| &id.tous_les_roles);
        contexte.bases().joindre_collection(c, roles, delai)
    }

    fn sortie_de_base(&self, nom: &str) -> anyhow::Result<(Sortie, Box<dyn Base>)> {
        let roles = self.id.as_ref().map(|id| &id.tous_les_roles);
        let c = self.context();
        let bases = c.map(|c| c.bases()).unwrap_or_default();
        bases.sortie(nom, roles)
    }

    fn consultation(&self, nom: &str) -> anyhow::Result<Consultation> {
        let roles = self.id.as_ref().map(|id| &id.tous_les_roles);
        let c = self.context();
        let bases = c.map(|c| c.bases()).unwrap_or_default();
        bases.consultation(nom, roles)
    }

    fn informer(&self, texte: String) {
        self.infos.lock().unwrap().push(texte);
    }

    fn avertir(&self, texte: String) {
        self.avis.lock().unwrap().push(texte);
    }

    fn collect(&self, index: &str, events: &[Event]) -> anyhow::Result<()> {
        // Internal indexes keep the traces of the server.
        let admin = |id: &Identity| id.can("admin_all_objects");
        if index.starts_with('_') && !self.id.as_ref().is_none_or(admin) {
            anyhow::bail!("You do not have permission to write to index '{index}'.");
        }
        // Like the collector: a typo does not create an index.
        if !self.store.index_names().iter().any(|n| n == index) {
            anyhow::bail!("The index '{index}' does not exist.");
        }
        let mut events = events.to_vec();
        for e in events.iter_mut().filter(|e| e.host.is_empty()) {
            e.host = self.noeud.nom.clone();
        }
        self.store.collect(index, &events)
    }

    fn search_par_tranches(
        &self,
        req: &SearchRequest,
        tranche: usize,
        recevoir: &mut dyn FnMut(Vec<Event>) -> anyhow::Result<bool>,
    ) -> anyhow::Result<()> {
        // The pages of several indexers are merged whole.
        if !self.noeud.seul() {
            recevoir(self.search(req)?)?;
            return Ok(());
        }
        let Some(req) = self.restreindre(req) else {
            recevoir(Vec::new())?;
            return Ok(());
        };
        self.store.search_par_tranches(&req, tranche, recevoir)?;
        self.signaler_les_illisibles(&req);
        Ok(())
    }

    fn search(&self, req: &SearchRequest) -> anyhow::Result<Vec<Event>> {
        let Some(req) = self.restreindre(req) else {
            return Ok(Vec::new());
        };
        let mut pages = vec![self.store.search(&req)?];
        self.signaler_les_illisibles(&req);
        pages.extend(self.distribuer(|uri| {
            let req = SearchRequest {
                rendus: req.part.rendus_par(uri),
                ..req.clone()
            };
            self.noeud.reseau.chercher(uri, &req)
        }));
        if pages.len() == 1 {
            return Ok(pages.remove(0));
        }
        // A full page stops at a date: before it, this node still has events the next page
        // will ask for.
        let limite = req.limit.max(1);
        let seuil = pages
            .iter()
            .filter(|p| p.len() >= limite)
            .filter_map(|p| Some(p.last()?.time))
            .max();
        let mut events = pages.concat();
        events.retain(|e| seuil.is_none_or(|t| e.time >= t));
        events.sort_by_key(|e| std::cmp::Reverse(e.time));
        Ok(events)
    }

    fn buckets(&self, req: &SearchRequest, examiner: bool) -> anyhow::Result<Vec<InfoBucket>> {
        let Some(req) = self.restreindre(req) else {
            return Ok(Vec::new());
        };
        let mut out = buckets_du_noeud(&self.store, &self.noeud, &req, examiner)?;
        let recus = self.distribuer(|uri| self.noeud.reseau.buckets(uri, &req, examiner));
        out.extend(recus.into_iter().flatten());
        Ok(out)
    }

    fn compter(&self, d: &DemandeDeComptes) -> anyhow::Result<Option<Vec<Compte>>> {
        let Some(recherche) = self.restreindre(&d.recherche) else {
            return Ok(Some(Vec::new()));
        };
        let d = DemandeDeComptes {
            recherche,
            ..d.clone()
        };
        // A silent indexer, or one that cannot count: reading the events takes over, with
        // its warnings.
        let (uris, avis) = self.noeud.indexeurs();
        if avis.is_some() {
            return Ok(None);
        }
        let Some(mut comptes) = self.store.compter(&d)? else {
            return Ok(None);
        };
        self.signaler_les_illisibles(&d.recherche);
        for (uri, recu) in interroger(&uris, |uri| self.noeud.reseau.compter(uri, &d)) {
            match recu {
                Ok(Some(l)) => {
                    let mut etats = self.noeud.etats.lock().unwrap();
                    etats.insert(uri.clone(), true);
                    comptes.extend(l);
                }
                _ => return Ok(None),
            }
        }
        Ok(Some(comptes))
    }

    fn resumes(&self, req: &SearchRequest, empreinte: &str) -> anyhow::Result<Vec<ResumeDeBucket>> {
        let Some(req) = self.restreindre(req) else {
            return Ok(Vec::new());
        };
        self.signaler_les_illisibles(&req);
        self.store.resumes(&req, empreinte)
    }

    fn resumes_distants(&self, d: &DemandeDeResumes) -> Vec<(String, GroupesDeResumes)> {
        let Some(recherche) = self.restreindre(&d.recherche) else {
            return Vec::new();
        };
        let mut d = d.clone();
        d.recherche = recherche;
        let demander = |uri: &str| {
            let recu = self.noeud.reseau.resumes(uri, &d)?;
            Ok(recu.map(|g| (uri.to_string(), g)))
        };
        self.distribuer(demander).into_iter().flatten().collect()
    }
}

// --------------------------------------------------------------- routes

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/streams/search", post(chercher))
        .route("/services/streams/buckets", post(inspecter))
        .route("/services/streams/count", post(compter))
        .route("/services/streams/summaries", post(rendre_les_resumes))
        .route(
            "/services/streams/summaries/extent",
            post(mesurer_les_resumes),
        )
        .route(
            "/services/streams/bundle/{guid}/{empreinte}",
            put(recevoir_un_paquet)
                .post(annoncer_un_paquet)
                .layer(DefaultBodyLimit::disable()),
        )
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

/// An indexer returns its events to the search head.
async fn chercher(State(app): App, h: HeaderMap, Json(req): Json<SearchRequest>) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let store = app.store.clone();
    let events = tokio::task::spawn_blocking(move || store.search(&store.reprendre(req)?))
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(events).into_response())
}

/// An indexer describes its buckets to the search head.
async fn inspecter(
    State(app): App,
    h: HeaderMap,
    Json((req, examiner)): Json<(SearchRequest, bool)>,
) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let l = tokio::task::spawn_blocking(move || {
        buckets_du_noeud(&app.store, &app.noeud, &req, examiner)
    })
    .await
    .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(l).into_response())
}

/// An indexer returns its counts to the search head; `null` if it cannot.
async fn compter(State(app): App, h: HeaderMap, Json(d): Json<DemandeDeComptes>) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let store = app.store.clone();
    let comptes = tokio::task::spawn_blocking(move || store.compter(&d))
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(comptes).into_response())
}

/// An indexer returns what its summaries know of a data model.
async fn rendre_les_resumes(
    State(app): App,
    h: HeaderMap,
    Json(d): Json<DemandeDeResumes>,
) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let store = app.store.clone();
    let octets = tokio::task::spawn_blocking(move || d.servir(&store))
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(octets.into_response())
}

/// An indexer says where its summaries stand.
async fn mesurer_les_resumes(
    State(app): App,
    h: HeaderMap,
    Json(cibles): Json<Vec<(SearchRequest, String)>>,
) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let store = app.store.clone();
    let mesurer = move || -> anyhow::Result<Vec<EtendueDesResumes>> {
        let l = cibles.iter();
        l.map(|(req, e)| store.etendue_des_resumes(req, e))
            .collect()
    };
    let l = tokio::task::spawn_blocking(mesurer)
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(l).into_response())
}

/// A search head announces its bundle; returns true if it is already known. `none`:
/// it has none any more.
async fn annoncer_un_paquet(
    State(app): App,
    AxPath((guid, empreinte)): AxPath<(String, String)>,
    h: HeaderMap,
) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    if empreinte == "none" {
        app.noeud.paquets.oublier(&guid);
    }
    Ok(Json(app.noeud.paquets.connait(&guid, &empreinte)).into_response())
}

async fn recevoir_un_paquet(
    State(app): App,
    AxPath((guid, empreinte)): AxPath<(String, String)>,
    h: HeaderMap,
    octets: Bytes,
) -> Reponse {
    if !app.noeud.reconnait(&h) {
        return Err(refuse());
    }
    let noeud = app.noeud.clone();
    tokio::task::spawn_blocking(move || noeud.paquets.recevoir(&guid, &empreinte, &octets))
        .await
        .map_err(|e| echec(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map_err(|e| echec(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(json!({ "messages": [] })).into_response())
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

/// Task of a peer: announces its buckets, applies the manager's instructions.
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
                store.set_secondaires(&b.buckets, c.secondaires);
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

/// Copies a bucket. A failure is made up for: the manager will ask for the copy
/// again.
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

//! API REST compatible Splunk : prefixe /services, authentification par
//! cle de session, jobs de recherche asynchrones, points de collecte HEC.

use axum::extract::{Form, FromRequest, Path as AxPath, Query, Request, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use urbex_core::audit::{AuditEvent, AuditLog};
use urbex_core::auth::{AuthStore, Identity};
use urbex_core::backend::{Backend, SearchRequest};
use urbex_core::cluster::ClusterConfig;
use urbex_core::event::FieldValue;
use urbex_core::index::IndexStore;
use urbex_core::ingest::{EventMeta, IngestPipeline, RawLine};
use urbex_core::kvstore::KvTable;

use crate::jobs::JobManager;

/// Session ouverte : le compte connecte et la date d expiration.
#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    /// Instant d expiration, en millisecondes depuis l epoque Unix.
    pub expires_at: i64,
}

/// Jeton d API : un acces de longue duree pour un script.
#[derive(Debug, Clone)]
pub struct ApiToken {
    pub username: String,
    pub created_at: i64,
    /// Instant d expiration ; None signifie « sans limite ».
    pub expires_at: Option<i64>,
}

/// Etat partage par les handlers.
pub struct AppState {
    pub store: Arc<IndexStore>,
    pub pipeline: Arc<IngestPipeline>,
    pub jobs: Arc<JobManager>,
    /// Cle de session -> session ouverte.
    pub sessions: Arc<Mutex<HashMap<String, Session>>>,
    /// Jeton d API -> jeton emis.
    pub tokens: Arc<Mutex<HashMap<String, ApiToken>>>,
    /// Duree de validite d une session, en secondes.
    pub session_timeout_secs: i64,
    /// Comptes, roles et capacites.
    pub auth: Arc<AuthStore>,
    /// Journal d'audit, si le fichier est accessible.
    pub audit: Option<Arc<AuditLog>>,
    /// Jeton exige par la collecte HEC, s'il est configure.
    pub hec_token: Option<String>,
    /// Contexte SPL : tables de correspondance, data models, tags.
    pub spl_context: Option<Arc<urbex_core::context::SplContext>>,
    /// Planificateur de recherches sauvegardees et d'alertes.
    pub scheduler: Option<Arc<Mutex<urbex_core::saved::Scheduler>>>,
    /// Alertes declenchees lors du dernier tour du planificateur.
    pub alerts: Arc<Mutex<Vec<urbex_core::saved::AlertEvent>>>,
    pub started: i64,
    pub hec_counter: AtomicU64,
    /// Configuration du cluster, si le noeud en fait partie.
    pub cluster: Option<ClusterConfig>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<IndexStore>,
        pipeline: Arc<IngestPipeline>,
        jobs: Arc<JobManager>,
        cluster: Option<ClusterConfig>,
        auth: Arc<AuthStore>,
        audit: Option<Arc<AuditLog>>,
        hec_token: Option<String>,
        spl_context: Option<Arc<urbex_core::context::SplContext>>,
        scheduler: Option<Arc<Mutex<urbex_core::saved::Scheduler>>>,
        session_timeout_secs: i64,
    ) -> Arc<AppState> {
        Arc::new(AppState {
            store,
            pipeline,
            jobs,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            tokens: Arc::new(Mutex::new(HashMap::new())),
            session_timeout_secs,
            auth,
            audit,
            hec_token,
            spl_context,
            scheduler,
            alerts: Arc::new(Mutex::new(Vec::new())),
            started: chrono::Utc::now().timestamp_millis(),
            hec_counter: AtomicU64::new(0),
            cluster,
        })
    }

    /// Enregistre une entree dans le journal d'audit, si celui-ci est actif.
    pub fn audit(&self, event: AuditEvent) {
        if let Some(log) = &self.audit {
            log.record(&event);
        }
    }
}

/// Router de l'API.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/services/auth/login", post(login))
        .route("/services/auth/logout", post(logout))
        .route("/services/auth/tokens", get(list_tokens).post(create_token))
        .route("/services/auth/tokens/{token}", delete(delete_token))
        .route("/services/auth/users", get(list_users))
        .route("/services/auth/roles", get(list_roles))
        .route("/services/audit/events", get(list_audit_events))
        .route("/services/datamodels", get(list_datamodels))
        .route("/services/datamodels/{name}", get(get_datamodel))
        .route("/services/kvstore/tables", get(list_kv_tables))
        .route(
            "/services/kvstore/tables/{name}",
            get(get_kv_table).post(put_kv_rows).delete(delete_kv_table),
        )
        .route(
            "/services/saved/searches",
            get(list_saved_searches).post(create_saved_search),
        )
        .route(
            "/services/saved/searches/{name}",
            get(get_saved_search).delete(delete_saved_search),
        )
        .route("/services/alerts", get(list_alerts))
        .route("/services/server/info", get(server_info))
        .route("/services/server/status", get(server_status))
        .route(
            "/services/data/indexes",
            get(list_indexes).post(create_index),
        )
        .route("/services/data/indexes/{name}", delete(delete_index))
        .route("/services/data/indexes/{name}/fields", get(index_fields))
        .route("/services/data/indexes/{name}/buckets", get(index_buckets))
        .route("/services/collector/event", post(hec_event))
        .route("/services/collector/batch", post(hec_batch))
        .route("/services/collector/raw", post(hec_raw))
        .route("/services/collector/health", get(hec_health))
        .route("/services/collector/ack", post(hec_ack))
        .route("/services/tags", get(list_tags))
        .route("/services/server/metrics", get(server_metrics))
        .route("/metrics", get(prometheus_metrics))
        .route(
            "/services/cluster/replicate/{index}/{bucket}",
            post(cluster_replicate).delete(cluster_delete),
        )
        .route("/services/cluster/search", post(cluster_search))
        .route("/services/cluster/peers", get(cluster_peers))
        .route("/services/cluster/buckets", get(cluster_buckets))
        .route("/services/cluster/rebalance", post(cluster_rebalance))
        .with_state(state)
}

/// Corps accepte en formulaire, comme chez Splunk, ou en JSON.
struct FormOrJson<T>(T);

impl<T, S> FromRequest<S> for FormOrJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let formulaire = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
        if formulaire {
            Form::<T>::from_request(request, state)
                .await
                .map(|Form(v)| FormOrJson(v))
                .map_err(IntoResponse::into_response)
        } else {
            Json::<T>::from_request(request, state)
                .await
                .map(|Json(v)| FormOrJson(v))
                .map_err(IntoResponse::into_response)
        }
    }
}

#[derive(Debug, Deserialize)]
struct LoginForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

async fn login(State(state): State<Arc<AppState>>, Form(form): Form<LoginForm>) -> Response {
    // Mode ouvert : aucun compte n'est declare, l'authentification est
    // impossible et le serveur refuse toute connexion.
    if state.auth.is_open() {
        state.audit(
            AuditEvent::new(&form.username, "login", "denied")
                .with_detail("aucun compte declare dans users.conf"),
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "messages": ["aucun compte declare"] })),
        )
            .into_response();
    }

    match state.auth.authenticate(&form.username, &form.password) {
        Ok(id) => {
            let key = cle_aleatoire();
            let expires_at =
                chrono::Utc::now().timestamp_millis() + state.session_timeout_secs * 1000;
            state.sessions.lock().unwrap().insert(
                key.clone(),
                Session {
                    username: form.username.clone(),
                    expires_at,
                },
            );
            state.audit(
                AuditEvent::new(&form.username, "login", "success")
                    .with_detail(format!("session {key}")),
            );
            Json(json!({
                "sessionKey": key,
                "username": id.username,
                "capabilities": id.capabilities,
                "expiresAt": expires_at,
            }))
            .into_response()
        }
        Err(e) => {
            state.audit(
                AuditEvent::new(&form.username, "login", "failure").with_detail(e.to_string()),
            );
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "messages": [e.to_string()] })),
            )
                .into_response()
        }
    }
}

async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(key) = session_key(&headers) {
        let removed = state.sessions.lock().unwrap().remove(&key);
        if let Some(session) = removed {
            state.audit(AuditEvent::new(&session.username, "logout", "success"));
        }
    }
    Json(json!({ "messages": [], "success": true })).into_response()
}

/// Genere une cle aleatoire de 32 octets, en hexadecimal.
///
/// Les cles de session et les jetons d API doivent etre imprenables : un
/// compteur ou un horodatage ne suffisent pas.
fn cle_aleatoire() -> String {
    let mut octets = [0u8; 32];
    getrandom::fill(&mut octets).expect("source d aleatoire disponible");
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

/// Extrait la cle de session de l'en-tete Authorization.
/// Le prefixe « Splunk » reste accepte pour la compatibilite, « Urbex » est
/// le prefixe natif.
fn session_key(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())?
        .trim();
    let key = raw
        .strip_prefix("Urbex ")
        .or_else(|| raw.strip_prefix("Splunk "))
        .unwrap_or(raw)
        .trim();
    if key.is_empty() {
        None
    } else {
        Some(key.to_string())
    }
}

/// Verifie la presence d'une cle de session valide et renvoie l'identite
/// correspondante (compte et capacites).
/// Nom et mot de passe d'un en-tete « Basic », accepte comme chez Splunk.
fn identifiants_basic(headers: &HeaderMap) -> Option<(String, String)> {
    let code = headers
        .get("authorization")?
        .to_str()
        .ok()?
        .trim()
        .strip_prefix("Basic ")?;
    let mut octets = Vec::new();
    let (mut tampon, mut bits) = (0u32, 0u32);
    for c in code.trim().trim_end_matches('=').bytes() {
        let valeur = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        tampon = (tampon << 6) | u32::from(valeur);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            octets.push((tampon >> bits) as u8);
        }
    }
    let texte = String::from_utf8(octets).ok()?;
    let (nom, secret) = texte.split_once(':')?;
    Some((nom.to_string(), secret.to_string()))
}

fn identity(state: &AppState, headers: &HeaderMap) -> Option<Identity> {
    if let Some((nom, secret)) = identifiants_basic(headers) {
        return state.auth.authenticate(&nom, &secret).ok();
    }
    let key = session_key(headers)?;
    let maintenant = chrono::Utc::now().timestamp_millis();

    // Une session expiree est supprimee et refusee.
    let session = {
        let mut sessions = state.sessions.lock().unwrap();
        let expiree = match sessions.get(&key) {
            Some(session) => session.expires_at <= maintenant,
            None => true,
        };
        if expiree {
            sessions.remove(&key);
            None
        } else {
            sessions.get(&key).cloned()
        }
    };
    if let Some(session) = session {
        return Some(state.auth.effective_identity(&session.username));
    }

    // Un jeton d API donne un acces de longue duree, sans session.
    let token = {
        let mut tokens = state.tokens.lock().unwrap();
        let expire = match tokens.get(&key) {
            Some(token) => token.expires_at.is_some_and(|limite| limite <= maintenant),
            None => true,
        };
        if expire {
            tokens.remove(&key);
            None
        } else {
            tokens.get(&key).cloned()
        }
    };
    token.map(|t| state.auth.effective_identity(&t.username))
}

/// Exige une capacite precise. Renvoie 401 si la session est absente ou
/// invalide, 403 si la session est valide mais le compte n'a pas le droit.
pub(crate) fn require(
    state: &AppState,
    headers: &HeaderMap,
    capability: &str,
) -> Result<Identity, Response> {
    let Some(id) = identity(state, headers) else {
        return Err(unauthorized());
    };
    if !id.can(capability) {
        state.audit(
            AuditEvent::new(&id.username, "authorization", "denied")
                .with_target(capability)
                .with_detail("capacite insuffisante"),
        );
        return Err(forbidden(capability));
    }
    Ok(id)
}

/// Comme `require`, mais accepte aussi le secret partage du cluster
/// (pass4SymmKey) presente comme cle Authorization par les autres noeuds.
fn require_cluster(
    state: &AppState,
    headers: &HeaderMap,
    capability: &str,
) -> Result<(), Response> {
    if let Some(secret) = state.cluster.as_ref().and_then(|c| c.secret.as_deref()) {
        if !secret.is_empty() {
            if let Some(key) = session_key(headers) {
                if key == secret {
                    return Ok(());
                }
            }
        }
    }
    require(state, headers, capability).map(|_| ())
}

/// Reponse 401 homogeneous pour les routes protegees.
fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "messages": ["unauthorized"] })),
    )
        .into_response()
}

/// Reponse 403 : le compte est identifie mais n'a pas la capacite demandee.
fn forbidden(capability: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "messages": [format!("capacite requise : {capability}")],
            "capability": capability,
        })),
    )
        .into_response()
}

async fn server_info(State(state): State<Arc<AppState>>) -> Response {
    Json(json!({
        "entry": [{
            "name": "urbex",
            "version": urbex_core::VERSION,
            "guid": state.hec_counter.load(Ordering::SeqCst).to_string(),
            "os": std::env::consts::OS,
        }]
    }))
    .into_response()
}

async fn server_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_server_info") {
        return response;
    }
    let uptime = chrono::Utc::now().timestamp_millis() - state.started;
    Json(json!({
        "entry": [{
            "active_searches": 0,
            "uptime": uptime,
            "indexes": state.store.index_names(),
        }]
    }))
    .into_response()
}

/// Liste les tags declares dans tags.conf.
async fn list_tags(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_indexes") {
        return response;
    }
    let Some(context) = &state.spl_context else {
        return Json(json!({ "entry": [] })).into_response();
    };
    let mut entries: Vec<Value> = Vec::new();
    for (tag, champs) in &context.tags.eventtype {
        entries.push(json!({ "tag": tag, "type": "eventtype", "fields": champs }));
    }
    for (tag, types) in &context.tags.sourcetype {
        entries.push(json!({ "tag": tag, "type": "sourcetype", "fields": types }));
    }
    Json(json!({ "entry": entries })).into_response()
}

/// Metriques du serveur : index, buckets, documents, sessions actives.
async fn server_metrics(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_server_info") {
        return response;
    }
    let mut indexes: Vec<Value> = Vec::new();
    let mut total_buckets = 0u64;
    let mut total_documents = 0u64;
    for name in state.store.index_names() {
        let buckets = state.store.bucket_summary(&name);
        let documents: u64 = buckets.iter().map(|(_, _, _, _, d)| *d).sum();
        total_buckets += buckets.len() as u64;
        total_documents += documents;
        indexes.push(json!({
            "name": name,
            "buckets": buckets.len(),
            "documents": documents,
        }));
    }
    let sessions = state.sessions.lock().unwrap().len();
    let jobs = state.jobs.list().len();
    Json(json!({
        "entry": [{
            "uptime_ms": chrono::Utc::now().timestamp_millis() - state.started,
            "sessions": sessions,
            "jobs": jobs,
            "buckets": total_buckets,
            "documents": total_documents,
            "indexes": indexes,
        }]
    }))
    .into_response()
}

async fn list_indexes(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_indexes") {
        return response;
    }
    let entries: Vec<Value> = state
        .store
        .index_names()
        .into_iter()
        .map(|name| {
            let buckets = state.store.bucket_summary(&name);
            json!({
                "name": name,
                "bucket_count": buckets.len(),
                "buckets": buckets.iter().map(|(id, kind, start, end, docs)| json!({
                    "id": id, "state": kind, "start": start, "end": end, "docs": docs
                })).collect::<Vec<Value>>(),
            })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Corps de la creation d'un index.
#[derive(Debug, Deserialize)]
struct IndexForm {
    #[serde(default)]
    name: String,
}

/// Noms d'index reserves : ils ne peuvent pas etre crees ni supprimes.
const INDEX_RESERVES: &[&str] = &[
    "main",
    "history",
    "journal",
    "_internal",
    "_cluster",
    "_telemetry",
];

/// Verifie qu'un nom d'index est utilisable.
fn nom_index_valide(name: &str) -> bool {
    if name.is_empty() || name.len() > 100 {
        return false;
    }
    if name.starts_with('_') || name.starts_with('-') {
        return false;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return false;
    }
    !INDEX_RESERVES.contains(&name)
}

/// Cree un index vide.
async fn create_index(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    FormOrJson(form): FormOrJson<IndexForm>,
) -> Response {
    let identity = match require(&state, &headers, "edit_index_config") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let name = form.name.trim();
    if !nom_index_valide(name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "messages": ["nom d index invalide ou reserve"] })),
        )
            .into_response();
    }
    match state.store.ensure_index(name) {
        Ok(()) => {
            state.audit(
                AuditEvent::new(&identity.username, "index_create", "success").with_detail(name),
            );
            Json(json!({ "entry": [{ "name": name }], "messages": [] })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response(),
    }
}

/// Supprime un index et tous ses buckets.
async fn delete_index(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    let identity = match require(&state, &headers, "edit_index_config") {
        Ok(id) => id,
        Err(response) => return response,
    };
    match state.store.delete_index(&name) {
        Ok(true) => {
            state.audit(
                AuditEvent::new(&identity.username, "index_delete", "success").with_detail(&name),
            );
            Json(json!({ "messages": [], "success": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": [format!("index « {name} » inconnu")] })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response(),
    }
}

async fn index_fields(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "list_indexes") {
        return response;
    }
    let req = SearchRequest {
        indexes: vec![name.clone()],
        limit: 500,
        ..Default::default()
    };
    let events = state.store.search(&req).unwrap_or_default();
    let mut names: Vec<String> = vec![
        "_time".into(),
        "_raw".into(),
        "host".into(),
        "source".into(),
        "sourcetype".into(),
    ];
    for e in &events {
        for k in e.fields.keys() {
            if !names.contains(k) {
                names.push(k.clone());
            }
        }
    }
    Json(json!({
        "entry": names.into_iter().map(|n| json!({ "name": n })).collect::<Vec<Value>>()
    }))
    .into_response()
}

async fn index_buckets(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "list_indexes") {
        return response;
    }
    let buckets = state.store.bucket_summary(&name);
    Json(json!({
        "entry": buckets.iter().map(|(id, kind, start, end, docs)| json!({
            "id": id, "state": kind, "start": start, "end": end, "docs": docs
        })).collect::<Vec<Value>>()
    }))
    .into_response()
}

/// Metriques du serveur au format Prometheus.
async fn prometheus_metrics(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_server_info") {
        return response;
    }
    let mut out = String::new();
    let uptime = (chrono::Utc::now().timestamp_millis() - state.started) as f64 / 1000.0;
    out.push_str("# HELP urbex_uptime_seconds Temps de fonctionnement du serveur.\n");
    out.push_str("# TYPE urbex_uptime_seconds gauge\n");
    out.push_str(&format!("urbex_uptime_seconds {uptime}\n"));

    let sessions = state.sessions.lock().unwrap().len();
    out.push_str("# HELP urbex_sessions Sessions ouvertes.\n");
    out.push_str("# TYPE urbex_sessions gauge\n");
    out.push_str(&format!("urbex_sessions {sessions}\n"));

    let jobs = state.jobs.list().len();
    out.push_str("# HELP urbex_jobs Jobs de recherche conserves en memoire.\n");
    out.push_str("# TYPE urbex_jobs gauge\n");
    out.push_str(&format!("urbex_jobs {jobs}\n"));

    out.push_str("# HELP urbex_index_buckets Buckets par index.\n");
    out.push_str("# TYPE urbex_index_buckets gauge\n");
    out.push_str("# HELP urbex_index_documents Documents par index.\n");
    out.push_str("# TYPE urbex_index_documents gauge\n");
    for name in state.store.index_names() {
        let buckets = state.store.bucket_summary(&name);
        let documents: u64 = buckets.iter().map(|(_, _, _, _, d)| *d).sum();
        out.push_str(&format!(
            "urbex_index_buckets{{index=\"{name}\"}} {}\n",
            buckets.len()
        ));
        out.push_str(&format!(
            "urbex_index_documents{{index=\"{name}\"}} {documents}\n"
        ));
    }
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        out,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct HecEvent {
    #[serde(default)]
    time: Option<f64>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    sourcetype: Option<String>,
    #[serde(default)]
    index: Option<String>,
    #[serde(default)]
    /// Texte ou objet : le JSON d'un objet est conserve tel quel.
    event: Option<Box<serde_json::value::RawValue>>,
    #[serde(default)]
    fields: Option<HashMap<String, Value>>,
}

/// Convertit un evenement HEC en ligne a indexer.
///
/// Les champs fournis par l'expediteur sont indexes tels quels : ils ne
/// passent pas par les regles d'extraction, qui ne connaitraient pas leurs
/// noms. Le texte de l'evenement reste le texte brut.
fn hec_to_line(body: &HecEvent) -> RawLine {
    let raw = body
        .event
        .as_ref()
        .map(|e| serde_json::from_str::<String>(e.get()).unwrap_or_else(|_| e.get().to_string()))
        .unwrap_or_default();
    let meta = EventMeta {
        index: body.index.clone().unwrap_or_else(|| "main".into()),
        host: body.host.clone().unwrap_or_default(),
        source: body.source.clone().unwrap_or_default(),
        sourcetype: body.sourcetype.clone().unwrap_or_default(),
    };
    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
    for (name, value) in body.fields.clone().unwrap_or_default() {
        fields.insert(name, FieldValue::from_json(&value));
    }
    if let Some(t) = body.time {
        // Le temps est en secondes chez Splunk.
        let millis = if t.abs() > 1_000_000_000_000.0 {
            t as i64
        } else {
            (t * 1000.0) as i64
        };
        fields.insert("_time".into(), FieldValue::Num(millis as f64));
    }
    RawLine {
        text: raw,
        meta,
        fields,
    }
}

/// Verifie le jeton de collecte HEC. Quand aucun jeton n'est configure,
/// la collecte est ouverte (comme un indexeur Splunk sans jeton).
fn hec_authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(expected) = &state.hec_token else {
        return true;
    };
    session_key(headers)
        .map(|k| &k == expected)
        .unwrap_or(false)
}

/// La collecte est elle acceptee ?
fn hec_guard(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    if hec_authorized(state, headers) {
        return None;
    }
    state.audit(
        AuditEvent::new("anonymous", "ingest", "denied")
            .with_target("hec")
            .with_detail("jeton HEC invalide"),
    );
    Some(
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "text": "invalid token", "code": 1 })),
        )
            .into_response(),
    )
}

async fn hec_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Some(response) = hec_guard(&state, &headers) {
        return response;
    }
    // Comme Splunk, le corps peut porter plusieurs objets a la suite. Tout
    // est analyse avant d'ingerer : un corps invalide n'est pas a moitie pris.
    let events: Result<Vec<HecEvent>, _> = serde_json::Deserializer::from_str(&body)
        .into_iter::<HecEvent>()
        .collect();
    let events = match events {
        Ok(events) if !events.is_empty() => events,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "text": "Invalid data format", "code": 6 })),
            )
                .into_response()
        }
    };
    for event in &events {
        if state.pipeline.submit(hec_to_line(event)).await.is_err() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "text": "pipeline unavailable", "code": 1 })),
            )
                .into_response();
        }
    }
    Json(json!({ "text": "Success", "code": 0 })).into_response()
}

/// Reception d'un lot d'evenements : utilise par les forwarders.
async fn hec_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Vec<HecEvent>>,
) -> Response {
    if let Some(response) = hec_guard(&state, &headers) {
        return response;
    }
    let mut accepted = 0usize;
    for event in &body {
        if state.pipeline.submit(hec_to_line(event)).await.is_ok() {
            accepted += 1;
        }
    }
    if accepted != body.len() {
        // Un lot partiellement accepte ne doit pas etre acquitte : le
        // forwarder garde le lot dans son spool et le rejoue.
        state.audit(
            AuditEvent::new("anonymous", "ingest", "failure")
                .with_target("hec/batch")
                .with_detail(format!("{accepted}/{} evenement(s)", body.len())),
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "text": "pipeline unavailable",
                "code": 1,
                "accepted": accepted
            })),
        )
            .into_response();
    }
    state.audit(
        AuditEvent::new("anonymous", "ingest", "success")
            .with_target("hec/batch")
            .with_detail(format!("{accepted} evenement(s)")),
    );
    Json(json!({ "text": "Success", "code": 0, "accepted": accepted })).into_response()
}

async fn hec_raw(State(state): State<Arc<AppState>>, headers: HeaderMap, body: String) -> Response {
    if let Some(response) = hec_guard(&state, &headers) {
        return response;
    }
    let meta = EventMeta::default();
    let mut count = 0usize;
    for line in body.lines() {
        if line.is_empty() {
            continue;
        }
        if state
            .pipeline
            .submit(RawLine {
                text: line.to_string(),
                meta: meta.clone(),
                fields: BTreeMap::new(),
            })
            .await
            .is_err()
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "text": "pipeline unavailable", "code": 1 })),
            )
                .into_response();
        }
        count += 1;
    }
    state.audit(
        AuditEvent::new("anonymous", "ingest", "success")
            .with_target("hec/raw")
            .with_detail(format!("{count} ligne(s)")),
    );
    Json(json!({ "text": "Success", "code": 0 })).into_response()
}

async fn hec_health() -> Response {
    Json(json!({ "text": "Success", "code": 0 })).into_response()
}

async fn hec_ack(Json(body): Json<Value>) -> Response {
    let acks = body
        .get("acks")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    Json(json!({ "acks": { "status": "done", "count": acks } })).into_response()
}

/// Reception d'un bucket replique par un master.
async fn cluster_replicate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxPath((index, bucket)): AxPath<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = require_cluster(&state, &headers, "edit_server_config") {
        return response;
    }
    match state.store.receive_bucket(&index, &bucket, &body) {
        Ok(dir) => Json(json!({
            "text": "Success",
            "code": 0,
            "bucket": bucket,
            "path": dir.display().to_string(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "text": format!("{e:#}"), "code": 1 })),
        )
            .into_response(),
    }
}

/// Recherche executee par un pair pour le compte du master : il rend ses
/// evenements, que le master filtre et agrege.
async fn cluster_search(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SearchRequest>,
) -> Response {
    if let Err(response) = require_cluster(&state, &headers, "search") {
        return response;
    }
    match state.store.search(&req) {
        Ok(events) => Json(events).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "text": e.to_string(), "code": 1 })),
        )
            .into_response(),
    }
}

/// Pairs connus du cluster.
async fn cluster_peers(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require_cluster(&state, &headers, "list_server_info") {
        return response;
    }
    let cluster = state.cluster.clone().unwrap_or_default();
    Json(json!({
        "mode": cluster.mode,
        "site": cluster.site,
        "replication_factor": cluster.replication_factor,
        "search_factor": cluster.search_factor,
        "peers": cluster.peers,
    }))
    .into_response()
}

/// Inventaire des buckets immuables d'un noeud (pour la repartition).
async fn cluster_buckets(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require_cluster(&state, &headers, "list_server_info") {
        return response;
    }
    let buckets: Vec<Value> = state
        .store
        .bucket_ids()
        .into_iter()
        .map(|(index, bucket)| json!({ "index": index, "bucket": bucket }))
        .collect();
    Json(json!({ "buckets": buckets })).into_response()
}

/// Suppression d'une copie de bucket sur un pair (repartition).
async fn cluster_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxPath((index, bucket)): AxPath<(String, String)>,
) -> Response {
    if let Err(response) = require_cluster(&state, &headers, "edit_server_config") {
        return response;
    }
    match state.store.remove_bucket(&index, &bucket) {
        Ok(deleted) => Json(json!({
            "text": "Success",
            "code": 0,
            "bucket": bucket,
            "deleted": deleted,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "text": format!("{e:#}"), "code": 1 })),
        )
            .into_response(),
    }
}

/// Rebalancement de la repartition des buckets sur les pairs.
async fn cluster_rebalance(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require_cluster(&state, &headers, "edit_server_config") {
        return response;
    }
    let Some(cluster) = state.cluster.clone().filter(|c| c.is_master()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "text": "le noeud n'est pas un master de cluster",
                "code": 1,
            })),
        )
            .into_response();
    };
    let store = state.store.clone();
    let resultat =
        tokio::task::spawn_blocking(move || urbex_core::cluster::rebalance(&store, &cluster)).await;
    match resultat {
        Ok(Ok(rapport)) => Json(json!({
            "buckets": rapport.buckets,
            "copies": rapport.copies,
            "sent": rapport.sent,
            "deleted": rapport.deleted,
            "unavailable": rapport.unavailable,
        }))
        .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "text": format!("{e:#}"), "code": 1 })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "text": format!("tache interrompue : {e}"), "code": 1 })),
        )
            .into_response(),
    }
}

/// Corps de la creation d un jeton d API.
#[derive(Debug, Deserialize)]
struct TokenForm {
    /// Duree de validite, en heures. Absente ou nulle : sans limite.
    #[serde(default)]
    expires_in_hours: Option<i64>,
}

/// Ne montre que le debut d un jeton : la valeur n est jamais renvoyee.
fn jeton_masque(token: &str) -> String {
    if token.len() <= 8 {
        "\u{2026}".to_string()
    } else {
        format!("{}\u{2026}", &token[..8])
    }
}

/// Emet un jeton d API pour le compte connecte.
///
/// Le jeton porte les memes droits que la session : il donne a un script un
/// acces de longue duree, sans session a expiration rapide.
async fn create_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(form): Json<TokenForm>,
) -> Response {
    let identity = match require(&state, &headers, "search") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let token = cle_aleatoire();
    let maintenant = chrono::Utc::now().timestamp_millis();
    let expires_at = form
        .expires_in_hours
        .filter(|h| *h > 0)
        .map(|h| maintenant + h * 3_600_000);
    state.tokens.lock().unwrap().insert(
        token.clone(),
        ApiToken {
            username: identity.username.clone(),
            created_at: maintenant,
            expires_at,
        },
    );
    state.audit(
        AuditEvent::new(&identity.username, "token", "created").with_detail(jeton_masque(&token)),
    );
    (
        StatusCode::CREATED,
        Json(json!({
            "token": token,
            "username": identity.username,
            "expiresAt": expires_at,
        })),
    )
        .into_response()
}

/// Liste les jetons d API du compte connecte.
async fn list_tokens(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let identity = match require(&state, &headers, "search") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let tokens = state.tokens.lock().unwrap();
    let entries: Vec<Value> = tokens
        .iter()
        .filter(|(_, t)| t.username == identity.username)
        .map(|(valeur, t)| {
            json!({
                "token": jeton_masque(valeur),
                "createdAt": t.created_at,
                "expiresAt": t.expires_at,
            })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Revoque un jeton d API.
async fn delete_token(
    State(state): State<Arc<AppState>>,
    AxPath(token): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    let identity = match require(&state, &headers, "search") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let mut tokens = state.tokens.lock().unwrap();
    match tokens.get(&token).map(|t| t.username.clone()) {
        Some(proprietaire) if proprietaire == identity.username => {
            tokens.remove(&token);
            state.audit(
                AuditEvent::new(&identity.username, "token", "revoked")
                    .with_detail(jeton_masque(&token)),
            );
            Json(json!({ "messages": [], "success": true })).into_response()
        }
        Some(_) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "messages": ["ce jeton appartient a un autre compte"] })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": ["jeton inconnu"] })),
        )
            .into_response(),
    }
}

/// Liste des comptes declares dans users.conf.
async fn list_users(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_users") {
        return response;
    }
    let entries: Vec<Value> = state
        .auth
        .users
        .values()
        .map(|u| {
            let id = state.auth.identity_for(u);
            json!({
                "name": u.name,
                "roles": u.roles,
                "email": u.email,
                "disabled": u.disabled,
                "capabilities": id.capabilities,
            })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Liste des roles et de leurs capacites.
async fn list_roles(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_roles") {
        return response;
    }
    let entries: Vec<Value> = state
        .auth
        .roles
        .values()
        .map(|r| {
            json!({
                "name": r.name,
                "capabilities": r.capabilities,
            })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Dernieres entrees du journal d'audit.
async fn list_audit_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<AuditQuery>,
) -> Response {
    if let Err(response) = require(&state, &headers, "list_audit") {
        return response;
    }
    let Some(log) = &state.audit else {
        return Json(json!({ "entry": [] })).into_response();
    };
    match urbex_core::audit::read_recent(log.path(), params.count.unwrap_or(100)) {
        Ok(events) => {
            let entries: Vec<Value> = events
                .iter()
                .map(|e| {
                    json!({
                        "ts": e.ts,
                        "user": e.user,
                        "action": e.action,
                        "target": e.target,
                        "result": e.result,
                        "source": e.source,
                        "detail": e.detail,
                    })
                })
                .collect();
            Json(json!({ "entry": entries })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response(),
    }
}

/// Parametres de lecture du journal d'audit.
#[derive(Debug, Deserialize)]
struct AuditQuery {
    #[serde(default)]
    count: Option<usize>,
}

/// Liste des data models declares.
async fn list_datamodels(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_server_info") {
        return response;
    }
    let Some(context) = &state.spl_context else {
        return Json(json!({ "entry": [] })).into_response();
    };
    let entries: Vec<Value> = context
        .models
        .names()
        .into_iter()
        .filter_map(|name| context.models.get(&name))
        .map(|m| {
            json!({
                "name": m.name,
                "description": m.description,
                "search": m.search,
                "tags": m.tags,
                "fields": m.fields.iter().map(|f| json!({
                    "name": f.name,
                    "source": f.source,
                    "type": f.field_type.as_str(),
                    "tags": f.tags,
                })).collect::<Vec<Value>>(),
            })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Detail d'un data model.
async fn get_datamodel(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "list_server_info") {
        return response;
    }
    let Some(context) = &state.spl_context else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": ["aucun data model"] })),
        )
            .into_response();
    };
    match context.models.get(&name) {
        Some(m) => Json(json!({
            "entry": [{
                "name": m.name,
                "description": m.description,
                "search": m.search,
                "tags": m.tags,
                "fields": m.fields.iter().map(|f| json!({
                    "name": f.name,
                    "source": f.source,
                    "type": f.field_type.as_str(),
                    "tags": f.tags,
                })).collect::<Vec<Value>>(),
            }]
        }))
        .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": [format!("data model « {name} » inconnu")] })),
        )
            .into_response(),
    }
}

/// Liste des tables de correspondance.
async fn list_kv_tables(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_indexes") {
        return response;
    }
    let Some(context) = &state.spl_context else {
        return Json(json!({ "entry": [] })).into_response();
    };
    let entries: Vec<Value> = context
        .table_names()
        .into_iter()
        .map(|name| {
            let lignes = context.table(&name).map(|t| t.len()).unwrap_or(0);
            json!({ "name": name, "rows": lignes })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Contenu d'une table de correspondance.
async fn get_kv_table(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "list_indexes") {
        return response;
    }
    let Some(context) = &state.spl_context else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": ["aucune table"] })),
        )
            .into_response();
    };
    match context.table(&name) {
        Some(table) => Json(json!({
            "entry": [{
                "name": table.name,
                "columns": table.columns,
                "rows": table.rows,
            }]
        }))
        .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": [format!("table « {name} » inconnue")] })),
        )
            .into_response(),
    }
}

/// Corps de l'ecriture dans une table de correspondance.
#[derive(Debug, Deserialize)]
struct KvRowsForm {
    /// Colonnes de la table ; obligatoire pour une table qui n'existe pas.
    #[serde(default)]
    columns: Vec<String>,
    /// Lignes a ajouter.
    #[serde(default)]
    rows: Vec<Vec<String>>,
}

/// Ajoute des lignes a une table de correspondance.
async fn put_kv_rows(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
    Json(form): Json<KvRowsForm>,
) -> Response {
    let identity = match require(&state, &headers, "can_write") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let Some(context) = &state.spl_context else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "messages": ["magasin de tables indisponible"] })),
        )
            .into_response();
    };
    let mut table = match context.table(&name) {
        Some(t) => t,
        None => {
            if form.columns.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "messages": ["table inconnue : donnez les colonnes"] })),
                )
                    .into_response();
            }
            let mut t = KvTable::new(&name);
            for colonne in &form.columns {
                t.add_column(colonne);
            }
            t
        }
    };
    for ligne in &form.rows {
        if let Err(e) = table.add_row(ligne.clone()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "messages": [format!("ligne refusee : {e}")] })),
            )
                .into_response();
        }
    }
    let lignes = table.len();
    let colonnes = table.columns.clone();
    if let Err(e) = context.write_table(table) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response();
    }
    state.audit(
        AuditEvent::new(&identity.username, "kvstore_write", "success")
            .with_detail(format!("{name} : {lignes} ligne(s)")),
    );
    Json(json!({
        "entry": [{ "name": name, "columns": colonnes, "rows": lignes }],
        "messages": [],
    }))
    .into_response()
}

/// Supprime une table de correspondance.
async fn delete_kv_table(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    let identity = match require(&state, &headers, "can_write") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let Some(context) = &state.spl_context else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "messages": ["magasin de tables indisponible"] })),
        )
            .into_response();
    };
    match context.remove_table(&name) {
        Ok(true) => {
            state.audit(
                AuditEvent::new(&identity.username, "kvstore_delete", "success").with_detail(&name),
            );
            Json(json!({ "messages": [], "success": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": [format!("table « {name} » inconnue")] })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response(),
    }
}

/// Corps de creation d'une recherche sauvegardee.
#[derive(Debug, Deserialize)]
struct SavedSearchForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    search: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    cron: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    alert: Option<AlertForm>,
}

/// Description d'une alerte attachee a une recherche sauvegardee.
#[derive(Debug, Deserialize)]
struct AlertForm {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    condition: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    threshold: Option<usize>,
    #[serde(default)]
    actions: Vec<String>,
}

/// Liste des recherches sauvegardees.
async fn list_saved_searches(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_jobs") {
        return response;
    }
    let Some(scheduler) = &state.scheduler else {
        return Json(json!({ "entry": [] })).into_response();
    };
    let guard = scheduler.lock().unwrap();
    let entries: Vec<Value> = guard
        .store()
        .list()
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "search": s.search,
                "description": s.description,
                "cron": s.cron,
                "enabled": s.enabled,
                "last_run": s.last_run,
                "last_result_count": s.last_result_count,
                "alert": s.alert.as_ref().map(|a| json!({
                    "name": a.name,
                    "condition": a.condition,
                    "severity": a.severity.as_str(),
                    "threshold": a.threshold,
                    "actions": a.actions,
                })),
            })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Cree ou remplace une recherche sauvegardee.
async fn create_saved_search(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(form): Json<SavedSearchForm>,
) -> Response {
    let identity = match require(&state, &headers, "edit_server_config") {
        Ok(id) => id,
        Err(response) => return response,
    };
    if form.name.trim().is_empty() || form.search.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "messages": ["nom et recherche obligatoires"] })),
        )
            .into_response();
    }
    let Some(scheduler) = &state.scheduler else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "messages": ["planificateur indisponible"] })),
        )
            .into_response();
    };
    let mut saved = urbex_core::saved::SavedSearch::new(form.name.clone(), form.search.clone());
    if let Some(description) = form.description {
        saved = saved.with_description(description);
    }
    if let Some(cron) = form.cron {
        // Un cron invalide est refuse : la recherche ne tournerait jamais.
        if let Err(e) = urbex_core::saved::parse_cron(&cron) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "messages": [format!("cron invalide : {e}")] })),
            )
                .into_response();
        }
        saved = saved.with_cron(cron);
    }
    if let Some(enabled) = form.enabled {
        saved.enabled = enabled;
    }
    if let Some(alert) = form.alert {
        let name = alert.name.unwrap_or_else(|| form.name.clone());
        let mut spec = urbex_core::saved::AlertSpec::new(
            name,
            alert.condition.unwrap_or_else(|| form.search.clone()),
        );
        if let Some(severity) = alert.severity {
            spec = spec.with_severity(
                severity
                    .parse()
                    .unwrap_or(urbex_core::saved::Severity::Warning),
            );
        }
        if let Some(threshold) = alert.threshold {
            spec = spec.with_threshold(threshold);
        }
        if !alert.actions.is_empty() {
            spec = spec.with_actions(alert.actions);
        }
        saved = saved.with_alert(spec);
    }
    let result = {
        let mut guard = scheduler.lock().unwrap();
        guard.store_mut().put(saved)
    };
    match result {
        Ok(()) => {
            state.audit(
                AuditEvent::new(&identity.username, "saved_search", "success")
                    .with_target(form.name),
            );
            (
                StatusCode::CREATED,
                Json(json!({ "messages": [], "success": true })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response(),
    }
}

/// Detail d'une recherche sauvegardee.
async fn get_saved_search(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "list_jobs") {
        return response;
    }
    let Some(scheduler) = &state.scheduler else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": ["planificateur indisponible"] })),
        )
            .into_response();
    };
    let guard = scheduler.lock().unwrap();
    match guard.store().get(&name) {
        Some(s) => Json(json!({
            "entry": [{
                "name": s.name,
                "search": s.search,
                "description": s.description,
                "cron": s.cron,
                "enabled": s.enabled,
                "last_run": s.last_run,
                "last_result_count": s.last_result_count,
            }]
        }))
        .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": [format!("recherche « {name} » inconnue")] })),
        )
            .into_response(),
    }
}

/// Supprime une recherche sauvegardee.
async fn delete_saved_search(
    State(state): State<Arc<AppState>>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    let identity = match require(&state, &headers, "edit_server_config") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let Some(scheduler) = &state.scheduler else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "messages": ["planificateur indisponible"] })),
        )
            .into_response();
    };
    let removed = {
        let mut guard = scheduler.lock().unwrap();
        guard.store_mut().remove(&name)
    };
    match removed {
        Ok(true) => {
            state.audit(
                AuditEvent::new(&identity.username, "saved_search", "deleted").with_target(name),
            );
            Json(json!({ "messages": [], "success": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": [format!("recherche « {name} » inconnue")] })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response(),
    }
}

/// Alertes declenchees lors du dernier tour du planificateur.
async fn list_alerts(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_audit") {
        return response;
    }
    let entries: Vec<Value> = state
        .alerts
        .lock()
        .unwrap()
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "search": a.search,
                "severity": a.severity.as_str(),
                "count": a.count,
                "message": a.message,
                "ts": a.ts,
            })
        })
        .collect();
    Json(json!({ "entry": entries })).into_response()
}

/// Taches de maintenance : roulement des buckets, rotation de la retention
/// et execution des recherches sauvegardees dues.
pub async fn maintenance(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    loop {
        ticker.tick().await;
        for name in state.store.index_names() {
            let _ = state.store.age_buckets(&name);
        }
        if let Err(e) = state.store.commit_et_liberer() {
            tracing::warn!("commit periodique en echec : {e:#}");
        }

        // Recherches sauvegardees : seules celles dont l'echeance est
        // echue sont executees.
        if let Some(scheduler) = &state.scheduler {
            let now = chrono::Utc::now().timestamp_millis();
            let outcome = {
                let mut guard = scheduler.lock().unwrap();
                match guard.tick(state.store.as_ref(), now) {
                    Ok(events) => {
                        // Les specifications d'alerte sont relevees avant de
                        // rendre le verrou : les actions sont executees
                        // ensuite, hors du planificateur.
                        let actions: Vec<(
                            urbex_core::saved::AlertSpec,
                            urbex_core::saved::AlertEvent,
                        )> = events
                            .iter()
                            .filter_map(|e| {
                                guard.spec_alerte(&e.search).map(|spec| (spec, e.clone()))
                            })
                            .collect();
                        Some((events, actions))
                    }
                    Err(e) => {
                        tracing::warn!("planificateur en erreur : {e:#}");
                        None
                    }
                }
            };
            if let Some((events, actions)) = outcome {
                // Les actions declarees par la recherche sont executees :
                // journal, courriel, webhook ou script.
                for (spec, event) in &actions {
                    for ligne in urbex_core::saved::executer_actions(spec, event).await {
                        tracing::info!("action d'alerte : {ligne}");
                    }
                }
                if !events.is_empty() {
                    let mut alerts = state.alerts.lock().unwrap();
                    alerts.extend(events);
                    // Le journal ne garde que les hundred dernieres alertes.
                    let excess = alerts.len().saturating_sub(100);
                    alerts.drain(0..excess);
                }
            }
        }
    }
}

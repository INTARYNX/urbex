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
use urbex_core::cluster::ClusterConfig;
use urbex_core::event::{Event, FieldValue};
use urbex_core::index::IndexStore;
use urbex_core::ingest::{EventMeta, IngestPipeline, RawLine};
use urbex_core::kvstore::KvTable;
use urbex_core::spl::ast::TermOp;
use urbex_core::spl::{Backend, Command, SearchRequest, SearchTerm};

use crate::jobs::{JobManager, JobState};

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
        .route("/services/search/jobs", get(list_jobs).post(submit_job))
        .route(
            "/services/search/jobs/export",
            get(export_search_get).post(export_search_post),
        )
        .route("/services/search/jobs/{sid}", get(job_status))
        .route("/services/search/jobs/{sid}/control", post(job_control))
        .route("/services/search/jobs/{sid}/results", get(job_results))
        .route("/services/search/jobs/{sid}/events", get(job_events))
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
pub(crate) fn require(state: &AppState, headers: &HeaderMap, capability: &str) -> Result<Identity, Response> {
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

async fn list_jobs(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_jobs") {
        return response;
    }
    let jobs = state.jobs.list();
    Json(json!({
        "entry": jobs.iter().map(|j| json!({
            "sid": j.sid,
            "search": j.query,
            "status": match j.state {
                JobState::Done => "FINISHED",
                JobState::Failed => "FAILED",
                JobState::Running => "RUNNING",
                JobState::Cancelled => "CANCELLED",
            },
            "elapsed": j.elapsed_ms(),
        })).collect::<Vec<Value>>()
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct SubmitJob {
    #[serde(default)]
    search: String,
    #[serde(default, alias = "earliest_time")]
    earliest: Option<String>,
    #[serde(default, alias = "latest_time")]
    latest: Option<String>,
    #[serde(default)]
    max_count: Option<usize>,
}

async fn submit_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    FormOrJson(form): FormOrJson<SubmitJob>,
) -> Response {
    let identity = match require(&state, &headers, "search") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let job = state.jobs.create(&form.search);
    let sid = job.sid.clone();
    let sid_response = sid.clone();
    // Copie conservee pour enregistrer la tache annulable.
    let sid_tache = sid.clone();
    // L etat est copie : la tache de fond le consomme.
    let state_tache = state.clone();
    let store = state.store.clone();
    let jobs = state.jobs.clone();
    let search = form.search.clone();
    let earliest = form.earliest.clone();
    let latest = form.latest.clone();
    let max_count = form.max_count.unwrap_or(10_000);

    state.audit(
        AuditEvent::new(&identity.username, "search", "submitted")
            .with_target(sid.clone())
            .with_detail(search.clone()),
    );

    let tache = tokio::spawn(async move {
        let outcome = run_search(
            &store,
            state_tache.cluster.as_ref(),
            &search,
            earliest,
            latest,
            max_count,
        )
        .await;
        match outcome {
            Ok(events) => {
                state_tache.audit(
                    AuditEvent::new(&identity.username, "search", "success")
                        .with_target(sid.clone())
                        .with_detail(format!("{} evenement(s)", events.len())),
                );
                jobs.finish(&sid, events, None)
            }
            Err(e) => {
                state_tache.audit(
                    AuditEvent::new(&identity.username, "search", "failure")
                        .with_target(sid.clone())
                        .with_detail(e.to_string()),
                );
                jobs.finish(&sid, Vec::new(), Some(e.to_string()))
            }
        }
    });
    // La tache est enregistree pour qu elle puisse etre interrompue.
    state.jobs.attach(&sid_tache, tache.abort_handle());
    // Une annulation peut avoir ete demandee avant cet enregistrement : dans
    // ce cas le job est deja marque annule et la tache doit etre interrompue.
    if state.jobs.get(&sid_tache).map(|j| j.state) != Some(JobState::Running) {
        tache.abort();
    }

    (StatusCode::CREATED, Json(json!({ "sid": sid_response }))).into_response()
}

/// Execute une recherche SPL : parsing, puis execution sur l'index.
async fn run_search(
    store: &IndexStore,
    cluster: Option<&ClusterConfig>,
    query: &str,
    earliest: Option<String>,
    latest: Option<String>,
    max_count: usize,
) -> anyhow::Result<Vec<Event>> {
    let pipeline = urbex_core::spl::parse(query).map_err(|e| anyhow::anyhow!("{e}"))?;
    run_pipeline(store, cluster, query, pipeline, earliest, latest, max_count).await
}

/// Execute un pipeline deja analyse. `query` est le texte transmis aux pairs
/// du cluster.
pub(crate) async fn run_pipeline(
    store: &IndexStore,
    cluster: Option<&ClusterConfig>,
    query: &str,
    mut pipeline: urbex_core::spl::Pipeline,
    earliest: Option<String>,
    latest: Option<String>,
    max_count: usize,
) -> anyhow::Result<Vec<Event>> {
    appliquer_bornes(&mut pipeline, earliest.as_deref(), latest.as_deref());
    let mut events = urbex_core::spl::execute(store, &pipeline, max_count)?;

    // Recherche distribuee : le master interroge aussi ses pairs, selon le
    // facteur de recherche (SF). Les copies sont identiques, on deduplique.
    if let Some(cluster) = cluster {
        if cluster.is_master() && cluster.search_factor > 1 {
            let body = json!({
                "search": query,
                "max_count": max_count,
                "earliest": earliest,
                "latest": latest
            })
            .to_string();
            let wanted = cluster.search_factor.saturating_sub(1) as usize;
            let mut interroges = 0usize;
            // Un pair indisponible (arret pour mise a jour) est saute : on
            // poursuit avec les suivants jusqu'a obtenir SF - 1 reponses.
            for peer in &cluster.peers {
                if interroges >= wanted {
                    break;
                }
                match urbex_core::cluster::search_peer(peer, &body, cluster.secret.clone()) {
                    Ok(text) => {
                        interroges += 1;
                        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) {
                            if let Some(Value::Array(rows)) = map.get("results") {
                                for row in rows {
                                    if let Some(event) = event_from_json(row) {
                                        events.push(event);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => tracing::warn!("recherche sur le pair {peer} impossible : {e:#}"),
                }
            }
            // Tri et dedoublonnage sur (temps, brut) : les copies d'un meme
            // evenement sont identiques.
            events.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.raw.cmp(&b.raw)));
            events.dedup_by(|a, b| a.time == b.time && a.raw == b.raw);
        }
    }
    Ok(events)
}

/// Evenements qu'un pair du cluster rend a une recherche.
pub(crate) fn evenements_du_pair(cluster: &ClusterConfig, pair: &str, corps: &Value) -> anyhow::Result<Vec<Event>> {
    let texte = urbex_core::cluster::search_peer(pair, &corps.to_string(), cluster.secret.clone())?;
    let v: Value = serde_json::from_str(&texte)?;
    let lignes = v["results"].as_array().ok_or_else(|| anyhow::anyhow!("reponse illisible"))?;
    Ok(lignes.iter().filter_map(event_from_json).collect())
}

/// Ajoute les bornes temporelles (earliest / latest) a la recherche de
/// tete du pipeline.
///
/// Le moteur SPL lit les bornes comme des termes de la commande `search`
/// (`earliest=<epoch>`), appliques sur le champ `_time` par l'index. Un
/// pipeline qui ne commence pas par `search` (par exemple `| inputlookup`)
/// n'est pas temporel et reste inchange.
fn appliquer_bornes(
    pipeline: &mut urbex_core::spl::Pipeline,
    earliest: Option<&str>,
    latest: Option<&str>,
) {
    let mut termes: Vec<SearchTerm> = Vec::new();
    if let Some(ts) = earliest.and_then(urbex_core::time::parse_borne) {
        termes.push(SearchTerm {
            field: Some("earliest".into()),
            op: TermOp::Eq,
            value: ts.to_string(),
            group: 0,
        });
    }
    if let Some(ts) = latest.and_then(urbex_core::time::parse_borne) {
        termes.push(SearchTerm {
            field: Some("latest".into()),
            op: TermOp::Eq,
            value: ts.to_string(),
            group: 0,
        });
    }
    if termes.is_empty() {
        return;
    }
    if let Some(Command::Search { terms }) = pipeline.commands.first_mut() {
        terms.extend(termes);
    }
}

/// Reconstruit un evenement a partir de sa forme JSON plate (celle que
/// produit l'export JSON : `_time`, `_raw`, metadonnees puis champs).
fn event_from_json(value: &Value) -> Option<Event> {
    let obj = value.as_object()?;
    let mut fields = std::collections::BTreeMap::new();
    for (key, val) in obj {
        if matches!(
            key.as_str(),
            "_time" | "host" | "source" | "sourcetype" | "index" | "_raw"
        ) {
            continue;
        }
        fields.insert(key.clone(), FieldValue::from_json(val));
    }
    let text = |name: &str| {
        obj.get(name)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    Some(Event {
        time: obj.get("_time").and_then(|v| v.as_i64()).unwrap_or(0),
        index: text("index"),
        host: text("host"),
        source: text("source"),
        sourcetype: text("sourcetype"),
        raw: text("_raw"),
        fields,
    })
}

/// Corps de la requete de controle d'un job.
#[derive(Debug, Deserialize)]
struct JobControl {
    #[serde(default)]
    action: String,
}

/// Controle un job de recherche : annulation ou suppression.
async fn job_control(
    State(state): State<Arc<AppState>>,
    AxPath(sid): AxPath<String>,
    headers: HeaderMap,
    FormOrJson(form): FormOrJson<JobControl>,
) -> Response {
    let identity = match require(&state, &headers, "list_jobs") {
        Ok(id) => id,
        Err(response) => return response,
    };
    match form.action.as_str() {
        "cancel" | "stop" | "terminate" => {
            if state.jobs.cancel(&sid) {
                state.audit(
                    AuditEvent::new(&identity.username, "search", "cancelled").with_target(sid),
                );
                Json(json!({ "messages": [], "success": true })).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "messages": ["job not found or already finished"] })),
                )
                    .into_response()
            }
        }
        "delete" => {
            if state.jobs.delete(&sid) {
                state.audit(
                    AuditEvent::new(&identity.username, "search", "deleted").with_target(sid),
                );
                Json(json!({ "messages": [], "success": true })).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "messages": ["job not found"] })),
                )
                    .into_response()
            }
        }
        autre => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "messages": [format!("action inconnue « {autre} »")] })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct OutputMode {
    #[serde(default)]
    output_mode: Option<String>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    count: Option<usize>,
}

async fn job_status(
    State(state): State<Arc<AppState>>,
    AxPath(sid): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "list_jobs") {
        return response;
    }
    match state.jobs.get(&sid) {
        Some(job) => Json(json!({
            "entry": [{
                "sid": job.sid,
                "search": job.query,
                "status": match job.state {
                    JobState::Done => "FINISHED",
                    JobState::Failed => "FAILED",
                    JobState::Running => "RUNNING",
                    JobState::Cancelled => "CANCELLED",
                },
                "elapsed": job.elapsed_ms(),
                "result_count": job.events.len(),
                "error": job.error,
            }]
        }))
        .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": ["job not found"] })),
        )
            .into_response(),
    }
}

async fn job_results(
    State(state): State<Arc<AppState>>,
    AxPath(sid): AxPath<String>,
    Query(params): Query<OutputMode>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "search") {
        return response;
    }
    let Some(job) = state.jobs.get(&sid) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": ["job not found"] })),
        )
            .into_response();
    };
    let offset = params.offset.unwrap_or(0);
    let count = params.count.unwrap_or(30);
    let slice: Vec<&Event> = job.events.iter().skip(offset).take(count).collect();

    render_events(&slice, params.output_mode.as_deref())
}

/// Rend un jeu de resultats dans le format demande.
///
/// Le rendu est partage par les resultats de job et par l'export direct.
fn render_events(events: &[&Event], output_mode: Option<&str>) -> Response {
    match output_mode {
        Some("csv") => {
            // Le meme rendu que le CLI : en-tete puis une ligne par
            // resultat, avec tous les champs.
            let out = crate::csv::evenements_csv(events);
            ([(axum::http::header::CONTENT_TYPE, "text/csv")], out).into_response()
        }
        Some("xml") => {
            let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<results>\n");
            for e in events {
                out.push_str("  <event>\n");
                out.push_str(&format!("    <_time>{}</_time>\n", e.time));
                out.push_str(&format!("    <host>{}</host>\n", xml_echappe(&e.host)));
                out.push_str(&format!(
                    "    <source>{}</source>\n",
                    xml_echappe(&e.source)
                ));
                out.push_str(&format!(
                    "    <sourcetype>{}</sourcetype>\n",
                    xml_echappe(&e.sourcetype)
                ));
                out.push_str(&format!("    <index>{}</index>\n", xml_echappe(&e.index)));
                out.push_str(&format!("    <_raw>{}</_raw>\n", xml_echappe(&e.raw)));
                for (nom, valeur) in &e.fields {
                    let nom = xml_nom(nom);
                    out.push_str(&format!(
                        "    <{nom}>{}</{nom}>\n",
                        xml_echappe(&valeur.to_text())
                    ));
                }
                out.push_str("  </event>\n");
            }
            out.push_str("</results>\n");
            ([(axum::http::header::CONTENT_TYPE, "text/xml")], out).into_response()
        }
        _ => {
            let rows: Vec<Value> = events.iter().map(|e| evenement_vers_json(e)).collect();
            Json(json!({ "results": rows })).into_response()
        }
    }
}

/// Rend un evenement en objet JSON plat : les metadonnees (`_time`, `host`,
/// `source`, `sourcetype`, `index`, `_raw`) puis les champs extraits.
///
/// C'est la forme lue par `event_from_json` : la recherche distribuee et
/// l'export JSON partagent ainsi exactement le meme contrat.
fn evenement_vers_json(e: &Event) -> Value {
    let mut fields = serde_json::Map::new();
    fields.insert("_time".into(), json!(e.time));
    fields.insert("host".into(), json!(e.host));
    fields.insert("source".into(), json!(e.source));
    fields.insert("sourcetype".into(), json!(e.sourcetype));
    fields.insert("index".into(), json!(e.index));
    fields.insert("_raw".into(), json!(e.raw));
    for (k, v) in &e.fields {
        fields.insert(k.clone(), v.to_json());
    }
    Value::Object(fields)
}

/// Parametres d'une requete d'export.
#[derive(Debug, Default, Deserialize)]
struct ExportParams {
    /// Requete SPL a executer.
    #[serde(default)]
    search: String,
    #[serde(default)]
    earliest: Option<String>,
    #[serde(default)]
    latest: Option<String>,
    #[serde(default)]
    max_count: Option<usize>,
    /// Format de sortie : `csv` (defaut), `xml` ou `json`.
    #[serde(default)]
    output_mode: Option<String>,
}

/// Export d'une recherche : les resultats sont renvoyes directement.
///
/// Splunk fait couler la reponse au fur et a mesure que la recherche
/// avance ; ici la recherche est terminee avant que la reponse ne parte,
/// le contenu est donc complet d'un bloc.
async fn export_search(state: Arc<AppState>, params: ExportParams, headers: HeaderMap) -> Response {
    let identity = match require(&state, &headers, "search") {
        Ok(id) => id,
        Err(response) => return response,
    };
    if params.search.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "messages": ["missing search parameter"] })),
        )
            .into_response();
    }
    let max_count = params.max_count.unwrap_or(10_000);
    state.audit(
        AuditEvent::new(&identity.username, "search", "export").with_detail(params.search.clone()),
    );
    match run_search(
        &state.store,
        state.cluster.as_ref(),
        &params.search,
        params.earliest,
        params.latest,
        max_count,
    )
    .await
    {
        Ok(events) => {
            let refs: Vec<&Event> = events.iter().collect();
            // L'export renvoie du CSV par defaut, comme chez Splunk.
            let mode = params.output_mode.as_deref().unwrap_or("csv");
            render_events(&refs, Some(mode))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "messages": [e.to_string()] })),
        )
            .into_response(),
    }
}

/// Export par `GET`, comme le fait la ligne de commande Splunk.
async fn export_search_get(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ExportParams>,
    headers: HeaderMap,
) -> Response {
    export_search(state, params, headers).await
}

/// Export par `POST`, avec le corps de la requete en JSON.
///
/// Le corps JSON est le dernier extracteur : il consomme la requete.
async fn export_search_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(params): Json<ExportParams>,
) -> Response {
    export_search(state, params, headers).await
}

/// Echappe les caracteres reserves du XML.
fn xml_echappe(texte: &str) -> String {
    texte
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Transforme un nom de champ en nom XML valide.
fn xml_nom(nom: &str) -> String {
    let valide: String = nom
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if valide.is_empty() || valide.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{valide}")
    } else {
        valide
    }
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

async fn job_events(
    State(state): State<Arc<AppState>>,
    AxPath(sid): AxPath<String>,
    Query(params): Query<OutputMode>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require(&state, &headers, "search") {
        return response;
    }
    let Some(job) = state.jobs.get(&sid) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "messages": ["job not found"] })),
        )
            .into_response();
    };
    let offset = params.offset.unwrap_or(0);
    let count = params.count.unwrap_or(30);
    let rows: Vec<Value> = job
        .events
        .iter()
        .skip(offset)
        .take(count)
        .map(|e| json!({ "_time": e.time, "_raw": e.raw, "host": e.host }))
        .collect();
    Json(json!({ "results": rows })).into_response()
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
        .map(|e| {
            serde_json::from_str::<String>(e.get()).unwrap_or_else(|_| e.get().to_string())
        })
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

/// Recherche executee par un pair pour le compte du master.
async fn cluster_search(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ClusterSearch>,
) -> Response {
    if let Err(response) = require_cluster(&state, &headers, "search") {
        return response;
    }
    let mut pipeline = match urbex_core::spl::parse(&body.search) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "text": e.to_string(), "code": 1 })),
            )
                .into_response()
        }
    };
    appliquer_bornes(
        &mut pipeline,
        body.earliest.as_deref(),
        body.latest.as_deref(),
    );
    match urbex_core::spl::execute(
        state.store.as_ref(),
        &pipeline,
        body.max_count.unwrap_or(10_000),
    ) {
        // Meme forme plate que l'export JSON : le master sait relire ces
        // lignes avec event_from_json.
        Ok(events) => {
            let rows: Vec<Value> = events.iter().map(evenement_vers_json).collect();
            Json(json!({ "results": rows })).into_response()
        }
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

/// Requete de recherche interne (pair vers master).
#[derive(Debug, Deserialize)]
struct ClusterSearch {
    #[serde(default)]
    search: String,
    #[serde(default)]
    max_count: Option<usize>,
    /// Bornes temporelles transmises par le master.
    #[serde(default)]
    earliest: Option<String>,
    #[serde(default)]
    latest: Option<String>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn les_bornes_temporelles_entrent_dans_la_recherche_de_tete() {
        let mut p = urbex_core::spl::parse("search index=main | head 5").unwrap();
        appliquer_bornes(&mut p, Some("1700000000"), Some("now"));
        match &p.commands[0] {
            Command::Search { terms } => {
                assert!(terms
                    .iter()
                    .any(|t| t.field.as_deref() == Some("earliest") && t.value == "1700000000000"));
                assert!(terms.iter().any(|t| t.field.as_deref() == Some("latest")));
            }
            autre => panic!("commande de tete inattendue : {autre:?}"),
        }
        // Un pipeline qui ne commence pas par une recherche n'est pas
        // temporel : il reste inchange.
        let mut p = urbex_core::spl::parse("| stats count").unwrap();
        let avant = p.commands.len();
        appliquer_bornes(&mut p, Some("1700000000"), None);
        assert_eq!(p.commands.len(), avant);
        assert!(matches!(p.commands[0], Command::Stats { .. }));
    }

    #[test]
    fn un_evenement_fait_un_aller_retour_json_plat() {
        let mut champs = BTreeMap::new();
        champs.insert("status".to_string(), FieldValue::Num(200.0));
        champs.insert("uri".to_string(), FieldValue::Str("/index.html".into()));
        champs.insert(
            "tags".to_string(),
            FieldValue::Multi(vec![
                FieldValue::Str("a".into()),
                FieldValue::Str("b".into()),
            ]),
        );
        let e = Event {
            time: 1_700_000_000_000,
            index: "main".into(),
            host: "web01".into(),
            source: "access.log".into(),
            sourcetype: "access".into(),
            raw: "GET /index.html 200".into(),
            fields: champs,
        };
        let v = evenement_vers_json(&e);
        let relu = event_from_json(&v).expect("relecture");
        assert_eq!(relu.time, e.time);
        assert_eq!(relu.index, "main");
        assert_eq!(relu.host, "web01");
        assert_eq!(relu.raw, e.raw);
        assert_eq!(relu.field_num("status"), Some(200.0));
        assert_eq!(relu.field_text("uri").as_deref(), Some("/index.html"));
        // Un champ multi-valeur traverse le JSON plat sans etre aplatit.
        assert_eq!(relu.field("tags"), e.fields.get("tags").cloned());
    }
}

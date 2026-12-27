//! API REST compatible Splunk : prefixe /services, authentification par
//! cle de session, jobs de recherche asynchrones, points de collecte HEC.

use axum::extract::{Form, Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use urbex_core::audit::{AuditEvent, AuditLog};
use urbex_core::auth::{AuthStore, Identity};
use urbex_core::cluster::ClusterConfig;
use urbex_core::event::{Event, FieldValue};
use urbex_core::index::IndexStore;
use urbex_core::ingest::{EventMeta, IngestPipeline, RawLine};
use urbex_core::spl::{Backend, SearchRequest};

use crate::jobs::{JobManager, JobState};

/// Etat partage par les handlers.
pub struct AppState {
    pub store: Arc<IndexStore>,
    pub pipeline: Arc<IngestPipeline>,
    pub jobs: Arc<JobManager>,
    /// Cle de session -> nom de compte connecte.
    pub sessions: Arc<Mutex<HashMap<String, String>>>,
    /// Comptes, roles et capacites.
    pub auth: Arc<AuthStore>,
    /// Journal d'audit, si le fichier est accessible.
    pub audit: Option<Arc<AuditLog>>,
    /// Jeton exige par la collecte HEC, s'il est configure.
    pub hec_token: Option<String>,
    pub started: i64,
    pub hec_counter: AtomicU64,
    /// Configuration du cluster, si le noeud en fait partie.
    pub cluster: Option<ClusterConfig>,
}

impl AppState {
    pub fn new(
        store: Arc<IndexStore>,
        pipeline: Arc<IngestPipeline>,
        jobs: Arc<JobManager>,
        cluster: Option<ClusterConfig>,
        auth: Arc<AuthStore>,
        audit: Option<Arc<AuditLog>>,
        hec_token: Option<String>,
    ) -> Arc<AppState> {
        Arc::new(AppState {
            store,
            pipeline,
            jobs,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            auth,
            audit,
            hec_token,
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
        .route("/services/auth/users", get(list_users))
        .route("/services/auth/roles", get(list_roles))
        .route("/services/audit/events", get(list_audit_events))
        .route("/services/server/info", get(server_info))
        .route("/services/server/status", get(server_status))
        .route("/services/data/indexes", get(list_indexes))
        .route("/services/data/indexes/{name}/fields", get(index_fields))
        .route("/services/data/indexes/{name}/buckets", get(index_buckets))
        .route("/services/search/jobs", get(list_jobs).post(submit_job))
        .route("/services/search/jobs/{sid}", get(job_status))
        .route("/services/search/jobs/{sid}/results", get(job_results))
        .route("/services/search/jobs/{sid}/events", get(job_events))
        .route("/services/collector/event", post(hec_event))
        .route("/services/collector/batch", post(hec_batch))
        .route("/services/collector/raw", post(hec_raw))
        .route("/services/collector/health", get(hec_health))
        .route("/services/collector/ack", post(hec_ack))
        .route("/services/cluster/replicate/{index}/{bucket}", post(cluster_replicate))
        .route("/services/cluster/search", post(cluster_search))
        .route("/services/cluster/peers", get(cluster_peers))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct LoginForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

async fn login(
    State(state): State<Arc<AppState>>,
    Form(form): Form<LoginForm>,
) -> Response {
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
            let key = format!("{:032x}", state.hec_counter.fetch_add(1, Ordering::SeqCst) + 1);
            let key = format!("{key}{:016x}", chrono::Utc::now().timestamp_millis());
            state
                .sessions
                .lock()
                .unwrap()
                .insert(key.clone(), form.username.clone());
            state.audit(
                AuditEvent::new(&form.username, "login", "success")
                    .with_detail(format!("session {key}")),
            );
            Json(json!({
                "sessionKey": key,
                "username": id.username,
                "capabilities": id.capabilities,
            }))
            .into_response()
        }
        Err(e) => {
            state.audit(
                AuditEvent::new(&form.username, "login", "failure")
                    .with_detail(e.to_string()),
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
        if let Some(username) = removed {
            state.audit(AuditEvent::new(&username, "logout", "success"));
        }
    }
    Json(json!({ "messages": [], "success": true })).into_response()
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
fn identity(state: &AppState, headers: &HeaderMap) -> Option<Identity> {
    let key = session_key(headers)?;
    let username = state.sessions.lock().unwrap().get(&key).cloned()?;
    Some(state.auth.effective_identity(&username))
}

/// Exige une capacite precise. Renvoie 401 si la session est absente ou
/// invalide, 403 si la session est valide mais le compte n'a pas le droit.
fn require(state: &AppState, headers: &HeaderMap, capability: &str) -> Result<Identity, Response> {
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

/// Reponse 401 homogeneous pour les routes protegees.
fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({ "messages": ["unauthorized"] }))).into_response()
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
            "status": match j.state { JobState::Done => "FINISHED", JobState::Failed => "FAILED", JobState::Running => "RUNNING" },
            "elapsed": j.elapsed_ms(),
        })).collect::<Vec<Value>>()
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct SubmitJob {
    #[serde(default)]
    search: String,
    #[serde(default)]
    earliest: Option<String>,
    #[serde(default)]
    latest: Option<String>,
    #[serde(default)]
    max_count: Option<usize>,
}

async fn submit_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(form): Json<SubmitJob>,
) -> Response {
    let identity = match require(&state, &headers, "search") {
        Ok(id) => id,
        Err(response) => return response,
    };
    let job = state.jobs.create(&form.search);
    let sid = job.sid.clone();
    let sid_response = sid.clone();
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

    tokio::spawn(async move {
        let outcome = run_search(
            &store,
            state.cluster.as_ref(),
            &search,
            earliest,
            latest,
            max_count,
        )
        .await;
        match outcome {
            Ok(events) => {
                state.audit(
                    AuditEvent::new(&identity.username, "search", "success")
                        .with_target(sid.clone())
                        .with_detail(format!("{} evenement(s)", events.len())),
                );
                jobs.finish(&sid, events, None)
            }
            Err(e) => {
                state.audit(
                    AuditEvent::new(&identity.username, "search", "failure")
                        .with_target(sid.clone())
                        .with_detail(e.to_string()),
                );
                jobs.finish(&sid, Vec::new(), Some(e.to_string()))
            }
        }
    });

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
    let mut req = SearchRequest {
        limit: max_count,
        ..Default::default()
    };
    if let Some(ts) = earliest.as_deref().and_then(urbex_core::time::parse_timestamp) {
        req.earliest = Some(ts);
    }
    if let Some(ts) = latest.as_deref().and_then(urbex_core::time::parse_timestamp) {
        req.latest = Some(ts);
    }
    let mut events = urbex_core::spl::execute(store, &pipeline, max_count)?;

    // Recherche distribuee : le master interroge aussi ses pairs, selon le
    // facteur de recherche (SF). Les copies sont identiques, on deduplique.
    if let Some(cluster) = cluster {
        if cluster.is_master() && cluster.search_factor > 1 {
            let body = json!({ "search": query, "max_count": max_count }).to_string();
            let wanted = cluster.search_factor.saturating_sub(1) as usize;
            for peer in cluster.peers.iter().take(wanted) {
                match urbex_core::cluster::search_peer(peer, &body, None) {
                    Ok(text) => {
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
            events.sort_by(|a, b| b.time.cmp(&a.time));
            events.dedup_by(|a, b| a.time == b.time && a.raw == b.raw);
        }
    }
    Ok(events)
}

/// Reconstruit un evenement a partir de sa forme JSON.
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
        let fv = match val {
            Value::String(s) => FieldValue::Str(s.clone()),
            Value::Number(n) => FieldValue::Num(n.as_f64().unwrap_or(0.0)),
            Value::Bool(b) => FieldValue::Bool(*b),
            _ => FieldValue::Null,
        };
        fields.insert(key.clone(), fv);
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
                "status": match job.state { JobState::Done => "FINISHED", JobState::Failed => "FAILED", JobState::Running => "RUNNING" },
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

    match params.output_mode.as_deref() {
        Some("csv") => {
            let mut out = String::new();
            for e in &slice {
                out.push_str(&format!(
                    "{},{},{},{}\n",
                    e.time,
                    e.host,
                    e.sourcetype,
                    e.raw.replace('\n', " ")
                ));
            }
            ([(axum::http::header::CONTENT_TYPE, "text/csv")], out).into_response()
        }
        _ => {
            let rows: Vec<Value> = slice
                .iter()
                .map(|e| {
                    let mut fields = serde_json::Map::new();
                    fields.insert("_time".into(), json!(e.time));
                    fields.insert("host".into(), json!(e.host));
                    fields.insert("source".into(), json!(e.source));
                    fields.insert("sourcetype".into(), json!(e.sourcetype));
                    fields.insert("index".into(), json!(e.index));
                    fields.insert("_raw".into(), json!(e.raw));
                    for (k, v) in &e.fields {
                        let value = match v {
                            FieldValue::Str(s) => json!(s),
                            FieldValue::Num(n) => json!(n),
                            FieldValue::Bool(b) => json!(b),
                            FieldValue::Null => Value::Null,
                        };
                        fields.insert(k.clone(), value);
                    }
                    Value::Object(fields)
                })
                .collect();
            Json(json!({ "results": rows })).into_response()
        }
    }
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
    event: Option<String>,
    #[serde(default)]
    fields: Option<HashMap<String, Value>>,
}

/// Convertit un evenement HEC en ligne a indexer.
fn hec_to_line(body: &HecEvent) -> RawLine {
    let raw = body.event.clone().unwrap_or_default();
    let meta = EventMeta {
        index: body.index.clone().unwrap_or_else(|| "main".into()),
        host: body.host.clone().unwrap_or_default(),
        source: body.source.clone().unwrap_or_default(),
        sourcetype: body.sourcetype.clone().unwrap_or_default(),
    };
    let mut fields: HashMap<String, Value> = body.fields.clone().unwrap_or_default();
    if let Some(t) = body.time {
        fields.insert("_time".into(), json!(t));
    }
    let text = if fields.is_empty() {
        raw
    } else {
        serde_json::to_string(&json!({
            "event": raw,
            "fields": fields,
        }))
        .unwrap_or(raw)
    };
    RawLine { text, meta }
}

/// Verifie le jeton de collecte HEC. Quand aucun jeton n'est configure,
/// la collecte est ouverte (comme un indexeur Splunk sans jeton).
fn hec_authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(expected) = &state.hec_token else {
        return true;
    };
    session_key(headers).map(|k| &k == expected).unwrap_or(false)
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
    Json(body): Json<HecEvent>,
) -> Response {
    if let Some(response) = hec_guard(&state, &headers) {
        return response;
    }
    if state.pipeline.submit(hec_to_line(&body)).await.is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "text": "pipeline unavailable", "code": 1 })),
        )
            .into_response();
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
    state.audit(
        AuditEvent::new("anonymous", "ingest", "success")
            .with_target("hec/batch")
            .with_detail(format!("{accepted} evenement(s)")),
    );
    Json(json!({ "text": "Success", "code": 0, "accepted": accepted })).into_response()
}

async fn hec_raw(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Some(response) = hec_guard(&state, &headers) {
        return response;
    }
    let meta = EventMeta::default();
    let mut count = 0usize;
    for line in body.lines() {
        if line.is_empty() {
            continue;
        }
        let _ = state
            .pipeline
            .submit(RawLine {
                text: line.to_string(),
                meta: meta.clone(),
            })
            .await;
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
    if let Err(response) = require(&state, &headers, "edit_server_config") {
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
    if let Err(response) = require(&state, &headers, "search") {
        return response;
    }
    let pipeline = match urbex_core::spl::parse(&body.search) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "text": e.to_string(), "code": 1 })),
            )
                .into_response()
        }
    };
    match urbex_core::spl::execute(
        state.store.as_ref(),
        &pipeline,
        body.max_count.unwrap_or(10_000),
    ) {
        Ok(events) => Json(json!({ "results": events })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "text": e.to_string(), "code": 1 })),
        )
            .into_response(),
    }
}

/// Pairs connus du cluster.
async fn cluster_peers(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(response) = require(&state, &headers, "list_server_info") {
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

/// Requete de recherche interne (pair vers master).
#[derive(Debug, Deserialize)]
struct ClusterSearch {
    #[serde(default)]
    search: String,
    #[serde(default)]
    max_count: Option<usize>,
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

/// Taches de maintenance : roulement des buckets et rotation des retention.
pub async fn maintenance(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    loop {
        ticker.tick().await;
        for name in state.store.index_names() {
            let _ = state.store.age_buckets(&name);
        }
        let _ = state.store.commit();
    }
}

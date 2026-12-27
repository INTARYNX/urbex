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
    pub sessions: Arc<Mutex<HashMap<String, String>>>,
    pub started: i64,
    pub hec_counter: AtomicU64,
}

impl AppState {
    pub fn new(
        store: Arc<IndexStore>,
        pipeline: Arc<IngestPipeline>,
        jobs: Arc<JobManager>,
    ) -> Arc<AppState> {
        Arc::new(AppState {
            store,
            pipeline,
            jobs,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            started: chrono::Utc::now().timestamp_millis(),
            hec_counter: AtomicU64::new(0),
        })
    }
}

/// Router de l'API.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/services/auth/login", post(login))
        .route("/services/auth/logout", post(logout))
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
        .with_state(state)
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct LoginForm {
    #[serde(default)]
    username: String,
    /// Le mot de passe est lu pour la compatibilite de la forme ; la version 0
    /// n'authentifie pas encore le compte.
    #[serde(default)]
    password: String,
}

async fn login(
    State(state): State<Arc<AppState>>,
    Form(form): Form<LoginForm>,
) -> Response {
    // Version 0 : un seul compte implicite ; la cle de session est opaque.
    let key = format!("{:032x}", state.hec_counter.fetch_add(1, Ordering::SeqCst) + 1);
    let key = format!("{key}{:016x}", chrono::Utc::now().timestamp_millis());
    state
        .sessions
        .lock()
        .unwrap()
        .insert(key.clone(), form.username.clone());
    Json(json!({ "sessionKey": key })).into_response()
}

async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(key) = session_key(&headers) {
        state.sessions.lock().unwrap().remove(&key);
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

/// Verifie la presence d'une cle de session valide.
fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    match session_key(headers) {
        Some(k) => state.sessions.lock().unwrap().contains_key(&k),
        None => false,
    }
}

/// Reponse 401 homogeneous pour les routes protegees.
fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({ "messages": ["unauthorized"] }))).into_response()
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
    if !authorized(&state, &headers) {
        return unauthorized();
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
    if !authorized(&state, &headers) {
        return unauthorized();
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
    if !authorized(&state, &headers) {
        return unauthorized();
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
    if !authorized(&state, &headers) {
        return unauthorized();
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
    if !authorized(&state, &headers) {
        return unauthorized();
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
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    let job = state.jobs.create(&form.search);
    let sid = job.sid.clone();
    let sid_response = sid.clone();
    let store = state.store.clone();
    let jobs = state.jobs.clone();
    let search = form.search.clone();
    let earliest = form.earliest.clone();
    let latest = form.latest.clone();
    let max_count = form.max_count.unwrap_or(10_000);

    tokio::spawn(async move {
        let outcome = run_search(&store, &search, earliest, latest, max_count).await;
        match outcome {
            Ok(events) => jobs.finish(&sid, events, None),
            Err(e) => jobs.finish(&sid, Vec::new(), Some(e.to_string())),
        }
    });

    (StatusCode::CREATED, Json(json!({ "sid": sid_response }))).into_response()
}

/// Execute une recherche SPL : parsing, puis execution sur l'index.
async fn run_search(
    store: &IndexStore,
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
    let events = urbex_core::spl::execute(store, &pipeline, max_count)?;
    Ok(events)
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
    if !authorized(&state, &headers) {
        return unauthorized();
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
    if !authorized(&state, &headers) {
        return unauthorized();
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
    if !authorized(&state, &headers) {
        return unauthorized();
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

async fn hec_event(State(state): State<Arc<AppState>>, Json(body): Json<HecEvent>) -> Response {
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
async fn hec_batch(State(state): State<Arc<AppState>>, Json(body): Json<Vec<HecEvent>>) -> Response {
    let mut accepted = 0usize;
    for event in &body {
        if state.pipeline.submit(hec_to_line(event)).await.is_ok() {
            accepted += 1;
        }
    }
    Json(json!({ "text": "Success", "code": 0, "accepted": accepted })).into_response()
}

async fn hec_raw(State(state): State<Arc<AppState>>, body: String) -> Response {
    let meta = EventMeta::default();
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
    }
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

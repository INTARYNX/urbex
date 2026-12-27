//! API de recherche de Splunk : `/services/search/jobs` et sa version v2,
//! servies par les memes fonctions.
//!
//! L'etat d'un job est toujours rendu en JSON. Pour les resultats, l'export
//! et les erreurs, `output_mode` choisit la forme ; sans lui c'est du XML,
//! comme chez Splunk.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{Form, Path as AxPath, Query, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use urbex_core::audit::AuditEvent;
use urbex_core::backend::{Backend, SearchRequest};
use urbex_core::event::Event;
use urbex_core::splunk::{self as moteur, Periode, Resultat, MAX_EVENEMENTS};

use crate::api::{require, AppState};
use crate::jobs::{Job, JobState, TTL_MS};
use crate::rendu::{xml, Rendu};

/// Nombre d'evenements examines pour le resume des champs.
const MAX_RESUME: usize = 50_000;

type Params = HashMap<String, String>;
type App = State<Arc<AppState>>;

pub fn router(app: Arc<AppState>) -> Router {
    let mut routes = Router::new();
    for base in ["/services/search/jobs", "/services/search/v2/jobs"] {
        let r = |suite: &str| format!("{base}{suite}");
        routes = routes
            .route(base, get(lister).post(soumettre))
            .route(&r("/export"), post(exporter))
            .route(&r("/{sid}"), get(etat).delete(supprimer))
            .route(&r("/{sid}/control"), post(controler))
            .route(&r("/{sid}/events"), get(evenements))
            .route(&r("/{sid}/results"), get(resultats))
            .route(&r("/{sid}/summary"), get(resume));
    }
    routes.with_state(app)
}

// -------------------------------------------------------------- reponses

fn mode(params: &Params) -> &str {
    params.get("output_mode").map_or("xml", String::as_str)
}

fn message(code: StatusCode, genre: &str, texte: &str, params: &Params) -> Response {
    if mode(params) == "json" {
        return (
            code,
            Json(json!({ "messages": [{ "type": genre, "text": texte }] })),
        )
            .into_response();
    }
    let corps = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<response>\n  <messages>\n    \
         <msg type=\"{genre}\">{}</msg>\n  </messages>\n</response>\n",
        xml(texte).replace("&apos;", "'")
    );
    (code, [(CONTENT_TYPE, "text/xml; charset=UTF-8")], corps).into_response()
}

fn refus(texte: &str, params: &Params) -> Response {
    message(StatusCode::BAD_REQUEST, "FATAL", texte, params)
}

fn sid_inconnu(params: &Params) -> Response {
    message(StatusCode::NOT_FOUND, "FATAL", "Unknown sid.", params)
}

fn rendre(rendu: &Rendu, export: bool, params: &Params) -> Response {
    let (genre, corps) = match mode(params) {
        "json" if export => ("application/json; charset=UTF-8", rendu.json_lignes()),
        "json" => return Json(rendu.json()).into_response(),
        "csv" => ("text/csv; charset=UTF-8", rendu.csv()),
        "xml" => ("text/xml; charset=UTF-8", rendu.xml()),
        "raw" => ("text/plain; charset=UTF-8", rendu.brut()),
        autre => {
            return refus(
                &format!("Unsupported output_mode '{autre}': use csv, json, raw or xml."),
                params,
            )
        }
    };
    ([(CONTENT_TYPE, genre)], corps).into_response()
}

/// `offset` et `count` ; `count=0` signifie « tout », comme chez Splunk.
fn tranche(params: &Params, defaut: usize) -> (usize, usize) {
    let lire = |nom: &str| params.get(nom).and_then(|v| v.parse::<usize>().ok());
    let count = match lire("count").unwrap_or(defaut) {
        0 => usize::MAX,
        n => n,
    };
    (lire("offset").unwrap_or(0), count)
}

// ------------------------------------------------------------- execution

/// Magasin local, complete par les pairs du cluster selon le facteur de
/// recherche. Les copies d'un meme evenement sont dedoublonnees.
struct Grappe(Arc<AppState>);

impl Backend for Grappe {
    fn context(&self) -> Option<Arc<urbex_core::context::SplContext>> {
        self.0.store.context()
    }

    fn collect(&self, index: &str, events: &[Event]) -> anyhow::Result<()> {
        self.0.store.collect(index, events)
    }

    fn search(&self, req: &SearchRequest) -> anyhow::Result<Vec<Event>> {
        let mut events = self.0.store.search(req)?;
        let Some(cluster) = self
            .0
            .cluster
            .as_ref()
            .filter(|c| c.is_master() && c.search_factor > 1)
        else {
            return Ok(events);
        };
        // Les pairs rendent leurs evenements ; le filtrage fin et les
        // statistiques se font ici, sur l'ensemble. Un pair indisponible est
        // saute, jusqu'a obtenir SF - 1 reponses.
        let mut manquants = cluster.search_factor as usize - 1;
        for pair in &cluster.peers {
            if manquants == 0 {
                break;
            }
            match urbex_core::cluster::search_peer(pair, req, cluster.secret.clone()) {
                Ok(mut recus) => {
                    manquants -= 1;
                    events.append(&mut recus);
                }
                Err(e) => tracing::warn!("recherche sur le pair {pair} impossible : {e:#}"),
            }
        }
        events.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.raw.cmp(&b.raw)));
        events.dedup_by(|a, b| a.time == b.time && a.raw == b.raw);
        Ok(events)
    }
}

/// Execute une recherche hors du fil asynchrone.
pub async fn executer(
    app: Arc<AppState>,
    requete: String,
    earliest: String,
    latest: String,
) -> Result<Resultat, String> {
    tokio::task::spawn_blocking(move || {
        let periode = Periode::lire(&earliest, &latest);
        moteur::executer(&Grappe(app), &requete, periode, MAX_EVENEMENTS).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("recherche interrompue : {e}"))?
}

/// Execute la recherche d'un compte et trace son issue.
async fn executer_pour(
    app: Arc<AppState>,
    compte: String,
    cible: String,
    params: Params,
) -> Result<Resultat, String> {
    let lire = |nom: &str| params.get(nom).cloned().unwrap_or_default();
    let issue = executer(
        app.clone(),
        lire("search"),
        lire("earliest_time"),
        lire("latest_time"),
    )
    .await;
    let trace = match &issue {
        Ok(r) => AuditEvent::new(&compte, "search", "success")
            .with_detail(format!("{} resultat(s)", r.lignes.len())),
        Err(e) => AuditEvent::new(&compte, "search", "failure").with_detail(e.clone()),
    };
    app.audit(trace.with_target(cible));
    issue
}

/// Compte autorise a chercher, et requete verifiee.
fn recevoir(app: &AppState, headers: &HeaderMap, params: &Params) -> Result<String, Response> {
    let id = require(app, headers, "search")?;
    let requete = params.get("search").map(|s| s.trim()).unwrap_or("");
    if requete.is_empty() {
        return Err(refus(
            "The required 'search' parameter is not specified.",
            params,
        ));
    }
    moteur::verifier(requete).map_err(|e| refus(&e.to_string(), params))?;
    Ok(id.username)
}

async fn soumettre(State(app): App, headers: HeaderMap, Form(params): Form<Params>) -> Response {
    let compte = match recevoir(&app, &headers, &params) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let execution = params.get("exec_mode").cloned().unwrap_or_default();
    if execution == "oneshot" {
        return match executer_pour(app, compte, "oneshot".into(), params.clone()).await {
            Ok(r) => {
                let (debut, nombre) = tranche(&params, 100);
                rendre(&Rendu::tranche(&r, debut, nombre), false, &params)
            }
            Err(e) => refus(&e, &params),
        };
    }

    let requete = params["search"].clone();
    let sid = app.jobs.create(&requete).sid.clone();
    app.audit(
        AuditEvent::new(&compte, "search", "submitted")
            .with_target(sid.clone())
            .with_detail(requete),
    );
    let tache = tokio::spawn({
        let (app, sid, params) = (app.clone(), sid.clone(), params.clone());
        async move {
            let issue = executer_pour(app.clone(), compte, sid.clone(), params).await;
            app.jobs.finish(&sid, issue);
        }
    });
    app.jobs.attach(&sid, tache.abort_handle());
    if execution == "blocking" {
        let _ = tache.await;
    }
    if mode(&params) == "json" {
        return (StatusCode::CREATED, Json(json!({ "sid": sid }))).into_response();
    }
    let corps = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<response>\n  <sid>{sid}</sid>\n</response>\n"
    );
    (
        StatusCode::CREATED,
        [(CONTENT_TYPE, "text/xml; charset=UTF-8")],
        corps,
    )
        .into_response()
}

/// Recherche sans job. Splunk envoie les lignes au fil de l'eau ; urbex
/// repond quand la recherche est finie.
async fn exporter(State(app): App, headers: HeaderMap, Form(params): Form<Params>) -> Response {
    let compte = match recevoir(&app, &headers, &params) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match executer_pour(app, compte, "export".into(), params.clone()).await {
        Ok(r) => rendre(&Rendu::export(&r), true, &params),
        Err(e) => refus(&e, &params),
    }
}

// ------------------------------------------------------------------ jobs

fn entree(job: &Job) -> Value {
    let transformante = moteur::est_transformante(&job.query);
    let (lus, lignes) = job
        .resultat
        .as_ref()
        .map_or((0, 0), |r| (r.evenements, r.lignes.len()));
    let mut messages: Vec<Value> = job
        .error
        .iter()
        .map(|e| json!({ "type": "FATAL", "text": e }))
        .collect();
    let mut avertir = |texte: String| messages.push(json!({ "type": "WARN", "text": texte }));
    if job.resultat.as_ref().is_some_and(|r| r.tronque) {
        avertir(format!(
            "Resultat partiel : la recherche s'est arretee a {MAX_EVENEMENTS} evenements."
        ));
    }
    if job.state == JobState::Finalized {
        avertir("Recherche arretee avant la fin : aucun resultat n'est conserve.".into());
    }
    let termine = job.state != JobState::Running;
    json!({
        "name": job.query,
        "content": {
            "sid": job.sid,
            "search": job.query,
            "dispatchState": match job.state {
                JobState::Running => "RUNNING",
                JobState::Failed => "FAILED",
                JobState::Done | JobState::Finalized => "DONE",
            },
            "isDone": termine,
            "isFailed": job.state == JobState::Failed,
            "isFinalized": job.state == JobState::Finalized,
            "isPaused": false,
            "isSaved": false,
            "doneProgress": if termine { 1.0 } else { 0.0 },
            "reportSearch": if transformante { job.query.as_str() } else { "" },
            "eventCount": lus,
            "resultCount": lignes,
            "runDuration": job.elapsed_ms() as f64 / 1000.0,
            "ttl": TTL_MS / 1000,
            "messages": messages,
        },
    })
}

async fn lister(State(app): App, Query(params): Query<Params>, headers: HeaderMap) -> Response {
    if let Err(r) = require(&app, &headers, "list_jobs") {
        return r;
    }
    let jobs = app.jobs.list();
    let (debut, nombre) = tranche(&params, 0);
    let entrees: Vec<Value> = jobs
        .iter()
        .skip(debut)
        .take(nombre)
        .map(|j| entree(j))
        .collect();
    let par_page = if nombre == usize::MAX { 0 } else { nombre };
    Json(json!({
        "entry": entrees,
        "paging": { "total": jobs.len(), "perPage": par_page, "offset": debut },
    }))
    .into_response()
}

async fn etat(
    State(app): App,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require(&app, &headers, "search") {
        return r;
    }
    match app.jobs.get(&sid) {
        Some(job) => Json(json!({ "entry": [entree(&job)] })).into_response(),
        None => sid_inconnu(&params),
    }
}

fn annuler(app: &AppState, compte: &str, sid: String, params: &Params) -> Response {
    if !app.jobs.delete(&sid) {
        return sid_inconnu(params);
    }
    app.audit(AuditEvent::new(compte, "search", "cancelled").with_target(sid));
    message(StatusCode::OK, "INFO", "Search job cancelled.", params)
}

async fn supprimer(
    State(app): App,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    match require(&app, &headers, "search") {
        Ok(id) => annuler(&app, &id.username, sid, &params),
        Err(r) => r,
    }
}

async fn controler(
    State(app): App,
    AxPath(sid): AxPath<String>,
    headers: HeaderMap,
    Form(params): Form<Params>,
) -> Response {
    let id = match require(&app, &headers, "search") {
        Ok(id) => id,
        Err(r) => return r,
    };
    // La lecture suffit a prolonger la vie du job.
    if app.jobs.get(&sid).is_none() {
        return sid_inconnu(&params);
    }
    let fait = |texte: &str| message(StatusCode::OK, "INFO", texte, &params);
    match params.get("action").map_or("", String::as_str) {
        "cancel" => annuler(&app, &id.username, sid, &params),
        "finalize" => {
            app.jobs.finalize(&sid);
            app.audit(AuditEvent::new(&id.username, "search", "finalized").with_target(sid));
            fait("Search job finalized.")
        }
        "touch" => fait("Search job touched."),
        a @ ("pause" | "unpause" | "setttl" | "setpriority" | "save" | "unsave"
        | "enablepreview" | "disablepreview") => {
            refus(&format!("Action '{a}' is not supported by urbex."), &params)
        }
        _ => refus("Unknown action.", &params),
    }
}

/// Resultat d'un job termine, ou la reponse a rendre a la place.
fn termine(app: &AppState, sid: &str, params: &Params) -> Result<Arc<Resultat>, Response> {
    let job = app.jobs.get(sid).ok_or_else(|| sid_inconnu(params))?;
    match (&job.resultat, &job.error) {
        (Some(r), _) => Ok(r.clone()),
        (None, Some(e)) => Err(refus(e, params)),
        // Splunk repond 204 tant que la recherche tourne.
        _ if job.state == JobState::Running => Err(StatusCode::NO_CONTENT.into_response()),
        _ => Ok(Arc::default()),
    }
}

async fn evenements(
    State(app): App,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require(&app, &headers, "search") {
        return r;
    }
    match termine(&app, &sid, &params) {
        // Une recherche statistique ne garde pas ses evenements.
        Ok(r) if r.transformante => {
            rendre(&Rendu::tranche(&Resultat::default(), 0, 0), false, &params)
        }
        Ok(r) => {
            let (debut, nombre) = tranche(&params, 100);
            rendre(&Rendu::tranche(&r, debut, nombre), false, &params)
        }
        Err(r) => r,
    }
}

async fn resultats(
    State(app): App,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require(&app, &headers, "search") {
        return r;
    }
    match termine(&app, &sid, &params) {
        Ok(r) => {
            let (debut, nombre) = tranche(&params, 100);
            rendre(&Rendu::tranche(&r, debut, nombre), false, &params)
        }
        Err(r) => r,
    }
}

/// Champs observes : effectif, valeurs distinctes et plus frequentes.
async fn resume(
    State(app): App,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require(&app, &headers, "search") {
        return r;
    }
    let r = match termine(&app, &sid, &params) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let tete = params
        .get("top_count")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10usize);
    let frequence = params
        .get("min_freq")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0f64);

    let total = r.lignes.len().min(MAX_RESUME);
    let mut champs: BTreeMap<&str, HashMap<String, usize>> = BTreeMap::new();
    for l in r.lignes.iter().take(MAX_RESUME) {
        for (nom, v) in l.iter().filter(|(n, _)| !n.starts_with('_')) {
            for v in v.valeurs().into_iter().filter(|v| !v.is_empty()) {
                *champs.entry(nom).or_default().entry(v).or_default() += 1;
            }
        }
    }
    let mut sortie = Map::new();
    for (nom, valeurs) in champs {
        let effectif: usize = valeurs.values().sum();
        if (effectif as f64) < frequence * total as f64 {
            continue;
        }
        let distinctes = valeurs.len();
        let mut modes: Vec<(String, usize)> = valeurs.into_iter().collect();
        modes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        modes.truncate(tete);
        sortie.insert(
            nom.to_string(),
            json!({
                "count": effectif,
                "distinct_count": distinctes,
                "modes": modes.iter().map(|(v, n)| json!({ "value": v, "count": n })).collect::<Vec<_>>(),
            }),
        );
    }
    Json(json!({ "event_count": r.lignes.len(), "fields": sortie })).into_response()
}

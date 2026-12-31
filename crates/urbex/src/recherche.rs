//! Splunk's search API: `/services/search/jobs` and its v2 version, served by the
//! same functions.
//!
//! `output_mode` chooses the form; without it, it is XML, as in Splunk.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use axum::extract::{Path as AxPath, State};
use axum::http::{header::CONTENT_TYPE, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use tokio::task::JoinHandle;
use urbex_core::audit::AuditEvent;
use urbex_core::auth::Identity;
use urbex_core::config::ConfTree;
use urbex_core::langage::{self as moteur, Periode, Resultat, MAX_EVENEMENTS};
use urbex_core::time::{au_fuseau, Fuseau};

use crate::api::AppState;
use crate::jobs::{Job, JobState};
use crate::noeud::Grappe;
use crate::rendu::{messages, Rendu};
use crate::rest::{message, mode, Appel, Entree, Params, Reponse};

/// Number of events examined for the summary of fields.
const MAX_RESUME: usize = 50_000;

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    let mut routes = Router::new();
    for base in ["/services/search/jobs", "/services/search/v2/jobs"] {
        let r = |suite: &str| format!("{base}{suite}");
        routes = routes
            .route(base, get(lister).post(soumettre))
            .route(&r("/export"), get(exporter).post(exporter))
            .route(&r("/{sid}"), get(etat).delete(supprimer))
            .route(&r("/{sid}/control"), post(controler))
            .route(&r("/{sid}/events"), get(evenements))
            .route(&r("/{sid}/results"), get(resultats))
            .route(&r("/{sid}/summary"), get(resume));
    }
    routes.route("/services/search/v2/jobs/{sid}/results", post(post_traiter))
}

// -------------------------------------------------------------- reponses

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

/// `offset` and `count`; `count=0` means "everything", as in Splunk.
fn tranche(params: &Params, defaut: usize) -> (usize, usize) {
    let lire = |nom: &str| params.get(nom).and_then(|v| v.parse::<usize>().ok());
    let count = match lire("count").unwrap_or(defaut) {
        0 => usize::MAX,
        n => n,
    };
    (lire("offset").unwrap_or(0), count)
}

// ------------------------------------------------------------- execution

/// Searches run at once: each one holds some hundreds of megabytes. As in Splunk,
/// `base_max_searches` plus `max_searches_per_cpu` per core, but by default one per
/// core, and two at least.
pub fn places(etc: &Path) -> usize {
    let conf = ConfTree::load_etc(etc).map(|c| c.merged("limits.conf"));
    let lire = |cle: &str| conf.as_ref().ok()?.get("search", cle)?.trim().parse().ok();
    let coeurs = std::thread::available_parallelism().map_or(1, |n| n.get());
    compter_les_places(
        lire("base_max_searches"),
        lire("max_searches_per_cpu"),
        coeurs,
    )
}

/// Events an event search keeps, the most recent ones: `max_count`, as in Splunk. They
/// stay in memory as long as the job. Statistics count every event.
pub fn max_evenements(etc: &Path) -> usize {
    let conf = ConfTree::load_etc(etc).map(|c| c.merged("limits.conf"));
    let lu = || {
        conf.as_ref()
            .ok()?
            .get("search", "max_count")?
            .trim()
            .parse()
            .ok()
    };
    lu().filter(|n| *n > 0).unwrap_or(MAX_EVENEMENTS)
}

fn compter_les_places(base: Option<usize>, par_coeur: Option<usize>, coeurs: usize) -> usize {
    match (base, par_coeur) {
        (None, None) => coeurs.max(2),
        _ => (base.unwrap_or(0) + par_coeur.unwrap_or(1) * coeurs).max(1),
    }
}

/// Runs a search outside the asynchronous thread, with the account's rights;
/// without an account, without restriction.
async fn executer(
    app: &Arc<AppState>,
    id: Option<Identity>,
    params: &Params,
) -> Result<Resultat, String> {
    let lire = |nom: &str| params.get(nom).cloned().unwrap_or_default();
    let (requete, de, a) = (lire("search"), lire("earliest_time"), lire("latest_time"));
    // A search may ask for its own, as on Splunk.
    let demande = params.get("tz").and_then(|v| Fuseau::d_une_recherche(v));
    let fuseau = demande.or_else(|| app.objets.fuseau(&id.as_ref()?.username));
    let grappe = Grappe::du_serveur(app, id);
    let limite = app.max_evenements;
    let chercher = move || {
        let periode = Periode::lire(&de, &a);
        let mut r =
            moteur::executer(&grappe, &requete, periode, limite).map_err(|e| e.to_string())?;
        r.avis = std::mem::take(&mut *grappe.avis.lock().unwrap());
        r.avis.sort();
        r.avis.dedup();
        r.infos = std::mem::take(&mut *grappe.infos.lock().unwrap());
        Ok(r)
    };
    let place = app.places.clone().acquire_owned().await;
    // Given back when the search ends, even if nobody waits for its result anymore.
    let chercher = move || {
        let _place = place;
        au_fuseau(fuseau, chercher)
    };
    tokio::task::spawn_blocking(chercher)
        .await
        .map_err(|e| format!("recherche interrompue : {e}"))?
}

/// Runs the search of an account and records its outcome.
async fn executer_pour(
    app: &Arc<AppState>,
    id: Option<Identity>,
    compte: &str,
    sid: &str,
    params: &Params,
) -> Result<Resultat, String> {
    let requete = params.get("search").cloned().unwrap_or_default();
    app.audit(
        AuditEvent::new(compte, "search", "granted")
            .avec("search_id", sid)
            .avec("search", requete),
    );
    let issue = executer(app, id, params).await;
    let trace = match &issue {
        Ok(r) => AuditEvent::new(compte, "search", "completed")
            .avec("search_id", sid)
            .avec("event_count", r.evenements.to_string())
            .avec("result_count", r.lignes.len().to_string()),
        Err(_) => AuditEvent::new(compte, "search", "failed").avec("search_id", sid),
    };
    app.audit(trace);
    issue
}

async fn terminer(
    app: &Arc<AppState>,
    id: Option<Identity>,
    compte: String,
    sid: String,
    params: Params,
) {
    let issue = executer_pour(app, id, &compte, &sid, &params).await;
    app.jobs.finish(&sid, issue);
}

fn creer(
    app: &Arc<AppState>,
    id: Option<&Identity>,
    compte: &str,
    params: &Params,
    origine: Option<(String, String, String)>,
) -> String {
    let requete = params.get("search").map_or("", String::as_str);
    let transformante = moteur::est_transformante(&Grappe::du_serveur(app, id.cloned()), requete);
    let job = app.jobs.create(compte, requete, transformante, origine);
    job.sid.clone()
}

/// Creates a job and launches its search.
pub fn lancer(app: &Arc<AppState>, id: &Identity, params: Params) -> (String, JoinHandle<()>) {
    let compte = id.username.clone();
    let sid = creer(app, Some(id), &compte, &params, None);
    let (app2, id, sid2) = (app.clone(), Some(id.clone()), sid.clone());
    let tache = tokio::spawn(async move { terminer(&app2, id, compte, sid2, params).await });
    app.jobs.attach(&sid, tache.abort_handle());
    (sid, tache)
}

/// Runs a scheduled search; its job remains available. `origine`: account,
/// application and name of the search.
pub async fn executer_job(
    app: &Arc<AppState>,
    id: Option<Identity>,
    origine: (String, String, String),
    params: Params,
) -> (String, Result<Arc<Resultat>, String>) {
    let compte = origine.0.clone();
    let sid = creer(app, id.as_ref(), &compte, &params, Some(origine));
    terminer(app, id, compte, sid.clone(), params).await;
    let job = app.jobs.get(&sid);
    let issue = match job.as_deref() {
        Some(Job {
            resultat: Some(r), ..
        }) => Ok(r.clone()),
        Some(Job { error: Some(e), .. }) => Err(e.clone()),
        _ => Err("recherche interrompue".into()),
    };
    (sid, issue)
}

/// Checks the right to search, then the query.
fn recevoir(app: &Arc<AppState>, a: &Appel, params: &Params) -> Result<(), Response> {
    a.exiger(app, "search")?;
    let requete = params.get("search").map_or("", String::as_str);
    if requete.is_empty() {
        return Err(refus(
            "The required 'search' parameter for the Splunk platform REST API search/jobs endpoint is not specified. Specify the required 'search' parameter for the POST request on the endpoint and then retry your request.",
            &a.params,
        ));
    }
    let grappe = Grappe::du_serveur(app, Some(a.id.clone()));
    moteur::verifier(&grappe, requete).map_err(|e| refus(&e.to_string(), &a.params))
}

async fn soumettre(State(app): App, a: Appel) -> Reponse {
    recevoir(&app, &a, &a.params)?;
    let execution = a.param("exec_mode");
    if execution == "oneshot" {
        let compte = &a.id.username;
        let r = executer_pour(&app, Some(a.id.clone()), compte, "oneshot", &a.params)
            .await
            .map_err(|e| refus(&e, &a.params))?;
        let (debut, nombre) = tranche(&a.params, 100);
        return Ok(rendre(&Rendu::tranche(&r, debut, nombre), false, &a.params));
    }
    let (sid, tache) = lancer(&app, &a.id, a.params.clone());
    if execution == "blocking" {
        let _ = tache.await;
    }
    if mode(&a.params) == "json" {
        return Ok((StatusCode::CREATED, Json(json!({ "sid": sid }))).into_response());
    }
    Ok(sid_xml(&sid))
}

pub fn sid_xml(sid: &str) -> Response {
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

/// Search without a job. Splunk sends the rows as they come; urbex answers when the
/// search is finished.
async fn exporter(State(app): App, a: Appel) -> Reponse {
    recevoir(&app, &a, &a.params)?;
    let r = executer_pour(
        &app,
        Some(a.id.clone()),
        &a.id.username,
        "export",
        &a.params,
    )
    .await
    .map_err(|e| refus(&e, &a.params))?;
    Ok(rendre(&Rendu::export(&r), true, &a.params))
}

// ------------------------------------------------------------------ jobs

fn entree(job: &Job) -> Entree {
    let transformante = job.transformante;
    let (lus, lignes) = job
        .resultat
        .as_ref()
        .map_or((0, 0), |r| (r.evenements, r.lignes.len()));
    let mut textes: Vec<Value> = job
        .error
        .iter()
        .map(|e| json!({ "type": "FATAL", "text": e }))
        .collect();
    textes.extend(job.resultat.iter().flat_map(|r| messages(r)));
    if job.state == JobState::Finalized {
        let texte = "Recherche arretee avant la fin : aucun resultat n'est conserve.";
        textes.push(json!({ "type": "WARN", "text": texte }));
    }
    let termine = job.state != JobState::Running;
    Entree {
        nom: job.query.clone(),
        proprietaire: job.compte.clone(),
        app: "search".into(),
        contenu: Some(json!({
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
            "ttl": job.vie / 1000,
            "messages": textes,
        })),
    }
}

/// The job, if the account can see it: its own, or all for an administrator.
fn job(app: &AppState, a: &Appel, sid: &str) -> Result<Arc<Job>, Response> {
    a.exiger(app, "search")?;
    app.jobs
        .get(sid)
        .filter(|j| visible(j, &a.id))
        .ok_or_else(|| sid_inconnu(&a.params))
}

pub fn visible(j: &Job, id: &Identity) -> bool {
    j.compte == id.username || id.can("admin_all_objects")
}

async fn lister(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "search")?;
    let jobs = app.jobs.list();
    let entrees = jobs.iter().filter(|j| visible(j, &a.id)).map(|j| entree(j));
    Ok(a.liste("/services/search/jobs", entrees.collect()))
}

async fn etat(State(app): App, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    let job = job(&app, &a, &sid)?;
    Ok(a.objet(StatusCode::OK, "/services/search/jobs", entree(&job)))
}

fn annuler(app: &AppState, a: &Appel, sid: &str) -> Response {
    app.jobs.delete(sid);
    app.audit(AuditEvent::new(&a.id.username, "search", "canceled").avec("search_id", sid));
    message(StatusCode::OK, "INFO", "Search job cancelled.", &a.params)
}

async fn supprimer(State(app): App, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    job(&app, &a, &sid)?;
    Ok(annuler(&app, &a, &sid))
}

async fn controler(State(app): App, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    // Reading is enough to extend the life of the job.
    job(&app, &a, &sid)?;
    let fait = |texte: &str| message(StatusCode::OK, "INFO", texte, &a.params);
    Ok(match a.param("action") {
        "cancel" => annuler(&app, &a, &sid),
        "finalize" => {
            app.jobs.finalize(&sid);
            app.audit(
                AuditEvent::new(&a.id.username, "search", "finalized").avec("search_id", sid),
            );
            fait("Search job finalized.")
        }
        "touch" => fait("Search job touched."),
        x @ ("pause" | "unpause" | "setttl" | "setpriority" | "save" | "unsave"
        | "enablepreview" | "disablepreview") => refus(
            &format!("Action '{x}' is not supported by urbex."),
            &a.params,
        ),
        _ => refus("Unknown action.", &a.params),
    })
}

/// Result of a finished job, or the response to return instead.
fn termine(app: &AppState, a: &Appel, sid: &str) -> Result<Arc<Resultat>, Response> {
    let job = job(app, a, sid)?;
    match (&job.resultat, &job.error) {
        (Some(r), _) => Ok(r.clone()),
        (None, Some(e)) => Err(refus(e, &a.params)),
        // Splunk answers 204 as long as the search runs.
        _ if job.state == JobState::Running => Err(StatusCode::NO_CONTENT.into_response()),
        _ => Ok(Arc::default()),
    }
}

async fn evenements(State(app): App, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    let r = termine(&app, &a, &sid)?;
    let (mut debut, mut nombre) = tranche(&a.params, 100);
    // A statistical search does not keep its events.
    let vide = Resultat::default();
    let r = if r.transformante {
        (debut, nombre) = (0, 0);
        &vide
    } else {
        &r
    };
    Ok(rendre(&Rendu::tranche(r, debut, nombre), false, &a.params))
}

async fn resultats(State(app): App, uri: Uri, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    if !a.param("search").is_empty() {
        let texte = if uri.path().contains("/search/v2/") {
            "Postprocessing search is only allowed for POST in API v2+"
        } else {
            "Postprocessing search is blocked in API v1"
        };
        return Err(refus(texte, &a.params));
    }
    let r = termine(&app, &a, &sid)?;
    let (debut, nombre) = tranche(&a.params, 100);
    Ok(rendre(&Rendu::tranche(&r, debut, nombre), false, &a.params))
}

/// Applies other commands to the results of a job, without rerunning it: dashboards
/// thus draw several panels from a single search.
async fn post_traiter(State(app): App, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    let mut r = termine(&app, &a, &sid)?;
    let suite = a.param("search").trim().trim_start_matches('|').trim();
    if !suite.is_empty() {
        let mut params = a.params.clone();
        params.insert("search".into(), format!("| loadjob {sid} | {suite}"));
        recevoir(&app, &a, &params)?;
        let issue = executer(&app, Some(a.id.clone()), &params).await;
        r = Arc::new(issue.map_err(|e| refus(&e, &a.params))?);
    }
    let (debut, nombre) = tranche(&a.params, 100);
    Ok(rendre(&Rendu::tranche(&r, debut, nombre), false, &a.params))
}

/// Observed fields: count, distinct and most frequent values.
async fn resume(State(app): App, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    let r = termine(&app, &a, &sid)?;
    let tete = a
        .params
        .get("top_count")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10usize);
    let frequence = a
        .params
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
        let nombre = |v: &str| v.trim().parse::<f64>().is_ok_and(f64::is_finite);
        let nombres = valeurs.iter().filter(|(v, _)| nombre(v));
        let nombres: usize = nombres.map(|(_, n)| n).sum();
        let mut modes: Vec<(String, usize)> = valeurs.into_iter().collect();
        modes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        modes.truncate(tete);
        sortie.insert(
            nom.to_string(),
            json!({
                "count": effectif,
                "numeric_count": nombres,
                "distinct_count": distinctes,
                "is_exact": true,
                "modes": modes.iter().map(|(v, n)| json!({ "value": v, "count": n })).collect::<Vec<_>>(),
            }),
        );
    }
    Ok(Json(json!({ "event_count": r.lignes.len(), "fields": sortie })).into_response())
}

#[cfg(test)]
mod tests_places {
    use super::compter_les_places;

    #[test]
    fn une_recherche_par_coeur_sauf_reglage() {
        assert_eq!(compter_les_places(None, None, 1), 2);
        assert_eq!(compter_les_places(None, None, 8), 8);
        assert_eq!(compter_les_places(Some(6), None, 2), 8);
        assert_eq!(compter_les_places(Some(0), Some(0), 4), 1);
    }
}

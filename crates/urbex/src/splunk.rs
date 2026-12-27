//! Couche de compatibilite avec les clients web de Splunk : recherche v2,
//! resume des champs, tableaux de bord (vues), recherches planifiees et
//! alertes sous `/servicesNS`.
//!
//! Les formes de reponse sont celles de Splunk (`output_mode=json`). Les
//! routes historiques `/services/...` d'urbex gardent les leurs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use urbex_core::audit::AuditEvent;
use urbex_core::auth::Identity;
use urbex_core::datamodel::{pas_automatique, TimeSpan};
use urbex_core::event::{Event, FieldValue};
use urbex_core::spl::{Backend, Command, Pipeline, SearchRequest};
use urbex_core::splunk::{self as moteur, Periode, Resultat};

use crate::api::{require, run_pipeline, evenements_du_pair, AppState};
use crate::jobs::{Job, JobState};

/// Nombre maximal d'evenements lus par une recherche v2. La limite de 10 000
/// de l'API historique fausserait les comptages d'une chronologie.
const MAX_EVENEMENTS: usize = 500_000;
/// Duree de vie d'un job v2, comme le `ttl` par defaut de Splunk.
const TTL_JOB_MS: i64 = 10 * 60 * 1000;
/// Duree de conservation des declenchements d'alerte, en secondes.
const TTL_ALERTE_S: i64 = 7 * 24 * 3600;
/// Nombre d'evenements examines pour le resume des champs.
const MAX_RESUME: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Vue {
    owner: String,
    name: String,
    xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Planifiee {
    owner: String,
    name: String,
    /// Les parametres Splunk tels que recus (`cron_schedule`, ...).
    params: BTreeMap<String, String>,
    #[serde(default)]
    derniere_minute: i64,
    #[serde(default)]
    declenchements: Vec<i64>,
}

impl Planifiee {
    fn param(&self, nom: &str) -> &str {
        self.params.get(nom).map(String::as_str).unwrap_or("")
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Persistant {
    #[serde(default)]
    vues: Vec<Vue>,
    #[serde(default)]
    planifiees: Vec<Planifiee>,
}

/// Ce qu'il faut savoir d'un job v2 pour presenter ses resultats.
#[derive(Debug, Clone)]
struct Meta {
    /// Pipeline de l'ancien moteur, pour une recherche que le moteur
    /// `urbex_core::splunk` ne prend pas en charge ; `None` sinon.
    pipeline: Option<Pipeline>,
    /// Resultat du moteur `urbex_core::splunk`, une fois le job termine.
    resultat: Option<Arc<Resultat>>,
    earliest: Option<i64>,
    latest: i64,
    cree: i64,
}

/// Etat propre a la couche de compatibilite.
pub struct Compat {
    fichier: PathBuf,
    donnees: Mutex<Persistant>,
    jobs: Mutex<HashMap<String, Meta>>,
}

impl Compat {
    /// Ouvre le fichier de vues et de recherches planifiees.
    pub fn open(fichier: PathBuf) -> Arc<Compat> {
        let donnees = match std::fs::read_to_string(&fichier) {
            Ok(texte) => serde_json::from_str(&texte).unwrap_or_else(|e| {
                tracing::warn!("{} illisible : {e}", fichier.display());
                Persistant::default()
            }),
            Err(_) => Persistant::default(),
        };
        Arc::new(Compat {
            fichier,
            donnees: Mutex::new(donnees),
            jobs: Mutex::new(HashMap::new()),
        })
    }

    /// Ecrit par fichier temporaire : un arret brutal ne tronque rien.
    fn enregistrer(&self, donnees: &Persistant) -> std::io::Result<()> {
        let temporaire = self.fichier.with_extension("tmp");
        std::fs::write(&temporaire, serde_json::to_vec_pretty(donnees)?)?;
        std::fs::rename(&temporaire, &self.fichier)
    }
}

#[derive(Clone)]
struct Ctx {
    app: Arc<AppState>,
    compat: Arc<Compat>,
}

type Params = HashMap<String, String>;

/// Routes a fusionner avec celles de `api::router`.
pub fn router(app: Arc<AppState>, compat: Arc<Compat>) -> Router {
    Router::new()
        .route("/services/authentication/current-context", get(contexte))
        .route("/services/search/v2/jobs", post(soumettre))
        .route("/services/search/v2/jobs/{sid}", get(etat).delete(supprimer_job))
        .route("/services/search/v2/jobs/{sid}/events", get(evenements))
        .route("/services/search/v2/jobs/{sid}/results", get(resultats))
        .route("/services/search/v2/jobs/{sid}/summary", get(resume))
        .route(
            "/servicesNS/{owner}/{app}/data/ui/views",
            get(lister_vues).post(creer_vue),
        )
        .route(
            "/servicesNS/{owner}/{app}/data/ui/views/{name}",
            get(lire_vue).post(modifier_vue).delete(supprimer_vue),
        )
        .route(
            "/servicesNS/{owner}/{app}/saved/searches",
            get(lister_planifiees).post(creer_planifiee),
        )
        .route(
            "/servicesNS/{owner}/{app}/saved/searches/{name}",
            post(modifier_planifiee).delete(supprimer_planifiee),
        )
        .route(
            "/servicesNS/{owner}/{app}/alerts/fired_alerts/{name}",
            get(declenchements),
        )
        // Urbex n'a pas de notion de champ indexe : les champs de la
        // collecte sont toujours interrogeables. La declaration est acceptee.
        .route(
            "/servicesNS/{owner}/{app}/configs/conf-fields",
            post(declarer_champ),
        )
        .with_state(Ctx { app, compat })
}

/// Message d'erreur dans la forme de Splunk.
fn erreur(code: StatusCode, texte: impl Into<String>) -> Response {
    (
        code,
        Json(json!({ "messages": [{ "type": "ERROR", "text": texte.into() }] })),
    )
        .into_response()
}

fn inconnu() -> Response {
    erreur(StatusCode::NOT_FOUND, "objet inconnu")
}

fn autorise(ctx: &Ctx, headers: &HeaderMap) -> Result<Identity, Response> {
    require(&ctx.app, headers, "search")
}

/// Verifie que l'appelant agit dans son propre espace.
fn proprietaire(ctx: &Ctx, headers: &HeaderMap, owner: &str) -> Result<String, Response> {
    let id = autorise(ctx, headers)?;
    if owner != id.username && owner != "nobody" && owner != "-" {
        return Err(erreur(
            StatusCode::FORBIDDEN,
            "cet espace appartient a un autre compte",
        ));
    }
    Ok(id.username)
}

fn maintenant_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

async fn contexte(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    match autorise(&ctx, &headers) {
        Ok(id) => Json(json!({ "entry": [{
            "name": "context",
            "content": { "username": id.username, "capabilities": id.capabilities },
        }] }))
        .into_response(),
        Err(r) => r,
    }
}

async fn declarer_champ(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    match autorise(&ctx, &headers) {
        Ok(_) => Json(json!({ "entry": [] })).into_response(),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------- recherche

/// Ajoute « search » a une requete qui l'omet, comme une recherche
/// sauvegardee de Splunk.
fn completer(requete: &str) -> String {
    let t = requete.trim();
    if t.starts_with('|') || t.to_ascii_lowercase().starts_with("search ") {
        t.to_string()
    } else {
        format!("search {t}")
    }
}

/// Splunk nomme `avg(x)` la colonne que le dialecte d'urbex appelle `avg`.
/// Un alias ecrit dans la requete (`as ...`) est conserve.
fn nommer_comme_splunk(pipeline: &mut Pipeline, requete: &str) {
    let texte = requete.to_lowercase();
    for commande in &mut pipeline.commands {
        let (Command::Stats { aggs, .. } | Command::Chart { aggs, .. }) = commande else {
            continue;
        };
        for (alias, _, champ) in aggs {
            let Some(champ) = champ else { continue };
            let nom = alias.to_lowercase();
            // Par defaut, l'alias est le nom de la fonction, suivi du champ.
            let par_defaut = (texte.contains(&format!("{nom}("))
                || texte.contains(&format!("{nom} {}", champ.to_lowercase())))
                && !texte.contains(&format!(" as {nom}"));
            if par_defaut {
                *alias = format!("{alias}({champ})");
            }
        }
    }
}

/// Analyse la requete et fixe le pas des `timechart` d'apres la periode
/// demandee, et non d'apres les seules donnees trouvees.
fn preparer(requete: &str, earliest: &str, latest: &str) -> Result<Meta, String> {
    if moteur::prise_en_charge(requete) {
        moteur::verifier(requete).map_err(|e| e.to_string())?;
        return Ok(Meta {
            pipeline: None,
            resultat: None,
            earliest: None,
            latest: 0,
            cree: maintenant_ms(),
        });
    }
    preparer_ancien(requete, earliest, latest)
}

/// Meme chose pour les commandes propres a urbex (`datamodel`, `crosstab`,
/// `SELECT`), que seul l'ancien moteur connait.
fn preparer_ancien(requete: &str, earliest: &str, latest: &str) -> Result<Meta, String> {
    let mut pipeline = urbex_core::spl::parse(requete).map_err(|e| e.to_string())?;
    nommer_comme_splunk(&mut pipeline, requete);
    let earliest = urbex_core::time::parse_borne(earliest).filter(|t| *t > 0);
    let latest = urbex_core::time::parse_borne(latest).unwrap_or_else(maintenant_ms);
    if let Some(debut) = earliest {
        for commande in &mut pipeline.commands {
            if let Command::TimeChart { span, bins, .. } = commande {
                if span.is_empty() {
                    *span = pas_automatique(latest - debut, bins.unwrap_or(100));
                }
            }
        }
    }
    Ok(Meta {
        pipeline: Some(pipeline),
        resultat: None,
        earliest,
        latest,
        cree: maintenant_ms(),
    })
}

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
        let Some(cluster) = self.0.cluster.as_ref().filter(|c| c.is_master() && c.search_factor > 1) else {
            return Ok(events);
        };
        // Les pairs rendent les evenements bruts : le filtrage fin et les
        // statistiques se font ici, sur l'ensemble.
        let index = if req.indexes.is_empty() { vec!["*".to_string()] } else { req.indexes.clone() };
        let secondes = |t: i64| format!("{:.3}", t as f64 / 1000.0);
        let mut servis = 0;
        for pair in &cluster.peers {
            if servis + 1 >= cluster.search_factor as usize {
                break;
            }
            let mut recus = Vec::new();
            let lu = index.iter().try_for_each(|i| {
                let corps = json!({
                    "search": format!("search index={i}"),
                    "max_count": req.limit,
                    "earliest": req.earliest.map(secondes),
                    "latest": req.latest.map(secondes),
                });
                recus.extend(evenements_du_pair(cluster, pair, &corps)?);
                anyhow::Ok(())
            });
            match lu {
                Ok(()) => {
                    servis += 1;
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

/// Execute une recherche avec le moteur compatible, hors du fil asynchrone.
async fn executer(app: Arc<AppState>, requete: String, earliest: String, latest: String) -> Result<Resultat, String> {
    tokio::task::spawn_blocking(move || {
        let periode = Periode::lire(&earliest, &latest);
        moteur::executer(&Grappe(app), &requete, periode, MAX_EVENEMENTS).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("recherche interrompue : {e}"))?
}

fn purger_jobs(ctx: &Ctx) {
    let limite = maintenant_ms() - TTL_JOB_MS;
    let expires: Vec<String> = {
        let jobs = ctx.compat.jobs.lock().unwrap();
        jobs.iter()
            .filter(|(_, m)| m.cree < limite)
            .map(|(sid, _)| sid.clone())
            .collect()
    };
    for sid in expires {
        ctx.app.jobs.delete(&sid);
        ctx.compat.jobs.lock().unwrap().remove(&sid);
    }
}

async fn soumettre(State(ctx): State<Ctx>, headers: HeaderMap, Form(form): Form<Params>) -> Response {
    let id = match autorise(&ctx, &headers) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let requete = form.get("search").cloned().unwrap_or_default();
    let earliest = form.get("earliest_time").cloned().unwrap_or_default();
    let latest = form.get("latest_time").cloned().unwrap_or_default();
    let meta = match preparer(&requete, &earliest, &latest) {
        Ok(meta) => meta,
        Err(e) => return erreur(StatusCode::BAD_REQUEST, e),
    };
    purger_jobs(&ctx);

    let sid = ctx.app.jobs.create(&requete).sid.clone();
    ctx.compat
        .jobs
        .lock()
        .unwrap()
        .insert(sid.clone(), meta.clone());
    ctx.app.audit(
        AuditEvent::new(&id.username, "search", "submitted")
            .with_target(sid.clone())
            .with_detail(requete.clone()),
    );

    let app = ctx.app.clone();
    let numero = sid.clone();
    let compat = ctx.compat.clone();
    let tache = tokio::spawn(async move {
        let Some(pipeline) = meta.pipeline else {
            match executer(app.clone(), requete, earliest, latest).await {
                Ok(r) => {
                    // Le resultat est pose avant que le job soit dit termine.
                    if let Some(m) = compat.jobs.lock().unwrap().get_mut(&numero) {
                        m.resultat = Some(Arc::new(r));
                    }
                    app.jobs.finish(&numero, Vec::new(), None);
                }
                Err(e) => app.jobs.finish(&numero, Vec::new(), Some(e)),
            }
            return;
        };
        let issue = run_pipeline(
            &app.store,
            app.cluster.as_ref(),
            &requete,
            pipeline,
            Some(earliest).filter(|t| !t.is_empty() && t != "0"),
            Some(latest).filter(|t| !t.is_empty()),
            MAX_EVENEMENTS,
        )
        .await;
        match issue {
            Ok(events) => app.jobs.finish(&numero, events, None),
            Err(e) => app.jobs.finish(&numero, Vec::new(), Some(e.to_string())),
        }
    });
    ctx.app.jobs.attach(&sid, tache.abort_handle());

    (StatusCode::CREATED, Json(json!({ "sid": sid }))).into_response()
}

/// Le job et ses informations de presentation.
fn job(ctx: &Ctx, sid: &str) -> Option<(Arc<Job>, Meta)> {
    let job = ctx.app.jobs.get(sid)?;
    let meta = ctx.compat.jobs.lock().unwrap().get(sid)?.clone();
    Some((job, meta))
}

/// Vrai si la recherche produit des statistiques plutot que des evenements.
fn est_transformante(pipeline: &Pipeline) -> bool {
    pipeline.commands.iter().any(|c| {
        matches!(
            c,
            Command::Stats { .. }
                | Command::Chart { .. }
                | Command::TimeChart { .. }
                | Command::Top { .. }
                | Command::Table { .. }
                | Command::Metadata { .. }
                | Command::TStats { .. }
                | Command::InputLookup { .. }
                | Command::XySeries { .. }
                | Command::Crosstab { .. }
        )
    })
}

async fn etat(State(ctx): State<Ctx>, AxPath(sid): AxPath<String>, headers: HeaderMap) -> Response {
    if let Err(r) = autorise(&ctx, &headers) {
        return r;
    }
    let Some((job, meta)) = job(&ctx, &sid) else {
        return inconnu();
    };
    let termine = job.state != JobState::Running;
    let echec = matches!(job.state, JobState::Failed | JobState::Cancelled);
    let transformante = match &meta.pipeline {
        Some(p) => est_transformante(p),
        None => moteur::est_transformante(&job.query),
    };
    let (lus, lignes) = match (&meta.resultat, &meta.pipeline) {
        (Some(r), _) => (r.evenements, r.lignes.len()),
        (None, Some(p)) if transformante && termine => (job.events.len(), tableau(&job.events, &meta, p).1.len()),
        _ => (job.events.len(), job.events.len()),
    };
    let mut messages: Vec<Value> = job
        .error
        .iter()
        .map(|e| json!({ "type": "FATAL", "text": e }))
        .collect();
    if meta.resultat.as_ref().is_some_and(|r| r.tronque) {
        messages.push(json!({
            "type": "WARN",
            "text": format!("Resultat partiel : la recherche s'est arretee a {MAX_EVENEMENTS} evenements."),
        }));
    }
    Json(json!({ "entry": [{
        "name": job.query,
        "content": {
            "sid": job.sid,
            "isDone": termine,
            "isFailed": echec,
            "doneProgress": if termine { 1.0 } else { 0.0 },
            "reportSearch": if transformante { job.query.as_str() } else { "" },
            "eventCount": lus,
            "resultCount": lignes,
            "runDuration": job.elapsed_ms() as f64 / 1000.0,
            "messages": messages,
        },
    }] }))
    .into_response()
}

async fn supprimer_job(
    State(ctx): State<Ctx>,
    AxPath(sid): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = autorise(&ctx, &headers) {
        return r;
    }
    ctx.compat.jobs.lock().unwrap().remove(&sid);
    if ctx.app.jobs.delete(&sid) {
        Json(json!({ "messages": [] })).into_response()
    } else {
        inconnu()
    }
}

/// Instant au format de Splunk : `2026-12-27T13:00:00.000+00:00`.
fn instant(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, false))
        .unwrap_or_default()
}

/// Splunk rend toutes les valeurs en texte, les listes en tableaux.
fn valeur(v: &FieldValue) -> Value {
    match v {
        FieldValue::Multi(liste) => Value::Array(liste.iter().map(valeur).collect()),
        autre => Value::String(autre.to_text()),
    }
}

fn evenement(e: &Event) -> Value {
    let mut objet = Map::new();
    for (nom, v) in &e.fields {
        objet.insert(nom.clone(), valeur(v));
    }
    for (nom, v) in [
        ("_raw", &e.raw),
        ("host", &e.host),
        ("source", &e.source),
        ("sourcetype", &e.sourcetype),
        ("index", &e.index),
    ] {
        if !v.is_empty() {
            objet.insert(nom.into(), Value::String(v.clone()));
        }
    }
    objet.insert("_time".into(), Value::String(instant(e.time)));
    Value::Object(objet)
}

/// Colonnes d'un resultat statistique, dans l'ordre des commandes : les
/// champs d'un evenement sont, eux, ranges par ordre alphabetique.
fn colonnes(events: &[Event], pipeline: &Pipeline) -> Vec<String> {
    let mut noms: Vec<String> = Vec::new();
    for commande in &pipeline.commands {
        match commande {
            Command::Stats { aggs, by, .. } | Command::Chart { aggs, by } => {
                noms = by.clone();
                noms.extend(aggs.iter().map(|a| a.0.clone()));
            }
            Command::Top { field, by, .. } => {
                noms = by.iter().cloned().collect();
                noms.push(field.clone());
                noms.push("count".into());
            }
            Command::Table { fields } => noms = fields.clone(),
            Command::Metadata { field, .. } => {
                noms = vec![field.clone()];
                noms.extend(["firstTime", "lastTime", "totalCount"].map(String::from));
            }
            Command::Fields { keep, remove } => {
                if !keep.is_empty() && remove.is_empty() {
                    noms = keep.clone();
                } else {
                    noms.retain(|n| !remove.contains(n));
                }
            }
            Command::Rename { mapping } => {
                for nom in &mut noms {
                    if let Some((_, apres)) = mapping.iter().find(|(avant, _)| avant == nom) {
                        *nom = apres.clone();
                    }
                }
            }
            Command::Eval { assignments } if !noms.is_empty() => {
                for (nom, _) in assignments {
                    if !noms.contains(nom) {
                        noms.push(nom.clone());
                    }
                }
            }
            _ => {}
        }
    }
    if noms.is_empty() {
        let mut vus = HashSet::new();
        for e in events {
            for nom in e.fields.keys() {
                if vus.insert(nom.clone()) {
                    noms.push(nom.clone());
                }
            }
        }
    }
    noms
}

/// Un `timechart` final se presente en largeur, comme chez Splunk : une ligne
/// par instant, une colonne par serie, sur toute la periode demandee.
fn tableau_temporel(events: &[Event], meta: &Meta, pipeline: &Pipeline) -> Option<(Vec<String>, Vec<Value>)> {
    let Some(Command::TimeChart {
        aggs, by, span, ..
    }) = pipeline.commands.last()
    else {
        return None;
    };
    let mut temps: Vec<i64> = events.iter().map(|e| e.time).collect();
    temps.sort_unstable();
    temps.dedup();
    let pas = TimeSpan::parse(span)
        .map(|s| s.millis)
        .or_else(|| temps.windows(2).map(|w| w[1] - w[0]).min())
        .unwrap_or(1_000);

    let mut series: Vec<String> = Vec::new();
    let mut cases: BTreeMap<(i64, String), Value> = BTreeMap::new();
    for e in events {
        let serie = by
            .iter()
            .map(|champ| e.field_text(champ).unwrap_or_default())
            .collect::<Vec<_>>()
            .join(" ");
        for (alias, _, _) in aggs {
            let colonne = match (by.is_empty(), aggs.len()) {
                (true, _) => alias.clone(),
                (false, 1) => serie.clone(),
                (false, _) => format!("{alias}: {serie}"),
            };
            if !series.contains(&colonne) {
                series.push(colonne.clone());
            }
            if let Some(v) = e.fields.get(alias) {
                cases.insert((e.time, colonne), valeur(v));
            }
        }
    }
    if by.is_empty() {
        series = aggs.iter().map(|a| a.0.clone()).collect();
    }

    let grille = TimeSpan { millis: pas };
    let premier = meta
        .earliest
        .map(|t| grille.bucket(t))
        .or_else(|| temps.first().copied());
    let dernier = match meta.earliest {
        Some(_) => Some(grille.bucket(meta.latest - 1)),
        None => temps.last().copied(),
    };
    let mut lignes = Vec::new();
    if let (Some(mut t), Some(fin)) = (premier, dernier) {
        // Garde-fou : une fenetre tres large avec un pas minuscule.
        while t <= fin && lignes.len() < 50_000 {
            let mut ligne = Map::new();
            ligne.insert("_time".into(), Value::String(instant(t)));
            ligne.insert("_span".into(), Value::String((pas / 1000).to_string()));
            for serie in &series {
                let v = cases.get(&(t, serie.clone())).cloned();
                ligne.insert(serie.clone(), v.unwrap_or_else(|| json!("0")));
            }
            lignes.push(Value::Object(ligne));
            t += pas;
        }
    }
    let mut noms = vec!["_time".to_string()];
    noms.extend(series);
    noms.push("_span".into());
    Some((noms, lignes))
}

/// Colonnes et lignes d'un resultat statistique.
fn tableau(events: &[Event], meta: &Meta, pipeline: &Pipeline) -> (Vec<String>, Vec<Value>) {
    if let Some(temporel) = tableau_temporel(events, meta, pipeline) {
        return temporel;
    }
    let noms = colonnes(events, pipeline);
    let lignes = events
        .iter()
        .map(|e| {
            let mut ligne = Map::new();
            for nom in &noms {
                if nom == "_time" {
                    ligne.insert(nom.clone(), Value::String(instant(e.time)));
                } else if let Some(v) = e.field(nom) {
                    ligne.insert(nom.clone(), valeur(&v));
                }
            }
            Value::Object(ligne)
        })
        .collect();
    (noms, lignes)
}

/// `offset` et `count` ; `count=0` signifie « tout », comme chez Splunk.
fn tranche(params: &Params) -> (usize, usize) {
    let lire = |nom: &str| params.get(nom).and_then(|v| v.parse::<usize>().ok());
    let count = match lire("count") {
        Some(0) => usize::MAX,
        Some(n) => n,
        None => 100,
    };
    (lire("offset").unwrap_or(0), count)
}

async fn evenements(
    State(ctx): State<Ctx>,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = autorise(&ctx, &headers) {
        return r;
    }
    let Some((job, meta)) = job(&ctx, &sid) else {
        return inconnu();
    };
    let (offset, count) = tranche(&params);
    if let Some(r) = &meta.resultat {
        // Une recherche statistique ne garde pas ses evenements.
        let n = if r.transformante { 0 } else { count };
        let lignes: Vec<Value> = r.lignes.iter().skip(offset).take(n).map(|l| r.objet(l)).collect();
        return Json(json!({ "results": lignes })).into_response();
    }
    let lignes: Vec<Value> = job
        .events
        .iter()
        .skip(offset)
        .take(count)
        .map(evenement)
        .collect();
    Json(json!({ "results": lignes })).into_response()
}

async fn resultats(
    State(ctx): State<Ctx>,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = autorise(&ctx, &headers) {
        return r;
    }
    let Some((job, meta)) = job(&ctx, &sid) else {
        return inconnu();
    };
    if let Some(r) = &meta.resultat {
        let (offset, count) = tranche(&params);
        return Json(json!({
            "fields": r.champs.iter().map(|n| json!({ "name": n })).collect::<Vec<_>>(),
            "results": r.lignes.iter().skip(offset).take(count).map(|l| r.objet(l)).collect::<Vec<_>>(),
        }))
        .into_response();
    }
    let pipeline = meta.pipeline.as_ref().filter(|p| est_transformante(p));
    let (noms, lignes) = if let Some(p) = pipeline {
        tableau(&job.events, &meta, p)
    } else {
        let noms = ["_time", "_raw", "host", "source", "sourcetype", "index"];
        (
            noms.map(String::from).to_vec(),
            job.events.iter().map(evenement).collect(),
        )
    };
    let (offset, count) = tranche(&params);
    Json(json!({
        "fields": noms.iter().map(|n| json!({ "name": n })).collect::<Vec<_>>(),
        "results": lignes.into_iter().skip(offset).take(count).collect::<Vec<_>>(),
    }))
    .into_response()
}

/// Champs observes : effectif, valeurs distinctes et plus frequentes.
async fn resume(
    State(ctx): State<Ctx>,
    AxPath(sid): AxPath<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = autorise(&ctx, &headers) {
        return r;
    }
    let Some((job, meta)) = job(&ctx, &sid) else {
        return inconnu();
    };
    let tete = params
        .get("top_count")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10usize);
    let frequence = params
        .get("min_freq")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0f64);

    let mut total = 0usize;
    let mut champs: BTreeMap<String, HashMap<String, usize>> = BTreeMap::new();
    let mut compter = |nom: &str, v: String| {
        if !v.is_empty() {
            *champs.entry(nom.to_string()).or_default().entry(v).or_default() += 1;
        }
    };
    if let Some(r) = &meta.resultat {
        for l in r.lignes.iter().take(MAX_RESUME) {
            total += 1;
            for (nom, v) in l.iter().filter(|(n, _)| !n.starts_with('_')) {
                v.valeurs().into_iter().for_each(|v| compter(nom, v));
            }
        }
    }
    for e in job.events.iter().take(MAX_RESUME) {
        total += 1;
        for (nom, v) in [("host", &e.host), ("source", &e.source), ("sourcetype", &e.sourcetype), ("index", &e.index)] {
            compter(nom, v.clone());
        }
        for (nom, v) in &e.fields {
            compter(nom, v.to_text());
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
            nom,
            json!({
                "count": effectif,
                "distinct_count": distinctes,
                "modes": modes.iter().map(|(v, n)| json!({ "value": v, "count": n })).collect::<Vec<_>>(),
            }),
        );
    }
    let nombre = meta.resultat.as_ref().map_or(job.events.len(), |r| r.lignes.len());
    Json(json!({ "event_count": nombre, "fields": sortie })).into_response()
}

// ----------------------------------------------------------------- vues

/// Filtre `search=champ=motif` d'une liste, avec `*` final facultatif.
fn correspond(filtre: Option<&String>, champ: &str, texte: &str) -> bool {
    let Some(motif) = filtre.and_then(|f| f.strip_prefix(champ)?.strip_prefix('=')) else {
        return true;
    };
    match motif.strip_suffix('*') {
        Some(debut) => texte.starts_with(debut),
        None => texte == motif,
    }
}

fn balise_label(xml: &str) -> Option<String> {
    let debut = xml.find("<label>")? + "<label>".len();
    let fin = debut + xml[debut..].find("</label>")?;
    Some(
        xml[debut..fin]
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

fn entree_vue(vue: &Vue) -> Value {
    json!({
        "name": vue.name,
        "content": {
            "eai:data": vue.xml,
            "label": balise_label(&vue.xml).unwrap_or_else(|| vue.name.clone()),
            "isDashboard": true,
        },
    })
}

async fn lister_vues(
    State(ctx): State<Ctx>,
    AxPath((owner, _)): AxPath<(String, String)>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let donnees = ctx.compat.donnees.lock().unwrap();
    let entrees: Vec<Value> = donnees
        .vues
        .iter()
        .filter(|v| v.owner == owner && correspond(params.get("search"), "name", &v.name))
        .map(entree_vue)
        .collect();
    Json(json!({ "entry": entrees })).into_response()
}

async fn lire_vue(
    State(ctx): State<Ctx>,
    AxPath((owner, _, name)): AxPath<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let donnees = ctx.compat.donnees.lock().unwrap();
    match donnees
        .vues
        .iter()
        .find(|v| v.owner == owner && v.name == name)
    {
        Some(vue) => Json(json!({ "entry": [entree_vue(vue)] })).into_response(),
        None => inconnu(),
    }
}

/// Applique une modification et l'ecrit sur disque.
fn modifier<F>(ctx: &Ctx, action: F) -> Response
where
    F: FnOnce(&mut Persistant) -> Result<StatusCode, Response>,
{
    let mut donnees = ctx.compat.donnees.lock().unwrap();
    match action(&mut donnees) {
        Ok(code) => match ctx.compat.enregistrer(&donnees) {
            Ok(()) => (code, Json(json!({ "messages": [] }))).into_response(),
            Err(e) => erreur(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        Err(r) => r,
    }
}

async fn creer_vue(
    State(ctx): State<Ctx>,
    AxPath((owner, _)): AxPath<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Params>,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let (Some(name), Some(xml)) = (form.get("name"), form.get("eai:data")) else {
        return erreur(StatusCode::BAD_REQUEST, "name et eai:data obligatoires");
    };
    modifier(&ctx, |d| {
        if d.vues.iter().any(|v| v.owner == owner && &v.name == name) {
            return Err(erreur(StatusCode::CONFLICT, "cette vue existe deja"));
        }
        d.vues.push(Vue {
            owner,
            name: name.clone(),
            xml: xml.clone(),
        });
        Ok(StatusCode::CREATED)
    })
}

async fn modifier_vue(
    State(ctx): State<Ctx>,
    AxPath((owner, _, name)): AxPath<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<Params>,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let Some(xml) = form.get("eai:data") else {
        return erreur(StatusCode::BAD_REQUEST, "eai:data obligatoire");
    };
    modifier(&ctx, |d| {
        let vue = d
            .vues
            .iter_mut()
            .find(|v| v.owner == owner && v.name == name)
            .ok_or_else(inconnu)?;
        vue.xml = xml.clone();
        Ok(StatusCode::OK)
    })
}

async fn supprimer_vue(
    State(ctx): State<Ctx>,
    AxPath((owner, _, name)): AxPath<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    modifier(&ctx, |d| {
        let avant = d.vues.len();
        d.vues.retain(|v| !(v.owner == owner && v.name == name));
        if d.vues.len() == avant {
            return Err(inconnu());
        }
        Ok(StatusCode::OK)
    })
}

// ------------------------------------------------- recherches planifiees

/// Refuse une requete ou un cron qui ne pourraient jamais s'executer.
fn valider(params: &BTreeMap<String, String>) -> Result<(), Response> {
    let refus = |texte: String| erreur(StatusCode::BAD_REQUEST, texte);
    let requete = params.get("search").map(String::as_str).unwrap_or("");
    preparer(&completer(requete), "", "").map_err(refus)?;
    if let Some(cron) = params.get("cron_schedule") {
        urbex_core::saved::parse_cron(cron).map_err(|e| refus(format!("cron invalide : {e}")))?;
    }
    Ok(())
}

async fn lister_planifiees(
    State(ctx): State<Ctx>,
    AxPath((owner, _)): AxPath<(String, String)>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let donnees = ctx.compat.donnees.lock().unwrap();
    let filtre = params.get("search");
    let entrees: Vec<Value> = donnees
        .planifiees
        .iter()
        .filter(|p| {
            p.owner == owner
                && correspond(filtre, "name", &p.name)
                && correspond(filtre, "description", p.param("description"))
        })
        .map(|p| {
            let mut contenu = p.params.clone();
            contenu.entry("disabled".into()).or_insert_with(|| "0".into());
            json!({ "name": p.name, "content": contenu })
        })
        .collect();
    Json(json!({ "entry": entrees })).into_response()
}

async fn creer_planifiee(
    State(ctx): State<Ctx>,
    AxPath((owner, _)): AxPath<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Params>,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mut params: BTreeMap<String, String> = form.into_iter().collect();
    params.remove("output_mode");
    let name = params.remove("name").unwrap_or_default();
    if name.trim().is_empty() || name.len() > 200 {
        return erreur(StatusCode::BAD_REQUEST, "nom obligatoire (200 caracteres au plus)");
    }
    if let Err(r) = valider(&params) {
        return r;
    }
    modifier(&ctx, |d| {
        if d.planifiees
            .iter()
            .any(|p| p.owner == owner && p.name == name)
        {
            return Err(erreur(StatusCode::CONFLICT, "ce nom est deja utilise"));
        }
        d.planifiees.push(Planifiee {
            owner,
            name,
            params,
            derniere_minute: 0,
            declenchements: Vec::new(),
        });
        Ok(StatusCode::CREATED)
    })
}

async fn modifier_planifiee(
    State(ctx): State<Ctx>,
    AxPath((owner, _, name)): AxPath<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<Params>,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    modifier(&ctx, |d| {
        let p = d
            .planifiees
            .iter_mut()
            .find(|p| p.owner == owner && p.name == name)
            .ok_or_else(inconnu)?;
        let mut params = p.params.clone();
        params.extend(form.into_iter().filter(|(k, _)| k != "output_mode"));
        valider(&params)?;
        p.params = params;
        Ok(StatusCode::OK)
    })
}

async fn supprimer_planifiee(
    State(ctx): State<Ctx>,
    AxPath((owner, _, name)): AxPath<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    modifier(&ctx, |d| {
        let avant = d.planifiees.len();
        d.planifiees
            .retain(|p| !(p.owner == owner && p.name == name));
        if d.planifiees.len() == avant {
            return Err(inconnu());
        }
        Ok(StatusCode::OK)
    })
}

async fn declenchements(
    State(ctx): State<Ctx>,
    AxPath((owner, _, name)): AxPath<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let owner = match proprietaire(&ctx, &headers, &owner) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let donnees = ctx.compat.donnees.lock().unwrap();
    let dates = donnees
        .planifiees
        .iter()
        .find(|p| p.owner == owner && p.name == name)
        .map(|p| p.declenchements.clone())
        .unwrap_or_default();
    // Splunk repond 404 tant que l'alerte ne s'est jamais declenchee.
    if dates.is_empty() {
        return inconnu();
    }
    let entrees: Vec<Value> = dates
        .iter()
        .rev()
        .map(|t| json!({ "name": format!("{name}_{t}"), "content": { "trigger_time": t } }))
        .collect();
    Json(json!({ "entry": entrees })).into_response()
}

/// Condition « number of events » d'une alerte Splunk.
fn condition_remplie(comparateur: &str, nombre: usize, seuil: usize) -> bool {
    match comparateur {
        "less than" => nombre < seuil,
        "equal to" => nombre == seuil,
        "not equal to" => nombre != seuil,
        _ => nombre > seuil,
    }
}

/// Execute une recherche planifiee et compte ses resultats.
async fn compter(app: &Arc<AppState>, p: &Planifiee) -> Result<usize, String> {
    let requete = completer(p.param("search"));
    let earliest = p.param("dispatch.earliest_time").to_string();
    let latest = p.param("dispatch.latest_time").to_string();
    let meta = preparer(&requete, &earliest, &latest)?;
    let Some(pipeline) = &meta.pipeline else {
        return Ok(executer(app.clone(), requete, earliest, latest).await?.lignes.len());
    };
    let events = run_pipeline(
        &app.store,
        app.cluster.as_ref(),
        &requete,
        pipeline.clone(),
        Some(earliest).filter(|t| !t.is_empty() && t != "0"),
        Some(latest).filter(|t| !t.is_empty()),
        MAX_EVENEMENTS,
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(if est_transformante(pipeline) {
        tableau(&events, &meta, pipeline).1.len()
    } else {
        events.len()
    })
}

/// Un tour du planificateur : execute les recherches dues a cette minute.
async fn tour(app: &Arc<AppState>, compat: &Compat, maintenant: i64) {
    let minute = maintenant / 60_000;
    let dues: Vec<Planifiee> = {
        let mut donnees = compat.donnees.lock().unwrap();
        donnees
            .planifiees
            .iter_mut()
            .filter(|p| {
                p.param("is_scheduled") == "1"
                    && p.param("disabled") != "1"
                    && p.derniere_minute != minute
                    && urbex_core::saved::parse_cron(p.param("cron_schedule"))
                        .is_ok_and(|c| c.matches(maintenant))
            })
            .map(|p| {
                p.derniere_minute = minute;
                p.clone()
            })
            .collect()
    };
    if dues.is_empty() {
        return;
    }
    for p in dues {
        let nombre = match compter(app, &p).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!("recherche planifiee « {} » : {e}", p.name);
                continue;
            }
        };
        let seuil = p.param("alert_threshold").parse().unwrap_or(0);
        if !condition_remplie(p.param("alert_comparator"), nombre, seuil) {
            continue;
        }
        app.audit(
            AuditEvent::new(&p.owner, "alert", "triggered")
                .with_target(p.name.clone())
                .with_detail(format!("{nombre} resultat(s)")),
        );
        let mut donnees = compat.donnees.lock().unwrap();
        if let Some(cible) = donnees
            .planifiees
            .iter_mut()
            .find(|c| c.owner == p.owner && c.name == p.name)
        {
            let secondes = maintenant / 1000;
            cible.declenchements.push(secondes);
            cible
                .declenchements
                .retain(|t| *t > secondes - TTL_ALERTE_S);
        }
    }
    let donnees = compat.donnees.lock().unwrap();
    if let Err(e) = compat.enregistrer(&donnees) {
        tracing::warn!("recherches planifiees non enregistrees : {e}");
    }
}

/// Tache de fond des alertes.
pub async fn planificateur(app: Arc<AppState>, compat: Arc<Compat>) {
    let mut horloge = tokio::time::interval(Duration::from_secs(15));
    loop {
        horloge.tick().await;
        tour(&app, &compat, maintenant_ms()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lignes(requete: &str, events: &[Event], earliest: &str, latest: &str) -> Vec<Value> {
        let meta = preparer_ancien(requete, earliest, latest).unwrap();
        tableau(events, &meta, meta.pipeline.as_ref().unwrap()).1
    }

    fn ligne_stat(temps: i64, champs: &[(&str, &str)]) -> Event {
        Event {
            time: temps,
            index: String::new(),
            host: String::new(),
            source: String::new(),
            sourcetype: String::new(),
            raw: String::new(),
            fields: champs
                .iter()
                .map(|(n, v)| (n.to_string(), FieldValue::Str(v.to_string())))
                .collect(),
        }
    }

    #[test]
    fn les_colonnes_suivent_l_ordre_de_la_commande() {
        let meta = preparer_ancien("search index=a | stats count avg(x) by zone", "0", "now").unwrap();
        assert_eq!(
            colonnes(&[], meta.pipeline.as_ref().unwrap()),
            ["zone", "count", "avg(x)"]
        );
    }

    #[test]
    fn un_timechart_s_etale_en_colonnes_sur_toute_la_periode() {
        let events = [
            ligne_stat(60_000, &[("status", "200"), ("count", "3")]),
            ligne_stat(60_000, &[("status", "500"), ("count", "1")]),
        ];
        let sortie = lignes(
            "search index=a | timechart span=1m count by status",
            &events,
            "0.001",
            "240",
        );
        assert!(sortie.len() >= 4, "{sortie:?}");
        let pleine = &sortie[1];
        assert_eq!(pleine["200"], "3");
        assert_eq!(pleine["500"], "1");
        assert_eq!(pleine["_span"], "60");
        assert_eq!(sortie[3]["200"], "0");
    }

    #[test]
    fn la_condition_est_strictement_superieure_par_defaut() {
        assert!(!condition_remplie("greater than", 0, 0));
        assert!(condition_remplie("greater than", 1, 0));
    }

    #[test]
    fn le_filtre_de_liste_accepte_un_joker_final() {
        let filtre = "name=front_*".to_string();
        assert!(correspond(Some(&filtre), "name", "front_a"));
        assert!(!correspond(Some(&filtre), "name", "autre"));
        assert!(correspond(Some(&filtre), "description", "quelconque"));
    }
}

//! Espace `/servicesNS` de Splunk : tableaux de bord (vues), recherches
//! planifiees et alertes, dans les formes de `output_mode=json`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use urbex_core::audit::AuditEvent;
use urbex_core::auth::Identity;
use urbex_core::splunk as moteur;

use crate::api::{require, AppState};
use crate::recherche::executer;

/// Duree de conservation des declenchements d'alerte, en secondes.
const TTL_ALERTE_S: i64 = 7 * 24 * 3600;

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

/// Etat propre a la couche de compatibilite.
pub struct Compat {
    fichier: PathBuf,
    donnees: Mutex<Persistant>,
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
    moteur::verifier(&completer(requete)).map_err(|e| refus(e.to_string()))?;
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
            contenu
                .entry("disabled".into())
                .or_insert_with(|| "0".into());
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
        return erreur(
            StatusCode::BAD_REQUEST,
            "nom obligatoire (200 caracteres au plus)",
        );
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
    Ok(executer(app.clone(), requete, earliest, latest)
        .await?
        .lignes
        .len())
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

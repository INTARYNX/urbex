//! Planificateur du search head : lance les recherches de
//! `savedsearches.conf` a leur heure, juge leur condition d'alerte et
//! execute leurs actions.

use crate::api::AppState;
use crate::objets::{Recherche, PERSONNE};
use crate::rest::{Appel, Entree, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::routing::get;
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use urbex_core::audit::AuditEvent;
use urbex_core::cron::parse_cron;
use urbex_core::http::HttpClient;
use urbex_core::langage::completer;
use urbex_core::langage::Resultat;

/// Duree de conservation des declenchements, en secondes.
const TTL_S: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Declenchement {
    proprietaire: String,
    app: String,
    nom: String,
    sid: String,
    /// Secondes depuis 1970.
    instant: i64,
}

/// Alertes declenchees, conservees d'un demarrage a l'autre.
pub struct Alertes {
    fichier: PathBuf,
    declenchees: Mutex<Vec<Declenchement>>,
}

impl Alertes {
    pub fn ouvrir(fichier: PathBuf) -> Alertes {
        let declenchees = match std::fs::read(&fichier) {
            Ok(t) => serde_json::from_slice(&t).unwrap_or_else(|e| {
                tracing::warn!("{} illisible : {e}", fichier.display());
                Vec::new()
            }),
            Err(_) => Vec::new(),
        };
        Alertes {
            fichier,
            declenchees: Mutex::new(declenchees),
        }
    }

    fn ajouter(&self, d: Declenchement) {
        let mut l = self.declenchees.lock().unwrap();
        l.retain(|x| x.instant > d.instant - TTL_S);
        l.push(d);
        let temporaire = self.fichier.with_extension("tmp");
        let ecrit = serde_json::to_vec(&*l)
            .map_err(std::io::Error::from)
            .and_then(|t| std::fs::write(&temporaire, t))
            .and_then(|_| std::fs::rename(&temporaire, &self.fichier));
        if let Err(e) = ecrit {
            tracing::warn!("alertes declenchees non enregistrees : {e}");
        }
    }
}

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/alerts/fired_alerts", get(toutes))
        .route("/services/alerts/fired_alerts/{name}", get(declenchees))
}

/// Vrai si l'appelant voit cette alerte declenchee.
fn visible(a: &Appel, d: &Declenchement) -> bool {
    (d.proprietaire == a.id.username || d.proprietaire == PERSONNE)
        && a.espace.app.as_ref().is_none_or(|x| *x == d.app)
}

/// Nombre de declenchements par alerte ; `-` porte le total.
async fn toutes(State(app): App, a: Appel) -> Reponse {
    let mut comptes: BTreeMap<String, usize> = BTreeMap::from([("-".to_string(), 0)]);
    let l = app.alertes.declenchees.lock().unwrap();
    for d in l.iter().filter(|d| visible(&a, d)) {
        *comptes.entry("-".into()).or_default() += 1;
        *comptes.entry(d.nom.clone()).or_default() += 1;
    }
    let entrees = comptes
        .into_iter()
        .map(|(nom, n)| Entree {
            nom,
            proprietaire: a.id.username.clone(),
            app: "search".into(),
            contenu: Some(json!({ "triggered_alert_count": n })),
        })
        .collect();
    Ok(a.liste("/services/alerts/fired_alerts", entrees))
}

async fn declenchees(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let l = app.alertes.declenchees.lock().unwrap();
    let entrees: Vec<Entree> = l
        .iter()
        .rev()
        .filter(|d| d.nom == nom && visible(&a, d))
        .map(|d| Entree {
            nom: format!("{}_{}", d.nom, d.instant),
            proprietaire: d.proprietaire.clone(),
            app: d.app.clone(),
            contenu: Some(json!({
                "savedsearch_name": d.nom,
                "sid": d.sid,
                "trigger_time": d.instant,
                "triggered_alerts": 1,
            })),
        })
        .collect();
    // Splunk repond 404 tant que l'alerte ne s'est jamais declenchee.
    if entrees.is_empty() {
        return Err(a.inconnu(&nom));
    }
    Ok(a.liste("/services/alerts/fired_alerts", entrees))
}

pub fn type_connu(genre: &str) -> bool {
    matches!(genre, "" | "always" | "number of events")
}

/// Condition d'une alerte. Une recherche planifiee sans alerte n'en a pas.
fn remplie(r: &Recherche, nombre: usize) -> bool {
    if r.param("alert_type") != "number of events" {
        return r.active("alert.track") || r.active("action.webhook");
    }
    let seuil: usize = r.param("alert_threshold").parse().unwrap_or(0);
    match r.param("alert_comparator") {
        "less than" => nombre < seuil,
        "equal to" => nombre == seuil,
        "not equal to" => nombre != seuil,
        _ => nombre > seuil,
    }
}

/// Adresse et chemin d'un webhook ; 80 est le port par defaut de http.
fn webhook(url: &str) -> anyhow::Result<(HttpClient, String)> {
    let (schema, reste) = url
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("adresse de webhook invalide : {url}"))?;
    let (hote, chemin) = match reste.find('/') {
        Some(i) => reste.split_at(i),
        None => (reste, "/"),
    };
    let mut client = HttpClient::from_url(&format!("{schema}://{hote}"))?;
    if schema.eq_ignore_ascii_case("http") && !hote.contains(':') {
        client.port = 80;
    }
    Ok((client, chemin.to_string()))
}

/// Corps du webhook de Splunk.
fn corps(app: &AppState, r: &Recherche, sid: &str, resultat: &Resultat) -> Value {
    json!({
        "sid": sid,
        "search_name": r.nom,
        "app": r.app,
        "owner": r.proprietaire,
        "results_link": format!("{}/services/search/v2/jobs/{sid}/results", app.adresse),
        "result": resultat.lignes.first().map(|l| resultat.objet(l)).unwrap_or(json!({})),
    })
}

async fn executer(app: &Arc<AppState>, r: &Recherche, instant: i64) {
    let id = if r.proprietaire == PERSONNE {
        None
    } else {
        let id = app.comptes.read().unwrap().identite_de(&r.proprietaire);
        // Un compte supprime, ou qui a perdu ce droit, ne planifie plus.
        if !id.as_ref().is_some_and(|id| id.can("schedule_search")) {
            tracing::warn!(
                "recherche planifiee « {} » ignoree : le compte {} n'en a pas le droit",
                r.nom,
                r.proprietaire
            );
            return;
        }
        id
    };
    let params = HashMap::from([
        ("search".to_string(), completer(r.param("search"))),
        (
            "earliest_time".to_string(),
            r.param("dispatch.earliest_time").to_string(),
        ),
        (
            "latest_time".to_string(),
            r.param("dispatch.latest_time").to_string(),
        ),
    ]);
    let origine = (r.proprietaire.clone(), r.app.clone(), r.nom.clone());
    let (sid, resultat) = crate::recherche::executer_job(app, id, origine, params).await;
    let resultat = match resultat {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("recherche planifiee « {} » : {e}", r.nom);
            return;
        }
    };
    if !remplie(r, resultat.lignes.len()) {
        return;
    }
    app.audit(
        AuditEvent::new(&r.proprietaire, "alert_fired", "succeeded")
            .avec("ss_app", r.app.clone())
            .avec("ss_name", r.nom.clone())
            .avec("sid", sid.clone())
            .avec("result_count", resultat.lignes.len().to_string()),
    );
    let suivi = r.param("alert.track");
    if suivi.is_empty() || suivi == "auto" || r.active("alert.track") {
        app.alertes.ajouter(Declenchement {
            proprietaire: r.proprietaire.clone(),
            app: r.app.clone(),
            nom: r.nom.clone(),
            sid: sid.clone(),
            instant,
        });
    }
    if r.active("action.webhook") {
        let url = r.param("action.webhook.param.url").to_string();
        let corps = corps(app, r, &sid, &resultat).to_string();
        let issue = tokio::task::spawn_blocking(move || {
            let (client, chemin) = webhook(&url)?;
            let rep = client.post_json(&chemin, &corps)?;
            anyhow::ensure!(
                (200..300).contains(&rep.status),
                "{url} repond {}",
                rep.status
            );
            Ok(())
        })
        .await;
        if let Ok(Err(e)) = issue {
            tracing::warn!("webhook de « {} » : {e:#}", r.nom);
        }
    }
}

/// Tache de fond : regarde quatre fois par minute ce qui est du.
pub async fn planificateur(app: Arc<AppState>) {
    let mut horloge = tokio::time::interval(Duration::from_secs(15));
    // Derniere minute traitee : une recherche ne part qu'une fois par minute.
    let mut derniere = 0;
    loop {
        horloge.tick().await;
        let ms = urbex_core::time::now_millis();
        if ms / 60_000 == derniere {
            continue;
        }
        derniere = ms / 60_000;
        for r in app.objets.toutes() {
            let due = r.active("is_scheduled")
                && !r.active("disabled")
                && type_connu(r.param("alert_type"))
                && parse_cron(r.param("cron_schedule")).is_ok_and(|c| c.matches(ms));
            if due {
                let app = app.clone();
                tokio::spawn(async move { executer(&app, &r, ms / 1000).await });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alerte(params: &[(&str, &str)]) -> Recherche {
        Recherche {
            proprietaire: "a".into(),
            app: "search".into(),
            nom: "n".into(),
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn la_condition_suit_le_comparateur() {
        let a = |c: &str| {
            alerte(&[
                ("alert_type", "number of events"),
                ("alert_comparator", c),
                ("alert_threshold", "1"),
            ])
        };
        assert!(!remplie(&a("greater than"), 1));
        assert!(remplie(&a("greater than"), 2));
        assert!(remplie(&a("less than"), 0));
        assert!(remplie(&a("not equal to"), 0));
        // Un rapport planifie n'est pas une alerte.
        assert!(!remplie(&alerte(&[]), 5));
        assert!(remplie(&alerte(&[("alert.track", "1")]), 0));
    }

    #[test]
    fn l_adresse_du_webhook_garde_son_chemin() {
        let (c, chemin) = webhook("http://exemple.test/a/b?c=1").unwrap();
        assert_eq!(
            (c.host.as_str(), c.port, chemin.as_str()),
            ("exemple.test", 80, "/a/b?c=1")
        );
        assert_eq!(webhook("https://exemple.test").unwrap().0.port, 443);
        assert!(webhook("exemple.test").is_err());
    }
}

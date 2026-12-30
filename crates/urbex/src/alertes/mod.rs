//! Planificateur du search head : lance les recherches de
//! `savedsearches.conf` a leur heure, juge leur condition d'alerte et
//! execute leurs actions.

mod actions;
mod conditions;
mod courrier;
mod jetons;

use crate::api::AppState;
use crate::objets::{Recherche, PERSONNE};
use crate::rest::{Appel, Entree, Reponse};
use actions::Envoi;
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use urbex_core::audit::AuditEvent;
use urbex_core::config::{booleen, duree};
use urbex_core::cron::parse_cron;
use urbex_core::langage::temps::iso;
use urbex_core::langage::{completer, Ligne, Periode, Resultat, Val};
use urbex_core::secrets;
use urbex_core::time::au_fuseau;

/// Resultats au-dela desquels un job planifie n'est pas garde longtemps : ils
/// restent en memoire.
const MAX_GARDES: usize = 10_000;

/// Separe les parties d'une cle ; aucun nom n'en porte.
const SEP: char = '\u{1f}';

fn un_jour() -> i64 {
    86_400
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Declenchement {
    proprietaire: String,
    app: String,
    nom: String,
    sid: String,
    /// Secondes depuis 1970.
    instant: i64,
    /// Duree de conservation, `alert.expires`.
    #[serde(default = "un_jour")]
    duree: i64,
    #[serde(default)]
    severite: u8,
    #[serde(default)]
    actions: String,
    /// `alert_type`, a l'instant du declenchement.
    #[serde(default)]
    genre: String,
    /// Nombre d'alertes quand les actions partent pour chaque resultat.
    #[serde(default)]
    par_resultat: Option<usize>,
}

/// Ce que le planificateur retient d'une execution a l'autre.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Memoire {
    /// Fin du silence de chaque alerte, ou de chaque resultat d'une alerte.
    silences: BTreeMap<String, i64>,
    /// Dernier nombre d'une alerte qui surveille une variation.
    nombres: BTreeMap<String, usize>,
}

/// Alertes declenchees et silences, conserves d'un demarrage a l'autre.
pub struct Alertes {
    dossier: PathBuf,
    declenchees: Mutex<Vec<Declenchement>>,
    memoire: Mutex<Memoire>,
    /// Executions en cours de chaque recherche.
    en_cours: Mutex<HashMap<String, usize>>,
}

const DECLENCHEES: &str = "fired_alerts.json";
const MEMOIRE: &str = "alert_state.json";

fn relire<T: Default + for<'a> Deserialize<'a>>(fichier: PathBuf) -> T {
    match std::fs::read(&fichier) {
        Ok(t) => serde_json::from_slice(&t).unwrap_or_else(|e| {
            tracing::warn!("{} illisible : {e}", fichier.display());
            T::default()
        }),
        Err(_) => T::default(),
    }
}

fn cle(proprietaire: &str, app: &str, nom: &str) -> String {
    format!("{proprietaire}{SEP}{app}{SEP}{nom}{SEP}")
}

fn cle_de(r: &Recherche) -> String {
    cle(&r.proprietaire, &r.app, &r.nom)
}

/// Cle de silence d'une alerte ; celles d'un groupe se taisent ensemble.
fn cle_du_silence(r: &Recherche) -> String {
    match r.param("alert.suppress.group_name") {
        "" => cle_de(r),
        g => format!("{}{SEP}{SEP}{SEP}{g}{SEP}", r.proprietaire),
    }
}

impl Alertes {
    pub fn ouvrir(dossier: PathBuf) -> Alertes {
        Alertes {
            declenchees: Mutex::new(relire(dossier.join(DECLENCHEES))),
            memoire: Mutex::new(relire(dossier.join(MEMOIRE))),
            en_cours: Mutex::default(),
            dossier,
        }
    }

    fn ecrire(&self, nom: &str, valeur: &impl Serialize) {
        let fichier = self.dossier.join(nom);
        let temporaire = fichier.with_extension("tmp");
        let ecrit = serde_json::to_vec(valeur)
            .map_err(std::io::Error::from)
            .and_then(|t| std::fs::write(&temporaire, t))
            .and_then(|_| std::fs::rename(&temporaire, &fichier));
        if let Err(e) = ecrit {
            tracing::warn!("{} non enregistre : {e}", fichier.display());
        }
    }

    fn ajouter(&self, d: Declenchement) {
        let mut l = self.declenchees.lock().unwrap();
        l.retain(|x| x.instant + x.duree > d.instant);
        l.push(d);
        self.ecrire(DECLENCHEES, &*l);
    }

    /// Garde les lignes qui ne sont pas sous silence, et y met les gardees.
    /// `cles` : une par ligne, ou une seule pour toutes.
    fn filtrer(&self, cles: &[String], t: i64, silence: i64) -> Vec<usize> {
        let mut m = self.memoire.lock().unwrap();
        m.silences.retain(|_, fin| *fin > t);
        let mut gardes = Vec::new();
        for (i, c) in cles.iter().enumerate() {
            if !m.silences.contains_key(c) {
                m.silences.insert(c.clone(), t + silence);
                gardes.push(i);
            }
        }
        if !gardes.is_empty() {
            self.ecrire(MEMOIRE, &*m);
        }
        gardes
    }

    /// Fin du silence d'une alerte, ou du dernier de ses resultats.
    fn silence(&self, r: &Recherche, t: i64) -> Option<i64> {
        let base = cle_du_silence(r);
        let m = self.memoire.lock().unwrap();
        let fins = m.silences.range(base.clone()..);
        let fins = fins.take_while(|(k, _)| k.starts_with(&base));
        fins.map(|(_, fin)| *fin).filter(|fin| *fin > t).max()
    }

    /// Note le nombre d'une execution et rend celui de la precedente.
    fn noter(&self, r: &Recherche, nombre: usize) -> Option<usize> {
        let mut m = self.memoire.lock().unwrap();
        let avant = m.nombres.insert(cle_de(r), nombre);
        if avant != Some(nombre) {
            self.ecrire(MEMOIRE, &*m);
        }
        avant
    }

    fn lever(&self, base: &str) {
        let mut m = self.memoire.lock().unwrap();
        let avant = m.silences.len() + m.nombres.len();
        m.silences.retain(|k, _| !k.starts_with(base));
        m.nombres.retain(|k, _| !k.starts_with(base));
        if m.silences.len() + m.nombres.len() != avant {
            self.ecrire(MEMOIRE, &*m);
        }
    }

    /// Une alerte modifiee ou supprimee repart de zero.
    pub fn oublier(&self, proprietaire: &str, app: &str, nom: &str) {
        self.lever(&cle(proprietaire, app, nom));
    }

    /// Reserve une execution, si `max` ne tournent pas deja.
    fn reserver(self: &Arc<Self>, r: &Recherche) -> Option<Reservation> {
        let max = r.param("max_concurrent").parse().unwrap_or(1).max(1);
        let cle = cle_de(r);
        let mut l = self.en_cours.lock().unwrap();
        let n = l.entry(cle.clone()).or_default();
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(Reservation(self.clone(), cle))
    }
}

struct Reservation(Arc<Alertes>, String);

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut l = self.0.en_cours.lock().unwrap();
        if let Some(n) = l.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                l.remove(&self.1);
            }
        }
    }
}

/// Chiffre les mots de passe encore en clair du serveur de courrier et des
/// annuaires.
pub fn proteger(etc: &std::path::Path) -> anyhow::Result<()> {
    let mut dossiers = vec![etc.join("system/local")];
    if let Ok(l) = std::fs::read_dir(etc.join("apps")) {
        dossiers.extend(l.filter_map(|e| Some(e.ok()?.path().join("local"))));
    }
    let cles = [
        (actions::CONF, "auth_password"),
        (urbex_core::annuaire::CONF, "bindDNpassword"),
    ];
    for d in &dossiers {
        for (f, cle) in cles.map(|(f, cle)| (d.join(f), cle)) {
            if f.is_file() {
                secrets::proteger(&secrets::secret(etc)?, &f, cle)?;
            }
        }
    }
    Ok(())
}

/// Refuse ce qui ne pourrait jamais se declencher ni partir.
pub fn valider(app: &AppState, r: &Recherche) -> Result<(), String> {
    conditions::valider(r)?;
    actions::valider(app, r)
}

type App = State<Arc<AppState>>;

const CHEMIN: &str = "/services/alerts/fired_alerts";
const ACTIONS: &str = "/services/alerts/alert_actions";

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(CHEMIN, get(toutes))
        .route(
            "/services/alerts/fired_alerts/{name}",
            get(declenchees).delete(effacer),
        )
        .route(ACTIONS, get(lister_actions))
        .route("/services/admin/alert_actions", get(lister_actions))
        .route("/services/saved/searches/{name}/suppress", get(silence))
        .route(
            "/services/saved/searches/{name}/acknowledge",
            post(acquitter),
        )
}

/// Vrai si l'appelant voit cette alerte declenchee.
fn visible(a: &Appel, d: &Declenchement) -> bool {
    d.instant + d.duree > maintenant()
        && (d.proprietaire == a.id.username || d.proprietaire == PERSONNE)
        && a.espace.app.as_ref().is_none_or(|x| *x == d.app)
}

fn maintenant() -> i64 {
    urbex_core::time::now_millis() / 1000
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
    Ok(a.liste(CHEMIN, entrees))
}

/// Declenchements d'une alerte ; `-` les donne tous.
async fn declenchees(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let fuseau = app.objets.fuseau(&a.id.username);
    let iso = |t: i64| au_fuseau(fuseau, || iso(t as f64));
    let l = app.alertes.declenchees.lock().unwrap();
    let entrees: Vec<Entree> = l
        .iter()
        .rev()
        .filter(|d| (nom == "-" || d.nom == nom) && visible(&a, d))
        .map(|d| Entree {
            nom: d.sid.clone(),
            proprietaire: d.proprietaire.clone(),
            app: d.app.clone(),
            contenu: Some(json!({
                "actions": d.actions,
                "alert_type": d.genre,
                "digest_mode": d.par_resultat.is_none(),
                "expiration_time_rendered": iso(d.instant + d.duree),
                "savedsearch_name": d.nom,
                "severity": d.severite,
                "sid": d.sid,
                "trigger_time": d.instant,
                "trigger_time_rendered": iso(d.instant),
                "triggered_alerts": d.par_resultat.unwrap_or(1),
            })),
        })
        .collect();
    // Splunk repond 404 tant que l'alerte ne s'est jamais declenchee.
    if entrees.is_empty() && nom != "-" {
        return Err(a.inconnu(&nom));
    }
    Ok(a.liste(CHEMIN, entrees))
}

/// Oublie un declenchement, designe par son sid.
async fn effacer(State(app): App, AxPath(sid): AxPath<String>, a: Appel) -> Reponse {
    let mut l = app.alertes.declenchees.lock().unwrap();
    let avant = l.len();
    l.retain(|d| {
        let sien = d.proprietaire == a.id.username || a.id.can("admin_all_objects");
        d.sid != sid || !sien || !visible(&a, d)
    });
    if l.len() == avant {
        return Err(a.inconnu(&sid));
    }
    app.alertes.ecrire(DECLENCHEES, &*l);
    Ok(a.liste(CHEMIN, Vec::new()))
}

async fn lister_actions(State(app): App, a: Appel) -> Reponse {
    let espace = a.espace.app.as_deref().unwrap_or("search");
    let l = actions::toutes(&app, espace);
    let l = l
        .iter()
        .map(|x| Entree::systeme(x.nom.clone(), x.contenu()));
    Ok(a.liste(ACTIONS, l.collect()))
}

async fn silence(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let r = crate::objets::trouver(&app, &a, &nom)?;
    let t = maintenant();
    let fin = app.alertes.silence(&r, t);
    let mut contenu = json!({
        "suppressed": fin.is_some(),
        "suppressionKey": format!(
            "{};{};{};{};",
            r.proprietaire, r.app, r.nom, r.param("alert.suppress.group_name")
        ),
    });
    if let Some(fin) = fin {
        contenu["expiration"] = (fin - t).into();
    }
    let e = Entree {
        nom: r.nom,
        proprietaire: r.proprietaire,
        app: r.app,
        contenu: Some(contenu),
    };
    Ok(a.objet(StatusCode::OK, "/services/saved/searches", e))
}

/// Leve le silence d'une alerte, et de son groupe.
async fn acquitter(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let r = crate::objets::trouver(&app, &a, &nom)?;
    if r.proprietaire != a.id.username && !a.id.can("admin_all_objects") {
        return Err(crate::objets::interdit(&a));
    }
    app.alertes.lever(&cle_du_silence(&r));
    Ok(a.liste("/services/saved/searches", Vec::new()))
}

/// Duree de vie d'un job : des secondes, ou `2p` pour deux periodes.
fn vie(texte: &str, periode: i64) -> i64 {
    match texte.trim().strip_suffix('p') {
        Some(n) => n.parse::<i64>().unwrap_or(2).saturating_mul(periode),
        None => texte.trim().parse().unwrap_or(0),
    }
}

/// Cle de silence de chaque resultat : les valeurs des champs choisis.
fn cles_des_resultats(r: &Recherche, resultat: &Resultat) -> Vec<String> {
    let champs = conditions::champs_du_silence(r);
    let base = cle_du_silence(r);
    let texte = |l: &Ligne, c: &str| l.get(c).map(Val::texte).unwrap_or_default();
    let une = |l: &Ligne| {
        let v: Vec<String> = champs.iter().map(|c| texte(l, c)).collect();
        format!("{base}{}", v.join(&SEP.to_string()))
    };
    resultat.lignes.iter().map(une).collect()
}

/// Execute une recherche planifiee a la minute `minute`, en secondes.
async fn executer(app: &Arc<AppState>, r: &Recherche, minute: i64) -> Result<(), String> {
    let id = if r.proprietaire == PERSONNE {
        None
    } else {
        let id = app.comptes.read().unwrap().identite_de(&r.proprietaire);
        // Un compte supprime, ou qui a perdu ce droit, ne planifie plus.
        if !id.as_ref().is_some_and(|id| id.can("schedule_search")) {
            return Err(format!("le compte {} n'en a pas le droit", r.proprietaire));
        }
        id
    };
    let toujours = conditions::toujours(r);
    // « now » est la minute prevue : deux executions se suivent sans trou.
    let fuseau = app.objets.fuseau(&r.proprietaire);
    let periode = au_fuseau(fuseau, || {
        Periode::a_l_instant(
            r.param("dispatch.earliest_time"),
            r.param("dispatch.latest_time"),
            minute as f64,
        )
    });
    let borne = |t: Option<f64>| t.map(|t| t.to_string()).unwrap_or_default();
    let params = HashMap::from([
        ("search".to_string(), completer(r.param("search"))),
        ("earliest_time".to_string(), borne(periode.earliest)),
        ("latest_time".to_string(), borne(periode.latest)),
    ]);
    let origine = (r.proprietaire.clone(), r.app.clone(), r.nom.clone());
    let debut = urbex_core::time::now_millis();
    let (sid, resultat) = crate::recherche::executer_job(app, id.clone(), origine, params).await;
    let resultat = resultat?;
    let duree_ms = urbex_core::time::now_millis() - debut;
    let prochaine = parse_cron(r.param("cron_schedule"))
        .ok()
        .and_then(|c| c.suivante(minute * 1000));
    let intervalle = prochaine.map_or(un_jour(), |ms| ms / 1000 - minute);
    let vie_simple = match r.param("dispatch.ttl") {
        "" => 2 * intervalle,
        t => vie(t, intervalle),
    };
    let garder = |secondes: i64| {
        if resultat.lignes.len() <= MAX_GARDES {
            app.jobs.garder(&sid, secondes);
        }
    };
    garder(vie_simple);

    let nombre = conditions::compter(r, &resultat);
    let precedent = if conditions::relative(r) {
        app.alertes.noter(r, nombre)
    } else {
        None
    };
    let envoi = |resultat: Arc<Resultat>, rang: Option<usize>| Envoi {
        app: app.clone(),
        r: r.clone(),
        id: id.clone(),
        sid: sid.clone(),
        resultat,
        periode,
        instant: maintenant(),
        duree_ms,
        rang,
    };
    let remplie = match r.param("alert_type") {
        _ if toujours => true,
        "custom" => {
            let e = envoi(resultat.clone(), None);
            let juger = move || e.poursuivre(e.r.param("alert_condition"));
            let trouves = tokio::task::spawn_blocking(move || au_fuseau(fuseau, juger)).await;
            let trouves = trouves.map_err(|e| e.to_string())?;
            let trouves = trouves.map_err(|e| format!("alert_condition : {e:#}"))?;
            !trouves.lignes.is_empty()
        }
        _ => conditions::comparer(r, nombre, precedent)?,
    };
    if !remplie {
        return Ok(());
    }

    let mut partantes = Vec::new();
    for nom in actions::demandees(r) {
        match actions::lire(app, r, nom) {
            Some(a) => partantes.push(a),
            None => tracing::warn!("alerte « {} » : action {nom} inconnue", r.nom),
        }
    }
    // `auto` : suivre une alerte dont une action le demande, jamais un rapport.
    let suivie = match r.param("alert.track") {
        "" | "auto" => !toujours && partantes.iter().any(|a| a.actif("track_alert")),
        t => booleen(t),
    };
    if !suivie && partantes.is_empty() {
        return Ok(());
    }

    let par_resultat = conditions::par_resultat(r);
    let lots: Vec<(Arc<Resultat>, Option<usize>)> = {
        let max = conditions::silence(r);
        let gardes = |cles: Vec<String>| match max {
            Some(d) => app.alertes.filtrer(&cles, minute, d),
            None => (0..cles.len()).collect(),
        };
        if par_resultat {
            let un = |i: usize| {
                let seul = Resultat {
                    lignes: vec![resultat.lignes[i].clone()],
                    champs: resultat.champs.clone(),
                    transformante: resultat.transformante,
                    evenements: resultat.evenements,
                    fuseau: resultat.fuseau,
                    ..Default::default()
                };
                (Arc::new(seul), Some(i))
            };
            let l = gardes(cles_des_resultats(r, &resultat));
            l.into_iter().take(MAX_GARDES).map(un).collect()
        } else {
            let l = gardes(vec![cle_du_silence(r)]);
            l.iter().map(|_| (resultat.clone(), None)).collect()
        }
    };
    if lots.is_empty() {
        return Ok(());
    }
    app.audit(
        AuditEvent::new(&r.proprietaire, "alert_fired", "succeeded")
            .avec("ss_app", r.app.clone())
            .avec("ss_name", r.nom.clone())
            .avec("sid", sid.clone())
            .avec("result_count", resultat.lignes.len().to_string()),
    );
    if suivie {
        let noms: HashSet<&str> = partantes.iter().map(|a| a.nom.as_str()).collect();
        let mut noms: Vec<&str> = noms.into_iter().collect();
        noms.sort_unstable();
        app.alertes.ajouter(Declenchement {
            proprietaire: r.proprietaire.clone(),
            app: r.app.clone(),
            nom: r.nom.clone(),
            sid: sid.clone(),
            instant: maintenant(),
            duree: duree(r.param("alert.expires")).unwrap_or(un_jour()),
            severite: r.param("alert.severity").parse().unwrap_or(3),
            actions: noms.join(","),
            genre: r.param("alert_type").to_string(),
            par_resultat: par_resultat.then_some(lots.len()),
        });
    }
    // Un message porte un lien vers les resultats : ils restent consultables.
    let longue = partantes.iter().map(|a| vie(a.param("ttl"), intervalle));
    garder(longue.max().unwrap_or(0).max(vie_simple));

    let envois: Vec<Envoi> = lots.into_iter().map(|(l, i)| envoi(l, i)).collect();
    let suite = tokio::task::spawn_blocking(move || {
        au_fuseau(fuseau, || {
            for e in &envois {
                for a in &partantes {
                    agir(e, a);
                }
            }
        })
    });
    suite.await.map_err(|e| e.to_string())
}

/// Execute une action et trace son issue : une panne n'arrete pas les autres.
fn agir(e: &Envoi, a: &actions::Action) {
    let issue = e.executer(a);
    let etat = if issue.is_ok() { "succeeded" } else { "failed" };
    let mut trace = AuditEvent::new(&e.r.proprietaire, "alert_action", etat)
        .avec("ss_app", e.r.app.clone())
        .avec("ss_name", e.r.nom.clone())
        .avec("sid", e.sid.clone())
        .avec("alert_action", a.nom.clone());
    if let Err(x) = issue {
        tracing::warn!("alerte « {} », action {} : {x:#}", e.r.nom, a.nom);
        trace = trace.avec("error", format!("{x:#}"));
    }
    e.app.audit(trace);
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
                && parse_cron(r.param("cron_schedule")).is_ok_and(|c| c.matches(ms));
            if !due {
                continue;
            }
            let Some(place) = app.alertes.reserver(&r) else {
                tracing::warn!(
                    "recherche planifiee « {} » sautee : la precedente tourne encore",
                    r.nom
                );
                continue;
            };
            let (app, minute) = (app.clone(), derniere * 60);
            tokio::spawn(async move {
                if let Err(e) = executer(&app, &r, minute).await {
                    tracing::warn!("recherche planifiee « {} » : {e}", r.nom);
                }
                drop(place);
            });
        }
    }
}

#[cfg(test)]
mod essais {
    use super::Recherche;

    pub fn alerte(params: &[(&str, &str)]) -> Recherche {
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
}

#[cfg(test)]
mod tests {
    use super::essais::alerte;
    use super::*;

    fn alertes(nom: &str) -> (Alertes, PathBuf) {
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-alertes")
            .join(nom);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        (Alertes::ouvrir(d.clone()), d)
    }

    #[test]
    fn une_alerte_se_tait_pendant_sa_periode() {
        let (l, d) = alertes("silence");
        let r = alerte(&[]);
        let cles = [cle_du_silence(&r)];
        assert_eq!(l.filtrer(&cles, 600, 300), [0]);
        assert!(l.filtrer(&cles, 660, 300).is_empty());
        // Un redemarrage ne la fait pas parler, et la fin est exacte.
        let l = Alertes::ouvrir(d);
        assert_eq!(l.silence(&r, 700), Some(900));
        assert!(l.filtrer(&cles, 840, 300).is_empty());
        assert_eq!(l.filtrer(&cles, 900, 300), [0]);
        l.oublier("a", "search", "n");
        assert_eq!(l.filtrer(&cles, 960, 300), [0]);
        // Une alerte dont le nom commence pareil garde le sien.
        l.oublier("a", "search", "");
        assert_eq!(l.silence(&r, 960), Some(1260));
    }

    #[test]
    fn un_groupe_se_tait_ensemble() {
        let (l, _) = alertes("groupe");
        let groupe = |nom: &str, compte: &str| {
            let mut r = alerte(&[("alert.suppress.group_name", "g")]);
            (r.nom, r.proprietaire) = (nom.into(), compte.into());
            [cle_du_silence(&r)]
        };
        assert_eq!(l.filtrer(&groupe("x", "a"), 0, 60), [0]);
        assert!(l.filtrer(&groupe("y", "a"), 0, 60).is_empty());
        assert_eq!(l.filtrer(&groupe("y", "b"), 0, 60), [0]);
    }

    #[test]
    fn chaque_resultat_a_son_silence() {
        let (l, _) = alertes("resultats");
        let r = alerte(&[("alert.suppress.fields", "host, code")]);
        let ligne = |h: &str, c: &str, n: &str| {
            Ligne::from([
                ("host".to_string(), Val::txt(h)),
                ("code".into(), Val::txt(c)),
                ("n".into(), Val::txt(n)),
            ])
        };
        let jouer = |lignes: Vec<Ligne>, t| {
            let resultat = Resultat {
                lignes,
                ..Default::default()
            };
            l.filtrer(&cles_des_resultats(&r, &resultat), t, 60)
        };
        let l1 = vec![
            ligne("a", "1", "x"),
            ligne("a", "1", "y"),
            ligne("a", "2", "x"),
        ];
        assert_eq!(jouer(l1, 0), [0, 2]);
        assert_eq!(
            jouer(vec![ligne("a", "1", "z"), ligne("b", "1", "z")], 30),
            [1]
        );
        assert_eq!(
            jouer(vec![ligne("a", "1", "z"), ligne("b", "1", "z")], 60),
            [0]
        );
    }

    #[test]
    fn une_recherche_ne_se_chevauche_pas() {
        let l = Arc::new(alertes("places").0);
        let (r, deux) = (alerte(&[]), alerte(&[("max_concurrent", "2")]));
        let place = l.reserver(&r);
        assert!(place.is_some() && l.reserver(&r).is_none());
        assert!(l.reserver(&deux).is_some());
        drop(place);
        assert!(l.reserver(&r).is_some());
    }

    #[test]
    fn la_vie_d_un_job_se_compte_en_periodes() {
        assert_eq!(
            (vie("2p", 300), vie("600", 300), vie("", 300)),
            (600, 600, 0)
        );
    }
}

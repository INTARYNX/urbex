//! Recherches sauvegardées, planification cron et alertes.
//!
//! Ce module reproduit le trio « searches » de Splunk Enterprise : une
//! recherche sauvegardée (requête SPL nommée, activable, planifiable), une
//! planification d'exécution (cron) et des alertes déclenchées par le
//! nombre de résultats.
//!
//! Les recherches vivent dans un « SavedSearchStore » : un magasin en
//! mémoire, éventuellement adossé à un fichier JSON sur disque. Le
//! « Scheduler » exécute les recherches arrivées à échéance et produit des
//! « AlertEvent », que l'appelant transforme ensuite en notifications avec
//! « render_actions » ou « executer_actions ».

use crate::spl::Backend;
use anyhow::{anyhow, bail, Context, Result};
use chrono::{Datelike, TimeZone, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Nombre de résultats récupérés par défaut à l'exécution d'une recherche
/// sauvegardée.
pub const DEFAULT_RESULT_LIMIT: usize = 1000;

/// Gravité d'une alerte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Information : simple constat.
    Info,
    /// Avertissement : seuil franchi, action recommandée.
    Warning,
    /// Critique : incident à traiter.
    Critical,
}

impl Severity {
    /// Libellé textuel stable : « info », « warning » ou « critical ».
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Severity {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "warning" => Ok(Severity::Warning),
            "critical" => Ok(Severity::Critical),
            other => bail!(
                "gravité d'alerte inconnue : « {other} » (valeurs acceptées : info, warning, critical)"
            ),
        }
    }
}

/// Définition d'une alerte attachée à une recherche sauvegardée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertSpec {
    /// Nom de l'alerte.
    pub name: String,
    /// Condition de déclenchement décrite en clair (ex. « count >= 10 »).
    /// Le déclenchement effectif est toujours dominé par le seuil.
    pub condition: String,
    /// Gravité de l'alerte.
    pub severity: Severity,
    /// Nombre de résultats à partir duquel l'alerte se déclenche.
    pub threshold: usize,
    /// Actions à déclencher : « log », « email », « webhook » ou « script ».
    /// Les actions inconnues sont ignorées.
    pub actions: Vec<String>,
}

impl Default for AlertSpec {
    fn default() -> Self {
        AlertSpec {
            name: String::new(),
            condition: String::new(),
            severity: Severity::Warning,
            threshold: 1,
            actions: Vec::new(),
        }
    }
}

impl AlertSpec {
    /// Nouvelle alerte : sévérité « warning », seuil à 1, aucune action.
    pub fn new(name: impl Into<String>, condition: impl Into<String>) -> AlertSpec {
        AlertSpec {
            name: name.into(),
            condition: condition.into(),
            ..AlertSpec::default()
        }
    }

    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn with_threshold(mut self, threshold: usize) -> Self {
        self.threshold = threshold;
        self
    }

    pub fn with_actions(mut self, actions: Vec<String>) -> Self {
        self.actions = actions;
        self
    }
}

/// Une recherche sauvegardée : une requête SPL nommée, activable et
/// planifiable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedSearch {
    /// Nom unique de la recherche.
    pub name: String,
    /// Requête SPL de la recherche.
    pub search: String,
    /// Description libre.
    pub description: String,
    /// Expression cron de planification (5 champs), si la recherche est
    /// planifiée.
    pub cron: Option<String>,
    /// La recherche est-elle active ?
    pub enabled: bool,
    /// Alerte associée, si la recherche doit notifier.
    pub alert: Option<AlertSpec>,
    /// Nombre de résultats du dernier comptage (cache d'affichage).
    pub result_count: Option<usize>,
    /// Horodatage de création (millisecondes depuis l'époque Unix).
    pub created_at: i64,
    /// Horodatage de la dernière exécution planifiée.
    pub last_run: Option<i64>,
    /// Nombre de résultats de la dernière exécution.
    pub last_result_count: Option<usize>,
}

impl Default for SavedSearch {
    fn default() -> Self {
        SavedSearch {
            name: String::new(),
            search: String::new(),
            description: String::new(),
            cron: None,
            enabled: true,
            alert: None,
            result_count: None,
            created_at: crate::time::now_millis(),
            last_run: None,
            last_result_count: None,
        }
    }
}

impl SavedSearch {
    /// Nouvelle recherche sauvegardée, activée et sans planification.
    pub fn new(name: impl Into<String>, search: impl Into<String>) -> SavedSearch {
        SavedSearch {
            name: name.into(),
            search: search.into(),
            ..SavedSearch::default()
        }
    }

    /// Attache une expression cron à la recherche.
    pub fn with_cron(mut self, cron: impl Into<String>) -> Self {
        self.cron = Some(cron.into());
        self
    }

    /// Attache une alerte à la recherche.
    pub fn with_alert(mut self, alert: AlertSpec) -> Self {
        self.alert = Some(alert);
        self
    }

    /// Renseigne la description de la recherche.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Active ou désactive la recherche.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Magasin de recherches sauvegardées : en mémoire, et éventuellement adossé
/// à un fichier JSON.
#[derive(Debug, Default)]
pub struct SavedSearchStore {
    /// Recherches indexées par nom (l'ordre des noms est donc stable).
    searches: BTreeMap<String, SavedSearch>,
    /// Fichier JSON de persistance, si le magasin en a un.
    path: Option<PathBuf>,
}

impl SavedSearchStore {
    /// Magasin vide, sans fichier associé.
    pub fn new() -> SavedSearchStore {
        SavedSearchStore {
            searches: BTreeMap::new(),
            path: None,
        }
    }

    /// Ouvre un magasin adossé à un fichier JSON.
    ///
    /// Si le fichier n'existe pas encore, le magasin démarre vide ; s'il
    /// existe, il est désérialisé. Les erreurs de désérialisation sont
    /// explicites (chemin du fichier et cause JSON).
    pub fn open(path: impl AsRef<Path>) -> Result<SavedSearchStore> {
        let path = path.as_ref().to_path_buf();
        let mut store = SavedSearchStore {
            searches: BTreeMap::new(),
            path: Some(path.clone()),
        };
        if !path.exists() {
            return Ok(store);
        }
        let content = std::fs::read_to_string(&path).with_context(|| {
            format!(
                "lecture du fichier des recherches sauvegardées impossible : {}",
                path.display()
            )
        })?;
        let entries = parse_entries(&content).map_err(|e| {
            anyhow!(
                "fichier des recherches sauvegardées invalide ({}) : {e:#}",
                path.display()
            )
        })?;
        for entry in entries {
            store.searches.insert(entry.name.clone(), entry);
        }
        Ok(store)
    }

    /// Ajoute ou remplace une recherche, puis persiste si un fichier est
    /// configuré.
    pub fn put(&mut self, search: SavedSearch) -> Result<()> {
        self.searches.insert(search.name.clone(), search);
        self.save()
    }

    /// Recherche par nom.
    pub fn get(&self, name: &str) -> Option<&SavedSearch> {
        self.searches.get(name)
    }

    /// Supprime une recherche. Renvoie « true » si elle existait.
    pub fn remove(&mut self, name: &str) -> Result<bool> {
        let removed = self.searches.remove(name).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    /// Noms des recherches, par ordre alphabétique.
    pub fn names(&self) -> Vec<String> {
        self.searches.keys().cloned().collect()
    }

    /// Toutes les recherches, par ordre alphabétique.
    pub fn list(&self) -> Vec<&SavedSearch> {
        self.searches.values().collect()
    }

    /// Fichier JSON de persistance, si le magasin en a un.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Écrit le magasin sur disque. Sans effet si aucun fichier n'est
    /// configuré.
    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "création du répertoire des recherches sauvegardées impossible : {}",
                        parent.display()
                    )
                })?;
            }
        }
        let entries: Vec<&SavedSearch> = self.searches.values().collect();
        let json = serde_json::to_string_pretty(&entries)
            .context("sérialisation des recherches sauvegardées impossible")?;
        std::fs::write(path, json).with_context(|| {
            format!(
                "écriture du fichier des recherches sauvegardées impossible : {}",
                path.display()
            )
        })?;
        Ok(())
    }

    /// Recherches activées dont l'échéance cron est atteinte.
    ///
    /// Une recherche est due lorsque son expression cron correspond à la
    /// minute courante et qu'elle n'a pas déjà été exécutée pendant cette
    /// minute. Une recherche sans expression cron n'est jamais due.
    pub fn due(&self, now_ms: i64) -> Vec<&SavedSearch> {
        let mut out = Vec::new();
        for search in self.searches.values() {
            if !search.enabled {
                continue;
            }
            let Some(expr) = search.cron.as_deref() else {
                continue;
            };
            let cron = match parse_cron(expr) {
                Ok(cron) => cron,
                Err(e) => {
                    tracing::warn!(
                        "recherche « {} » : expression cron invalide ({e:#})",
                        search.name
                    );
                    continue;
                }
            };
            if !cron.matches(now_ms) {
                continue;
            }
            if let Some(last) = search.last_run {
                if same_minute(last, now_ms) {
                    continue;
                }
            }
            out.push(search);
        }
        out
    }

    /// Trace la dernière exécution d'une recherche : horodatage et nombre de
    /// résultats. Renvoie « false » si la recherche est inconnue.
    pub fn record_run(&mut self, name: &str, now_ms: i64, count: usize) -> bool {
        let Some(search) = self.searches.get_mut(name) else {
            return false;
        };
        search.last_run = Some(now_ms);
        search.last_result_count = Some(count);
        search.result_count = Some(count);
        true
    }
}

/// Désérialise le contenu d'un fichier de recherches sauvegardées.
///
/// Deux formes sont acceptées : un tableau JSON d'objets, ou un objet JSON
/// indexé par le nom de la recherche.
fn parse_entries(content: &str) -> Result<Vec<SavedSearch>> {
    if content.trim().is_empty() {
        return Ok(Vec::new());
    }
    match serde_json::from_str::<Vec<SavedSearch>>(content) {
        Ok(entries) => Ok(entries),
        Err(err_list) => match serde_json::from_str::<BTreeMap<String, SavedSearch>>(content) {
            Ok(map) => Ok(map
                .into_iter()
                .map(|(key, mut entry)| {
                    if entry.name.is_empty() {
                        entry.name = key;
                    }
                    entry
                })
                .collect()),
            Err(err_map) => bail!(
                "contenu JSON illisible, ni tableau ni objet de recherches (liste : {err_list} ; objet : {err_map})"
            ),
        },
    }
}

/// Deux horodatages tombent-ils dans la même minute ?
fn same_minute(a_ms: i64, b_ms: i64) -> bool {
    a_ms.div_euclid(60_000) == b_ms.div_euclid(60_000)
}

/// Expression cron simple : cinq champs
/// « minute heure jour mois jour-semaine ».
///
/// Valeurs acceptées dans un champ : « * », « */n », « a », « a-b »,
/// « a-b/n » et « a,n,m ». Chaque valeur doit rester dans le domaine de son
/// champ (minute 0-59, heure 0-23, jour 1-31, mois 1-12, jour-semaine 0-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    days: Vec<u32>,
    months: Vec<u32>,
    weekdays: Vec<u32>,
}

impl Cron {
    /// L'horodatage correspond-il à l'expression ?
    ///
    /// La conversion se fait en heure locale (chrono::Local). Les cinq
    /// champs sont combinés en ET : le jour et le jour-semaine doivent
    /// tous deux correspondre.
    pub fn matches(&self, ts_ms: i64) -> bool {
        let Some(dt) = chrono::Local.timestamp_millis_opt(ts_ms).single() else {
            return false;
        };
        self.minutes.contains(&dt.minute())
            && self.hours.contains(&dt.hour())
            && self.days.contains(&dt.day())
            && self.months.contains(&dt.month())
            && self.weekdays.contains(&dt.weekday().num_days_from_sunday())
    }
}

/// Analyse une expression cron en cinq champs.
pub fn parse_cron(expr: &str) -> Result<Cron> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        bail!(
            "expression cron invalide : 5 champs attendus (minute heure jour mois jour-semaine), {} champ(s) reçu(s) dans « {expr} »",
            fields.len()
        );
    }
    let minutes = parse_field(fields[0], 0, 59, "minute")?;
    let hours = parse_field(fields[1], 0, 23, "heure")?;
    let days = parse_field(fields[2], 1, 31, "jour")?;
    let months = parse_field(fields[3], 1, 12, "mois")?;
    let weekdays = parse_field(fields[4], 0, 6, "jour-semaine")?;
    Ok(Cron {
        minutes,
        hours,
        days,
        months,
        weekdays,
    })
}

/// Analyse un champ cron (liste de valeurs) et renvoie les valeurs retenues.
fn parse_field(field: &str, min: u32, max: u32, label: &str) -> Result<Vec<u32>> {
    let mut out: Vec<u32> = Vec::new();
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            bail!("champ « {label} » : valeur vide dans la liste « {field} »");
        }
        let (range_part, step) = match part.split_once('/') {
            Some((range, step_text)) => {
                let step = step_text.trim().parse::<u32>().map_err(|_| {
                    anyhow!(
                        "champ « {label} » : pas « {step_text} » invalide (entier positif attendu)"
                    )
                })?;
                if step == 0 {
                    bail!(
                        "champ « {label} » : pas « {step_text} » invalide (doit être supérieur à zéro)"
                    );
                }
                (range.trim(), step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((low, high)) = range_part.split_once('-') {
            (
                parse_value(low, label, min, max)?,
                parse_value(high, label, min, max)?,
            )
        } else {
            let value = parse_value(range_part, label, min, max)?;
            if part.contains('/') {
                (value, max)
            } else {
                (value, value)
            }
        };
        if start > end {
            bail!("champ « {label} » : intervalle « {part} » inversé");
        }
        let mut value = start;
        while value <= end {
            out.push(value);
            value += step;
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Analyse une valeur numérique de champ cron et vérifie son domaine.
fn parse_value(text: &str, label: &str, min: u32, max: u32) -> Result<u32> {
    let value = text.trim().parse::<u32>().map_err(|_| {
        anyhow!(
            "champ « {label} » : valeur « {text} » invalide (entier attendu entre {min} et {max})"
        )
    })?;
    if value < min || value > max {
        bail!("champ « {label} » : valeur {value} hors du domaine {min}-{max}");
    }
    Ok(value)
}

/// Alerte déclenchée par une recherche sauvegardée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    /// Nom de l'alerte.
    pub name: String,
    /// Nom de la recherche sauvegardée à l'origine de l'alerte.
    pub search: String,
    /// Gravité de l'alerte.
    pub severity: Severity,
    /// Nombre de résultats ayant déclenché l'alerte.
    pub count: usize,
    /// Message lisible par un humain.
    pub message: String,
    /// Horodatage du déclenchement (millisecondes depuis l'époque Unix).
    pub ts: i64,
}

/// Planificateur : exécute les recherches sauvegardées arrivées à échéance.
#[derive(Debug)]
pub struct Scheduler {
    store: SavedSearchStore,
}

impl Scheduler {
    /// Planificateur adossé à un magasin de recherches.
    pub fn new(store: SavedSearchStore) -> Scheduler {
        Scheduler { store }
    }

    /// Magasin de recherches, en lecture.
    pub fn store(&self) -> &SavedSearchStore {
        &self.store
    }

    /// Magasin de recherches, en écriture.
    pub fn store_mut(&mut self) -> &mut SavedSearchStore {
        &mut self.store
    }

    /// Specification d'alerte d'une recherche sauvegardee.
    ///
    /// Elle permet a l'appelant d'executer les actions declarees quand le
    /// planificateur a produit un evenement.
    pub fn spec_alerte(&self, recherche: &str) -> Option<AlertSpec> {
        self.store.get(recherche).and_then(|s| s.alert.clone())
    }

    /// Exécute les recherches dues et renvoie les alertes déclenchées.
    ///
    /// Pour chaque recherche due : la requête SPL est analysée puis
    /// exécutée sur le moteur, la trace d'exécution est mise à jour
    /// (« last_run », « last_result_count ») et le magasin est persisté. Une
    /// alerte est produite lorsque la recherche en définit une et que le
    /// nombre de résultats atteint le seuil.
    ///
    /// Une recherche dont la requête SPL est invalide ou dont l'exécution
    /// échoue est journalisée puis ignorée : elle n'interrompt pas les
    /// autres recherches du lot.
    pub fn tick<B: Backend>(&mut self, backend: &B, now_ms: i64) -> Result<Vec<AlertEvent>> {
        let due: Vec<String> = self
            .store
            .due(now_ms)
            .iter()
            .map(|search| search.name.clone())
            .collect();
        let mut alerts = Vec::new();
        for name in due {
            let Some(search) = self.store.get(&name).cloned() else {
                continue;
            };
            let pipeline = match crate::spl::parse(&search.search) {
                Ok(pipeline) => pipeline,
                Err(e) => {
                    tracing::warn!("recherche « {name} » : requête SPL invalide ({e})");
                    continue;
                }
            };
            let events = match crate::spl::execute(backend, &pipeline, DEFAULT_RESULT_LIMIT) {
                Ok(events) => events,
                Err(e) => {
                    tracing::warn!("recherche « {name} » : exécution impossible ({e:#})");
                    continue;
                }
            };
            let count = events.len();
            self.store.record_run(&name, now_ms, count);
            self.store.save()?;
            if let Some(spec) = &search.alert {
                if count >= spec.threshold {
                    alerts.push(build_alert(&search, spec, count, now_ms));
                }
            }
        }
        Ok(alerts)
    }
}

/// Construit l'événement d'alerte correspondant à une recherche.
fn build_alert(search: &SavedSearch, spec: &AlertSpec, count: usize, ts: i64) -> AlertEvent {
    AlertEvent {
        name: spec.name.clone(),
        search: search.name.clone(),
        severity: spec.severity,
        count,
        message: format!(
            "alerte « {} » déclenchée sur la recherche « {} » : {} résultat(s), seuil {} (gravité {})",
            spec.name,
            search.name,
            count,
            spec.threshold,
            spec.severity.as_str()
        ),
        ts,
    }
}

/// Type d'action d'alerte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    /// Ecrit l'alerte dans le journal.
    Log,
    /// Envoie un courriel. Le SMTP n'est pas implemente : le message est
    /// ecrit dans le journal.
    Email,
    /// Envoie la charge utile sur une URL HTTP ou HTTPS.
    Webhook,
    /// Execute une commande.
    Script,
}

/// Une action d'alerte analysee.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    /// Type d'action.
    pub kind: ActionKind,
    /// Parametre de l'action : destinataire, URL ou commande.
    pub argument: String,
}

impl Action {
    /// Analyse une action declaree dans une recherche sauvegardee.
    ///
    /// Le format est `type` ou `type argument` : `webhook http(s)://…`,
    /// `script /chemin/vers/script.sh`, `email admin@example.org`. Une
    /// action inconnue est ignoree.
    pub fn analyser(declaration: &str) -> Option<Action> {
        let texte = declaration.trim();
        let (mot, argument) = match texte.split_once(char::is_whitespace) {
            Some((mot, reste)) => (mot, reste.trim().to_string()),
            None => (texte, String::new()),
        };
        let kind = match mot.to_ascii_lowercase().as_str() {
            "log" => ActionKind::Log,
            "email" => ActionKind::Email,
            "webhook" => ActionKind::Webhook,
            "script" => ActionKind::Script,
            _ => return None,
        };
        Some(Action { kind, argument })
    }
}

/// Execute les actions d'une alerte et renvoie le compte rendu.
///
/// Les actions sont executees dans l'ordre de la declaration. Une action
/// qui echoue n'interrompt pas les suivantes : chacune produit une ligne
/// de compte rendu, prefixedee par le nom de l'alerte.
pub async fn executer_actions(spec: &AlertSpec, event: &AlertEvent) -> Vec<String> {
    let mut out = Vec::new();
    for declaration in &spec.actions {
        let Some(action) = Action::analyser(declaration) else {
            continue;
        };
        let ligne = match action.kind {
            ActionKind::Log => executer_log(&action, event),
            ActionKind::Email => executer_email(&action, event),
            ActionKind::Webhook => executer_webhook(&action, event).await,
            ActionKind::Script => executer_script(&action, event).await,
        };
        tracing::warn!("alerte « {} » : {}", event.name, ligne);
        out.push(ligne);
    }
    out
}

/// Ecrit l'alerte dans le journal.
fn executer_log(_action: &Action, event: &AlertEvent) -> String {
    let message = substitute(
        "log [{severity}] {name} | {search} | {count} | {message}",
        event,
    );
    tracing::warn!("{message}");
    message
}

/// Rend le message d'un courriel.
///
/// L'envoi n'est pas assure : le SMTP n'est pas implemente. Le message est
/// ecrit dans le journal, comme l'action « log ».
fn executer_email(action: &Action, event: &AlertEvent) -> String {
    let mut message = substitute("email [{severity}] {name} | {search} | {message}", event);
    if !action.argument.is_empty() {
        message = format!("{message} | {destinataire}", destinataire = action.argument);
    }
    tracing::warn!("{message}");
    message
}

/// Envoie la charge utile de l'alerte sur une URL HTTP ou HTTPS.
///
/// Les delais d'attente evitent qu'une cible muette ne bloque le
/// planificateur.
async fn executer_webhook(action: &Action, event: &AlertEvent) -> String {
    let payload = charge_webhook(event);
    match envoyer_webhook(&action.argument, &payload).await {
        Ok(code) => format!(
            "webhook {code} | {action_argument}",
            action_argument = action.argument
        ),
        Err(e) => format!("webhook en echec : {e} | {}", action.argument),
    }
}

/// Execute la commande d'un script.
///
/// La commande est passee a un shell : elle herite des droits du
/// serveur. Elle est lancee dans une tache de fond, avec un delai
/// d'attente : au-dela, l'action est abandonnee, mais le script continue.
async fn executer_script(action: &Action, event: &AlertEvent) -> String {
    let commande = substitute(&action.argument, event);
    if commande.trim().is_empty() {
        return "script sans commande".to_string();
    }
    let tache = tokio::task::spawn_blocking(move || {
        // Le shell depend de la plateforme : « sh » n'existe pas sur
        // Windows, ou une commande interne comme « echo » passe par cmd /C.
        if cfg!(windows) {
            std::process::Command::new("cmd")
                .arg("/C")
                .arg(&commande)
                .output()
        } else {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&commande)
                .output()
        }
    });
    match tokio::time::timeout(std::time::Duration::from_secs(60), tache).await {
        Ok(Ok(Ok(sortie))) => {
            let code = sortie.status.code().unwrap_or(-1);
            let texte = String::from_utf8_lossy(&sortie.stderr);
            if code == 0 {
                format!("script ok ({code})")
            } else {
                format!("script en echec ({code}) : {}", texte.trim())
            }
        }
        Ok(Ok(Err(e))) => format!("script impossible : {e}"),
        Ok(Err(e)) => format!("script abandonne : {e}"),
        Err(_) => "script abandonne : delai depasse".to_string(),
    }
}

/// Charge utile envoyee par l'action « webhook ».
fn charge_webhook(event: &AlertEvent) -> String {
    let payload = serde_json::json!({
        "severity": event.severity.as_str(),
        "name": event.name.clone(),
        "search": event.search.clone(),
        "count": event.count,
        "message": event.message.clone(),
    });
    payload.to_string()
}

/// Decoupe "hote[:port]" en (hote, port), avec un port par defaut.
fn decouper_hote(hote_port: &str, port_defaut: u16) -> (String, u16) {
    match hote_port.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.trim_matches(|c| c == '[' || c == ']').to_string(), port),
            Err(_) => (hote_port.to_string(), port_defaut),
        },
        None => (hote_port.to_string(), port_defaut),
    }
}

/// Envoie une charge utile JSON sur une URL HTTP ou HTTPS.
///
/// Le client est minimal : une seule requete, avec un delai d'attente. En
/// HTTPS, le certificat du serveur est verifie par les racines webpki. Il
/// renvoie le code de reponse.
async fn envoyer_webhook(url: &str, payload: &str) -> Result<String, String> {
    envoyer_webhook_avec_ca(url, payload, None).await
}

/// Variante d'envoyer_webhook acceptant une CA PEM supplementaire (tests,
/// autorite interne).
async fn envoyer_webhook_avec_ca(
    url: &str,
    payload: &str,
    ca_pem: Option<&[u8]>,
) -> Result<String, String> {
    let lower = url.to_ascii_lowercase();
    let (tls, reste) = if lower.starts_with("https://") {
        (true, &url["https://".len()..])
    } else if lower.starts_with("http://") {
        (false, &url["http://".len()..])
    } else {
        return Err("seule une URL http:// ou https:// est geree".to_string());
    };
    let (hote_port, chemin) = match reste.find('/') {
        Some(i) => (&reste[..i], &reste[i..]),
        None => (reste, "/"),
    };
    if hote_port.is_empty() {
        return Err("hote vide".to_string());
    }
    let (hote, port) = decouper_hote(hote_port, if tls { 443 } else { 80 });
    let delai = std::time::Duration::from_secs(10);
    let tcp = tokio::time::timeout(delai, tokio::net::TcpStream::connect((hote.as_str(), port)))
        .await
        .map_err(|_| "delai depasse")?
        .map_err(|e| e.to_string())?;
    if tls {
        let config = crate::tls::config_client(ca_pem).map_err(|e| e.to_string())?;
        let connecteur = tokio_rustls::TlsConnector::from(config);
        let nom = crate::tls::nom_serveur(&hote).map_err(|e| e.to_string())?;
        let mut flux = tokio::time::timeout(delai, connecteur.connect(nom, tcp))
            .await
            .map_err(|_| "delai depasse")?
            .map_err(|e| e.to_string())?;
        echanger_webhook(&mut flux, chemin, hote_port, payload).await
    } else {
        let mut flux = tcp;
        echanger_webhook(&mut flux, chemin, hote_port, payload).await
    }
}

/// Ecrit la requete de webhook et renvoie le code de statut lu.
async fn echanger_webhook<S>(
    flux: &mut S,
    chemin: &str,
    hote: &str,
    payload: &str,
) -> Result<String, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let requete = format!(
        "POST {chemin} HTTP/1.1\r\nHost: {hote}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    tokio::io::AsyncWriteExt::write_all(flux, requete.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut reponse = Vec::new();
    let mut tampon = [0u8; 512];
    loop {
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::io::AsyncReadExt::read(flux, &mut tampon),
        )
        .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                reponse.extend_from_slice(&tampon[..n]);
                if reponse.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => break,
        }
    }
    let texte = String::from_utf8_lossy(&reponse);
    let code = texte
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("?")
        .to_string();
    Ok(code)
}

/// Rend les messages correspondant aux actions d'une alerte.
///
/// Les motifs « {name} », « {search} », « {severity} », « {count} » et
/// « {message} » sont remplacés par les valeurs de l'événement. Seules les
/// actions « log », « email », « webhook » et « script » sont reconnues :
/// toute autre action est ignorée silencieusement.
pub fn render_actions(spec: &AlertSpec, event: &AlertEvent) -> Vec<String> {
    spec.actions
        .iter()
        .filter_map(|action| render_action(action, event))
        .collect()
}

/// Rend une action individuelle, ou « None » si l'action est inconnue.
fn render_action(action: &str, event: &AlertEvent) -> Option<String> {
    let analyse = Action::analyser(action)?;
    match analyse.kind {
        ActionKind::Log => Some(substitute(
            "log [{severity}] {name} | {search} | {count} | {message}",
            event,
        )),
        ActionKind::Email => Some(substitute(
            "email [{severity}] {name} | {search} | {message}",
            event,
        )),
        ActionKind::Webhook => Some(format!("webhook {}", charge_webhook(event))),
        ActionKind::Script => Some(substitute("script {message}", event)),
    }
}

/// Remplace les motifs d'un modèle par les valeurs de l'événement.
fn substitute(template: &str, event: &AlertEvent) -> String {
    template
        .replace("{name}", &event.name)
        .replace("{search}", &event.search)
        .replace("{severity}", event.severity.as_str())
        .replace("{count}", &event.count.to_string())
        .replace("{message}", &event.message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;
    use crate::spl::SearchRequest;
    use chrono::Local;

    /// Backend de test : renvoie toujours la même liste d'événements.
    struct FauxBackend {
        evenements: Vec<Event>,
    }

    impl Backend for FauxBackend {
        fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
            Ok(self.evenements.clone())
        }
    }

    /// Construit un événement minimal.
    fn evenement(raw: &str) -> Event {
        Event {
            time: 1_767_225_600_000,
            index: "main".to_string(),
            host: "web01".to_string(),
            source: "src".to_string(),
            sourcetype: "st".to_string(),
            raw: raw.to_string(),
            fields: BTreeMap::new(),
        }
    }

    /// Horodatage local du 27/12/2026 à l'heure indiquée.
    fn instant(heure: u32, minute: u32) -> i64 {
        Local
            .with_ymd_and_hms(2026, 12, 27, heure, minute, 0)
            .unwrap()
            .timestamp_millis()
    }

    /// Répertoire de test dedie a un test (hors des sources).
    ///
    /// Un sous-repertoire par test evite que deux tests paralleles effacent
    /// ou relisent le meme fichier.
    fn repertoire_test(nom: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-saved")
            .join(nom)
    }

    #[test]
    fn creation_d_une_recherche_sauvee() {
        let recherche =
            SavedSearch::new("erreurs", "search error").with_description("Erreurs applicatives");
        assert_eq!(recherche.name, "erreurs");
        assert_eq!(recherche.search, "search error");
        assert_eq!(recherche.description, "Erreurs applicatives");
        assert!(recherche.enabled);
        assert!(recherche.cron.is_none());
        assert!(recherche.alert.is_none());
        assert!(recherche.last_run.is_none());
        assert!(recherche.last_result_count.is_none());
    }

    #[test]
    fn alerte_par_defaut_et_gravite() {
        let alerte = AlertSpec::new("fuite", "count >= 10");
        assert_eq!(alerte.name, "fuite");
        assert_eq!(alerte.condition, "count >= 10");
        assert_eq!(alerte.severity, Severity::Warning);
        assert_eq!(alerte.threshold, 1);
        assert!(alerte.actions.is_empty());
        assert_eq!(Severity::Info.as_str(), "info");
        assert_eq!(Severity::Warning.as_str(), "warning");
        assert_eq!(Severity::Critical.as_str(), "critical");
        assert!("critical".parse::<Severity>().is_ok());
        assert!("inconnu".parse::<Severity>().is_err());
    }

    #[test]
    fn sauvegarde_et_relecture_du_fichier_json() {
        let repertoire = repertoire_test("sauvegarde");
        let _ = std::fs::remove_dir_all(&repertoire);
        std::fs::create_dir_all(&repertoire).unwrap();
        let chemin = repertoire.join("saved-searches.json");

        let mut magasin = SavedSearchStore::open(&chemin).unwrap();
        assert!(magasin.list().is_empty());
        magasin
            .put(SavedSearch::new("a", "search x").with_cron("0 * * * *"))
            .unwrap();
        magasin.put(SavedSearch::new("b", "search y")).unwrap();

        let recharge = SavedSearchStore::open(&chemin).unwrap();
        assert_eq!(recharge.names(), vec!["a".to_string(), "b".to_string()]);
        assert_eq!(
            recharge.get("a").and_then(|s| s.cron.clone()),
            Some("0 * * * *".to_string())
        );
        assert!(recharge.get("b").and_then(|s| s.cron.clone()).is_none());
    }

    #[test]
    fn suppression_d_une_recherche() {
        let mut magasin = SavedSearchStore::new();
        magasin.put(SavedSearch::new("a", "search x")).unwrap();
        assert!(magasin.remove("a").unwrap());
        assert!(!magasin.remove("a").unwrap());
        assert!(magasin.get("a").is_none());
        assert!(magasin.names().is_empty());
    }

    #[test]
    fn analyse_d_un_cron_valide() {
        let cron = parse_cron("*/5 0-12 1,15 * 1-5").unwrap();
        assert_eq!(cron.minutes, (0..60).step_by(5).collect::<Vec<u32>>());
        assert_eq!(cron.hours, (0..=12).collect::<Vec<u32>>());
        assert_eq!(cron.days, vec![1, 15]);
        assert_eq!(cron.months, (1..=12).collect::<Vec<u32>>());
        assert_eq!(cron.weekdays, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn cron_invalide_nombre_de_champs() {
        let erreur = parse_cron("* * * *").unwrap_err();
        assert!(erreur.to_string().contains("5 champs"));
        assert!(parse_cron("").is_err());
        assert!(parse_cron("* * * * * *").is_err());
    }

    #[test]
    fn cron_invalide_valeurs_hors_domaine() {
        let erreur = parse_cron("60 * * * *").unwrap_err();
        assert!(erreur.to_string().contains("minute"));
        let erreur = parse_cron("* 24 * * *").unwrap_err();
        assert!(erreur.to_string().contains("heure"));
        let erreur = parse_cron("* * 0 * *").unwrap_err();
        assert!(erreur.to_string().contains("jour"));
        let erreur = parse_cron("* * * 13 *").unwrap_err();
        assert!(erreur.to_string().contains("mois"));
        let erreur = parse_cron("* * * * 7").unwrap_err();
        assert!(erreur.to_string().contains("jour-semaine"));
    }

    #[test]
    fn cron_invalide_syntaxe() {
        assert!(parse_cron("abc * * * *").is_err());
        assert!(parse_cron("*/0 * * * *").is_err());
        assert!(parse_cron("10-5 * * * *").is_err());
        assert!(parse_cron("1,,2 * * * *").is_err());
        assert!(parse_cron("1/ * * * *").is_err());
    }

    #[test]
    fn correspondance_cron_horaire() {
        let cron = parse_cron("0 * * * *").unwrap();
        assert!(cron.matches(instant(9, 0)));
        assert!(!cron.matches(instant(9, 30)));
        let quart = parse_cron("*/15 * * * *").unwrap();
        assert!(quart.matches(instant(9, 15)));
        assert!(!quart.matches(instant(9, 16)));
    }

    #[test]
    fn recherches_dues_selont_cron_et_activation() {
        let mut magasin = SavedSearchStore::new();
        magasin
            .put(SavedSearch::new("active", "search a").with_cron("* * * * *"))
            .unwrap();
        magasin
            .put(
                SavedSearch::new("desactivee", "search b")
                    .with_cron("* * * * *")
                    .with_enabled(false),
            )
            .unwrap();
        magasin
            .put(SavedSearch::new("sans_cron", "search c"))
            .unwrap();

        let dues = magasin.due(instant(9, 0));
        assert_eq!(dues.len(), 1);
        assert_eq!(dues[0].name, "active");
    }

    #[test]
    fn execution_par_le_planificateur() {
        let mut magasin = SavedSearchStore::new();
        magasin
            .put(SavedSearch::new("erreurs", "search error").with_cron("* * * * *"))
            .unwrap();
        let mut planificateur = Scheduler::new(magasin);
        let backend = FauxBackend {
            evenements: vec![evenement("error 1"), evenement("error 2")],
        };

        let alertes = planificateur.tick(&backend, instant(9, 0)).unwrap();
        assert!(alertes.is_empty());
        let recherche = planificateur.store().get("erreurs").unwrap();
        assert_eq!(recherche.last_run, Some(instant(9, 0)));
        assert_eq!(recherche.last_result_count, Some(2));

        // Une seconde exécution dans la même minute est évitée.
        let alertes = planificateur.tick(&backend, instant(9, 0)).unwrap();
        assert!(alertes.is_empty());
    }

    #[test]
    fn declenchement_d_alerte_au_dessus_du_seuil() {
        let alerte = AlertSpec::new("trop d'erreurs", "count >= 2")
            .with_threshold(2)
            .with_severity(Severity::Critical);
        let mut magasin = SavedSearchStore::new();
        magasin
            .put(
                SavedSearch::new("erreurs", "search error")
                    .with_cron("* * * * *")
                    .with_alert(alerte),
            )
            .unwrap();
        let mut planificateur = Scheduler::new(magasin);
        let backend = FauxBackend {
            evenements: vec![evenement("error 1"), evenement("error 2")],
        };

        let alertes = planificateur.tick(&backend, instant(9, 0)).unwrap();
        assert_eq!(alertes.len(), 1);
        assert_eq!(alertes[0].name, "trop d'erreurs");
        assert_eq!(alertes[0].search, "erreurs");
        assert_eq!(alertes[0].severity, Severity::Critical);
        assert_eq!(alertes[0].count, 2);
        assert_eq!(alertes[0].ts, instant(9, 0));
        assert!(alertes[0].message.contains("2 résultat"));
    }

    #[test]
    fn aucune_alerte_sous_le_seuil() {
        let alerte = AlertSpec::new("trop d'erreurs", "count >= 5").with_threshold(5);
        let mut magasin = SavedSearchStore::new();
        magasin
            .put(
                SavedSearch::new("erreurs", "search error")
                    .with_cron("* * * * *")
                    .with_alert(alerte),
            )
            .unwrap();
        let mut planificateur = Scheduler::new(magasin);
        let backend = FauxBackend {
            evenements: vec![evenement("error 1"), evenement("error 2")],
        };

        let alertes = planificateur.tick(&backend, instant(9, 0)).unwrap();
        assert!(alertes.is_empty());
        assert_eq!(
            planificateur
                .store()
                .get("erreurs")
                .and_then(|s| s.last_result_count),
            Some(2)
        );
    }

    #[test]
    fn requete_spl_invalide_n_interrompt_pas_le_tick() {
        let mut magasin = SavedSearchStore::new();
        magasin
            .put(SavedSearch::new("cassee", "search | |").with_cron("* * * * *"))
            .unwrap();
        magasin
            .put(SavedSearch::new("valide", "search error").with_cron("* * * * *"))
            .unwrap();
        let mut planificateur = Scheduler::new(magasin);
        let backend = FauxBackend {
            evenements: vec![evenement("error 1")],
        };

        let alertes = planificateur.tick(&backend, instant(9, 0)).unwrap();
        assert!(alertes.is_empty());
        assert!(planificateur
            .store()
            .get("cassee")
            .unwrap()
            .last_run
            .is_none());
        assert_eq!(
            planificateur
                .store()
                .get("valide")
                .unwrap()
                .last_result_count,
            Some(1)
        );
    }

    #[test]
    fn rendu_des_actions_avec_substitution() {
        let spec = AlertSpec::new("alerte", "count >= 3").with_actions(vec![
            "log".to_string(),
            "email".to_string(),
            "webhook".to_string(),
            "script".to_string(),
            "inconnue".to_string(),
        ]);
        let event = AlertEvent {
            name: "alerte".to_string(),
            search: "recherche".to_string(),
            severity: Severity::Warning,
            count: 3,
            message: "trois resultats".to_string(),
            ts: instant(9, 0),
        };

        let rendus = render_actions(&spec, &event);
        assert_eq!(rendus.len(), 4);
        for rendu in &rendus {
            assert!(!rendu.contains("{name}"));
            assert!(!rendu.contains("{severity}"));
            assert!(!rendu.contains("{count}"));
            assert!(!rendu.contains("{message}"));
            assert!(!rendu.contains("{search}"));
        }
        assert!(rendus[0].contains("log"));
        assert!(rendus[0].contains("warning"));
        assert!(rendus[0].contains("alerte"));
        assert!(rendus[0].contains("recherche"));
        assert!(rendus[0].contains("trois resultats"));
        assert!(rendus[1].contains("email"));
        assert!(rendus[2].contains("\"count\":3"));
        assert!(rendus[2].contains("\"severity\":\"warning\""));
        assert!(rendus[3].contains("script"));
        assert!(rendus[3].contains("trois resultats"));
    }

    #[test]
    fn analyse_les_actions() {
        let action = Action::analyser("webhook http://exemple.test/hook").unwrap();
        assert_eq!(action.kind, ActionKind::Webhook);
        assert_eq!(action.argument, "http://exemple.test/hook");
        let action = Action::analyser("log").unwrap();
        assert_eq!(action.kind, ActionKind::Log);
        assert!(action.argument.is_empty());
        let action = Action::analyser("script /bin/true").unwrap();
        assert_eq!(action.kind, ActionKind::Script);
        assert_eq!(action.argument, "/bin/true");
        // Une action inconnue est ignoree.
        assert!(Action::analyser("inconnue").is_none());
    }

    #[tokio::test]
    async fn execute_les_actions() {
        let spec = AlertSpec::new("alerte", "count >= 3").with_actions(vec![
            "log".to_string(),
            "script echo bonjour".to_string(),
            "inconnue".to_string(),
        ]);
        let event = AlertEvent {
            name: "alerte".to_string(),
            search: "recherche".to_string(),
            severity: Severity::Warning,
            count: 3,
            message: "trois resultats".to_string(),
            ts: instant(9, 0),
        };
        let compte = executer_actions(&spec, &event).await;
        // L'action inconnue est ignoree, les deux autres sont executees.
        assert_eq!(compte.len(), 2);
        assert!(compte[0].contains("trois resultats"));
        assert!(compte[1].contains("script ok"));
    }

    #[tokio::test]
    async fn le_webhook_envoie_la_charge_utile() {
        let serveur = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adresse = serveur.local_addr().unwrap();
        let tache = tokio::spawn(async move {
            let (mut flux, _) = serveur.accept().await.unwrap();
            let mut recu = Vec::new();
            let mut tampon = [0u8; 1024];
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut flux, &mut tampon)
                    .await
                    .unwrap();
                if n == 0 {
                    break;
                }
                recu.extend_from_slice(&tampon[..n]);
                if recu.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let reponse = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            tokio::io::AsyncWriteExt::write_all(&mut flux, reponse.as_bytes())
                .await
                .unwrap();
            String::from_utf8_lossy(&recu).to_string()
        });

        let spec = AlertSpec::new("alerte", "count >= 3")
            .with_actions(vec![format!("webhook http://{adresse}/hook")]);
        let event = AlertEvent {
            name: "alerte".to_string(),
            search: "recherche".to_string(),
            severity: Severity::Critical,
            count: 3,
            message: "trois resultats".to_string(),
            ts: instant(9, 0),
        };
        let compte = executer_actions(&spec, &event).await;
        assert_eq!(compte.len(), 1);
        assert!(compte[0].contains("200"), "compte rendu : {}", compte[0]);

        let requete = tache.await.unwrap();
        assert!(requete.contains("POST /hook HTTP/1.1"));
        assert!(requete.contains("\"name\":\"alerte\""));
        assert!(requete.contains("\"count\":3"));
    }

    #[tokio::test]
    async fn le_webhook_https_envoie_la_charge_utile() {
        use std::sync::Arc;
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.pem();
        let config = crate::tls::config_serveur(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let accepteur = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let serveur = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = serveur.local_addr().unwrap().port();
        let tache = tokio::spawn(async move {
            let (flux, _) = serveur.accept().await.unwrap();
            let mut flux = accepteur.accept(flux).await.unwrap();
            let mut recu = Vec::new();
            let mut tampon = [0u8; 1024];
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut flux, &mut tampon)
                    .await
                    .unwrap();
                if n == 0 {
                    break;
                }
                recu.extend_from_slice(&tampon[..n]);
                if recu.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let reponse = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n";
            tokio::io::AsyncWriteExt::write_all(&mut flux, reponse.as_bytes())
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::flush(&mut flux).await.unwrap();
            tokio::io::AsyncWriteExt::shutdown(&mut flux).await.unwrap();
            String::from_utf8_lossy(&recu).to_string()
        });

        let code = envoyer_webhook_avec_ca(
            &format!("https://localhost:{port}/hook"),
            "{\"name\":\"alerte\"}",
            Some(cert_pem.as_bytes()),
        )
        .await
        .unwrap();
        assert_eq!(code, "202");
        let requete = tache.await.unwrap();
        assert!(requete.contains("POST /hook HTTP/1.1"));
        assert!(requete.contains("\"name\":\"alerte\""));
    }

    #[test]
    fn persistance_apres_execution_du_planificateur() {
        let repertoire = repertoire_test("planificateur");
        let _ = std::fs::remove_dir_all(&repertoire);
        std::fs::create_dir_all(&repertoire).unwrap();
        let chemin = repertoire.join("saved-searches.json");

        let mut magasin = SavedSearchStore::open(&chemin).unwrap();
        magasin
            .put(SavedSearch::new("erreurs", "search error").with_cron("* * * * *"))
            .unwrap();
        let mut planificateur = Scheduler::new(magasin);
        let backend = FauxBackend {
            evenements: vec![evenement("error 1")],
        };
        planificateur.tick(&backend, instant(9, 0)).unwrap();

        let recharge = SavedSearchStore::open(&chemin).unwrap();
        let recherche = recharge.get("erreurs").unwrap();
        assert_eq!(recherche.last_run, Some(instant(9, 0)));
        assert_eq!(recherche.last_result_count, Some(1));
    }
}

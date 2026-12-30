//! Actions des alertes. Leurs reglages viennent de la recherche, puis
//! d'`alert_actions.conf`.

use super::conditions::{raison, toujours};
use super::courrier;
use super::jetons::Jetons;
use crate::api::AppState;
use crate::noeud::Grappe;
use crate::objets::{Recherche, PERSONNE};
use crate::rendu::{xml, Rendu};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use urbex_core::auth::Identity;
use urbex_core::backend::Backend;
use urbex_core::config::{booleen, duree, parse_conf, ConfFile};
use urbex_core::connaissances::Cles;
use urbex_core::cron::parse_cron;
use urbex_core::entrees::scripts::{lanceur, permis};
use urbex_core::event::Event;
use urbex_core::http::HttpClient;
use urbex_core::langage::temps::strftime;
use urbex_core::langage::{self as moteur, Periode, Resultat, MAX_EVENEMENTS};

pub const CONF: &str = "alert_actions.conf";

/// Reglages livres, pour un `etc` qui n'a pas ce fichier.
static LIVRES: LazyLock<ConfFile> = LazyLock::new(|| {
    parse_conf(include_str!(
        "../../../../etc/system/default/alert_actions.conf"
    ))
});

/// Actions executees par urbex ; les autres sont des programmes.
const CONNUES: &[&str] = &[
    "email",
    "logevent",
    "lookup",
    "populate_lookup",
    "script",
    "summary_index",
    "webhook",
];

/// Une action d'une recherche, et ses reglages.
pub struct Action {
    pub nom: String,
    conf: Cles,
    /// Ceux de la recherche : `action.<nom>.*`.
    propres: BTreeMap<String, String>,
    /// Application qui declare une action a programme.
    dossier: Option<PathBuf>,
}

impl Action {
    /// Vide si le reglage manque.
    pub fn param(&self, nom: &str) -> &str {
        match self.propres.get(nom).map(|v| v.trim()) {
            Some(v) if !v.is_empty() => v,
            _ => self.du_systeme(nom),
        }
    }

    /// Reglage que la recherche ne peut pas changer.
    pub fn du_systeme(&self, nom: &str) -> &str {
        self.conf.get(nom).map_or("", |v| v.trim())
    }

    pub fn actif(&self, nom: &str) -> bool {
        booleen(self.param(nom))
    }

    /// Vrai si la recherche donne sa propre valeur.
    pub fn remplace(&self, nom: &str) -> bool {
        self.propres.get(nom).is_some_and(|v| !v.trim().is_empty())
    }

    fn delai(&self) -> Duration {
        Duration::from_secs(duree(self.param("maxtime")).unwrap_or(300).max(1) as u64)
    }

    fn noms(&self) -> impl Iterator<Item = &String> {
        self.conf.keys().chain(self.propres.keys())
    }
}

/// Noms des actions demandees par une recherche.
pub fn demandees(r: &Recherche) -> Vec<&str> {
    let actives = r.params.iter().filter(|(_, v)| booleen(v));
    let noms = actives.filter_map(|(k, _)| k.strip_prefix("action."));
    noms.filter(|a| !a.contains('.')).collect()
}

/// Nulle si aucune application ne declare cette action.
pub fn lire(app: &AppState, r: &Recherche, nom: &str) -> Option<Action> {
    let (mut conf, dossier) = app
        .objets
        .stanza(CONF, &r.app, nom)
        .unwrap_or_else(|| (Cles::new(), None));
    let programme = conf.get("is_custom").is_some_and(|v| booleen(v));
    if !CONNUES.contains(&nom) && !programme {
        return None;
    }
    for (k, v) in LIVRES.cles(nom) {
        conf.entry(k.to_string()).or_insert_with(|| v.to_string());
    }
    let prefixe = format!("action.{nom}.");
    let propres = r.params.iter();
    let propres = propres.filter_map(|(k, v)| Some((k.strip_prefix(&prefixe)?, v)));
    Some(Action {
        nom: nom.to_string(),
        conf,
        propres: propres.map(|(k, v)| (k.to_string(), v.clone())).collect(),
        dossier,
    })
}

/// Toutes les actions connues d'une application, pour l'API.
pub fn toutes(app: &AppState, espace: &str) -> Vec<Action> {
    let mut noms = app.objets.noms_de_stanzas(CONF, espace);
    noms.extend(CONNUES.iter().map(|n| n.to_string()));
    let r = Recherche {
        proprietaire: PERSONNE.into(),
        app: espace.into(),
        nom: String::new(),
        params: BTreeMap::new(),
    };
    noms.iter().filter_map(|n| lire(app, &r, n)).collect()
}

impl Action {
    /// Reglages publies : les secrets sont masques.
    pub fn contenu(&self) -> Value {
        let l = self.conf.iter().map(|(k, v)| {
            let secret = ["password", "secret", "token", "key"]
                .iter()
                .any(|m| k.contains(m));
            let v = if secret && !v.is_empty() {
                "********"
            } else {
                v.as_str()
            };
            (k.clone(), Value::from(v))
        });
        Value::Object(l.collect())
    }
}

/// Refuse une action inconnue, ou a qui il manque l'essentiel.
pub fn valider(app: &AppState, r: &Recherche) -> Result<(), String> {
    for nom in demandees(r) {
        let a = lire(app, r, nom).ok_or_else(|| {
            format!(
                "Unknown alert action '{nom}': use {}, or an action declared in {CONF}.",
                CONNUES.join(", ")
            )
        })?;
        let requis: &[&str] = match nom {
            "email" => &["to"],
            "webhook" => &["param.url"],
            "script" | "lookup" => &["filename"],
            "populate_lookup" => &["dest"],
            "logevent" => &["param.event"],
            _ => &[],
        };
        if let Some(k) = requis.iter().find(|k| a.param(k).is_empty()) {
            return Err(format!("Alert action '{nom}' needs action.{nom}.{k}."));
        }
        if nom == "script" {
            nom_de_script(a.param("filename")).map_err(|e| e.to_string())?;
        }
        if nom == "email" && (a.actif("sendpdf") || a.actif("sendpng")) {
            return Err("urbex cannot attach PDF or PNG files: use sendcsv.".into());
        }
    }
    Ok(())
}

/// Un declenchement a traiter : tous les resultats, ou un seul.
pub struct Envoi {
    pub app: Arc<AppState>,
    pub r: Recherche,
    pub id: Option<Identity>,
    pub sid: String,
    pub resultat: Arc<Resultat>,
    pub periode: Periode,
    /// Declenchement, en secondes.
    pub instant: i64,
    pub duree_ms: i64,
    /// Rang du resultat quand les actions partent pour chacun.
    pub rang: Option<usize>,
}

impl Envoi {
    pub fn home(&self) -> PathBuf {
        let home = self.app.objets.etc().parent();
        let home = home.filter(|p| !p.as_os_str().is_empty());
        home.unwrap_or(Path::new(".")).to_path_buf()
    }

    /// Adresse du front, si l'administrateur la donne.
    fn front(&self, a: &Action) -> Option<String> {
        let h = a.param("hostname").trim_end_matches('/');
        if h.is_empty() {
            return None;
        }
        Some(if h.contains("://") {
            h.to_string()
        } else {
            format!("https://{h}")
        })
    }

    pub fn lien_resultats(&self, a: &Action) -> String {
        match self.front(a) {
            Some(f) => format!("{f}/app/{}/@go?sid={}", self.r.app, self.sid),
            None => format!(
                "{}/services/search/v2/jobs/{}/results",
                self.app.adresse, self.sid
            ),
        }
    }

    pub fn lien_recherche(&self, a: &Action) -> String {
        let base = self.front(a).unwrap_or_else(|| self.app.adresse.clone());
        let nom = pour_adresse(&self.r.nom);
        format!(
            "{base}/app/{}/alert?s=%2FservicesNS%2F{}%2F{}%2Fsaved%2Fsearches%2F{}",
            self.r.app,
            self.r.proprietaire,
            self.r.app,
            // Le nom est lui-meme une partie d'adresse.
            nom.replace('%', "%25")
        )
    }

    /// Premier resultat, tel que l'API le rend.
    fn premier(&self) -> Value {
        let l = self.resultat.lignes.first();
        l.map_or(json!({}), |l| self.resultat.objet(l))
    }

    pub fn jetons(&self, a: &Action) -> Jetons {
        let (r, t) = (&self.r, self.instant as f64);
        let mut v: BTreeMap<String, String> = r.params.clone();
        for (api, conf) in crate::objets::RENOMS {
            v.insert(conf.to_string(), r.param(api).to_string());
        }
        // Un message ne doit pas livrer le compte du serveur de courrier.
        for k in a.noms().filter(|k| !k.starts_with("auth_")) {
            v.insert(format!("action.{}.{k}", a.nom), a.param(k).to_string());
        }
        for (k, defaut) in [("alert.severity", "3"), ("alert.expires", "24h")] {
            if r.param(k).is_empty() {
                v.insert(k.into(), defaut.into());
            }
        }
        let suivante = parse_cron(r.param("cron_schedule"))
            .ok()
            .and_then(|c| c.suivante(self.instant * 1000));
        let date = |t: f64, f: &str| strftime(t, f).unwrap_or_default();
        let (sid, nombre) = (self.sid.clone(), self.resultat.lignes.len().to_string());
        let lien = self.lien_resultats(a);
        for (k, x) in [
            ("name", r.nom.clone()),
            ("app", r.app.clone()),
            ("owner", r.proprietaire.clone()),
            ("action_name", a.nom.clone()),
            (
                "type",
                if toujours(r) { "report" } else { "alert" }.to_string(),
            ),
            ("trigger_time", self.instant.to_string()),
            ("trigger_date", date(t, "%B %d, %Y")),
            ("trigger_timeHMS", date(t, "%I:%M:%S %p")),
            ("trigger_reason", raison(r)),
            (
                "next_scheduled_time",
                suivante.map_or(String::new(), |ms| {
                    date(ms as f64 / 1000.0, "%Y-%m-%d %H:%M:%S %Z")
                }),
            ),
            ("results_link", lien.clone()),
            ("results.url", lien),
            ("view_link", self.lien_recherche(a)),
            ("results.count", nombre.clone()),
            ("job.resultCount", nombre),
            ("sid", sid.clone()),
            ("search_id", sid.clone()),
            ("job.sid", sid),
            ("job.label", r.nom.clone()),
            ("job.eventSearch", r.param("search").to_string()),
            ("job.eventCount", self.resultat.evenements.to_string()),
            (
                "job.runDuration",
                format!("{:.3}", self.duree_ms as f64 / 1000.0),
            ),
            ("job.messages", self.resultat.avis.join("\n")),
            (
                "job.earliestTime",
                self.periode
                    .earliest
                    .map_or(String::new(), moteur::temps::iso),
            ),
            (
                "job.latestTime",
                self.periode
                    .latest
                    .map_or(String::new(), moteur::temps::iso),
            ),
            ("server.serverName", self.app.noeud.nom.clone()),
            ("server.guid", self.app.noeud.guid.clone()),
            ("server.version", urbex_core::VERSION.to_string()),
            ("server.build", "urbex".to_string()),
        ] {
            v.insert(k.into(), x);
        }
        let mut premier = BTreeMap::new();
        if let Value::Object(o) = self.premier() {
            for (k, x) in o {
                premier.insert(k, textes(&x).join("\n"));
            }
        }
        Jetons {
            valeurs: v,
            premier,
            instant: t,
        }
    }

    /// Applique une suite de commandes aux resultats, avec les droits du
    /// proprietaire.
    pub fn poursuivre(&self, suite: &str) -> Result<Resultat> {
        let sid = self
            .app
            .jobs
            .deposer(&self.r.proprietaire, self.resultat.clone());
        let grappe = Grappe::du_serveur(&self.app, self.id.clone());
        let suite = suite.trim().trim_start_matches('|').trim();
        let q = format!("| loadjob {sid} | {suite}");
        let issue = moteur::executer(&grappe, &q, self.periode, MAX_EVENEMENTS);
        self.app.jobs.delete(&sid);
        issue
    }

    /// Ecrit les resultats en CSV compresse, pour un programme.
    fn fichier(&self) -> Result<Resultats> {
        let base = self.home().join("var/run/splunk/dispatch").join(&self.sid);
        let chemin = match self.rang {
            Some(i) => base.join(format!("per_result_alert/tmp_{i}.csv.gz")),
            None => base.join("results.csv.gz"),
        };
        std::fs::create_dir_all(chemin.parent().context("dispatch")?)?;
        let mut gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&chemin)?,
            flate2::Compression::fast(),
        );
        gz.write_all(
            Rendu::tranche(&self.resultat, 0, usize::MAX)
                .csv()
                .as_bytes(),
        )?;
        gz.finish()?;
        // Un programme part de son propre repertoire.
        Ok(Resultats {
            base,
            chemin: std::path::absolute(chemin)?,
        })
    }

    pub fn executer(&self, a: &Action) -> Result<()> {
        match a.nom.as_str() {
            "email" => courrier::envoyer(self, a),
            "webhook" => self.webhook(a),
            "logevent" => self.journaliser(a),
            "script" => self.script(a),
            "summary_index" => self.resumer(a),
            "lookup" => {
                let suite = format!(
                    "outputlookup append={} {}",
                    a.actif("append"),
                    entre_guillemets(&self.jetons(a).remplacer(a.param("filename")))
                );
                self.poursuivre(&suite).map(drop)
            }
            "populate_lookup" => {
                // Un chemin designe le fichier d'une application ; urbex
                // connait les tables par leur nom.
                let dest = a.param("dest");
                let nom = dest.rsplit(['/', '\\']).next().unwrap_or(dest);
                self.poursuivre(&format!("outputlookup {}", entre_guillemets(nom)))
                    .map(drop)
            }
            _ => self.programme(a),
        }
    }

    fn resumer(&self, a: &Action) -> Result<()> {
        if a.param("_type") == "metric" {
            bail!("summary_index : _type = metric n'est pas pris en charge");
        }
        let j = self.jetons(a);
        // Reglages de l'action ; les autres cles deviennent des champs.
        const REGLAGES: &[&str] = &[
            "command",
            "forceCsvResults",
            "force_realtime_schedule",
            "inline",
            "maxresults",
            "maxtime",
            "python.version",
            "ttl",
            "track_alert",
        ];
        let champs = a
            .propres
            .iter()
            .filter(|(k, _)| !k.starts_with('_') && !REGLAGES.contains(&k.as_str()))
            .map(|(k, v)| format!("{k}=\"{}\"", j.remplacer(v).replace('"', "'")));
        let champs: Vec<String> = champs.collect();
        let suite = format!(
            "summaryindex index={} name={} source={} marker={}",
            entre_guillemets(a.param("_name")),
            entre_guillemets(&self.r.nom),
            entre_guillemets(&self.r.nom),
            entre_guillemets(&champs.join(", ")),
        );
        self.poursuivre(&suite).map(drop)
    }

    /// Ecrit un evenement compose par l'alerte.
    fn journaliser(&self, a: &Action) -> Result<()> {
        let j = self.jetons(a);
        let lire = |nom: &str| j.remplacer(a.param(nom));
        let index = lire("param.index");
        let e = Event {
            time: self.instant * 1000,
            index: index.clone(),
            host: lire("param.host"),
            source: lire("param.source"),
            sourcetype: lire("param.sourcetype"),
            raw: lire("param.event"),
            fields: Default::default(),
        };
        Grappe::du_serveur(&self.app, self.id.clone()).collect(&index, &[e])
    }

    fn webhook(&self, a: &Action) -> Result<()> {
        let url = self.jetons(a).remplacer(a.param("param.url"));
        if booleen(a.du_systeme("enable_allowlist")) && !dans_la_liste(&url, a)? {
            bail!("{url} n'est pas dans la liste de {CONF}");
        }
        let corps = json!({
            "sid": self.sid,
            "search_name": self.r.nom,
            "app": self.r.app,
            "owner": self.r.proprietaire,
            "results_link": self.lien_resultats(a),
            "result": self.premier(),
        });
        let (client, chemin) = adresse_http(&url)?;
        let rep = client.post_json(&chemin, &corps.to_string())?;
        if !(200..300).contains(&rep.status) {
            bail!("{url} repond {}", rep.status);
        }
        Ok(())
    }

    /// Action `script` : le programme recoit neuf arguments, aussi donnes en
    /// variables `SPLUNK_ARG_<n>`.
    fn script(&self, a: &Action) -> Result<()> {
        let nom = nom_de_script(a.param("filename"))?;
        let (etc, home) = (self.app.objets.etc(), self.home());
        let dossiers = [
            home.join("bin/scripts"),
            etc.join("apps").join(&self.r.app).join("bin/scripts"),
        ];
        let programme = dossiers
            .iter()
            .map(|d| d.join(nom))
            .find(|p| p.is_file())
            .ok_or_else(|| anyhow!("script {nom} absent de bin/scripts"))?;
        let programme = permis(&programme, etc, &home)?;
        let f = self.fichier()?;
        let q = self.r.param("search").to_string();
        let args = [
            nom.to_string(),
            self.resultat.lignes.len().to_string(),
            q.clone(),
            moteur::completer(&q),
            self.r.nom.clone(),
            raison(&self.r),
            self.lien_resultats(a),
            String::new(),
            f.chemin.to_string_lossy().into_owned(),
        ];
        let mut c = interprete(&programme)?;
        for (i, v) in args.iter().enumerate() {
            // Un fichier de commandes de Windows refuse un argument a
            // plusieurs lignes.
            let v = v.replace(['\r', '\n'], " ");
            c.env(format!("SPLUNK_ARG_{i}"), &v);
            if i > 0 {
                c.arg(v);
            }
        }
        self.lancer(c, &programme, a, |cle| {
            format!("sessionKey={}\n", pour_adresse(cle))
        })
    }

    /// Action declaree par une application : son programme lit la description
    /// de l'alerte sur son entree.
    fn programme(&self, a: &Action) -> Result<()> {
        let etc = self.app.objets.etc();
        let app = a
            .dossier
            .as_ref()
            .ok_or_else(|| anyhow!("{} : aucune application ne la declare", a.nom))?;
        let bin = app.join("bin");
        let programme = match a.du_systeme("alert.execute.cmd") {
            "" => {
                const SUFFIXES: &[&str] = if cfg!(windows) {
                    &[".py", ".exe", ".bat", ".cmd"]
                } else {
                    &[".py", ".sh", ""]
                };
                let l = SUFFIXES.iter().map(|s| bin.join(format!("{}{s}", a.nom)));
                l.into_iter()
                    .find(|p| p.is_file())
                    .ok_or_else(|| anyhow!("aucun programme {} dans {}", a.nom, bin.display()))?
            }
            c => bin.join(nom_de_script(c)?),
        };
        let programme = permis(&programme, etc, &self.home())?;
        let mut c = lanceur(&programme);
        let mut args = Vec::new();
        for i in 0..100 {
            match a.du_systeme(&format!("alert.execute.cmd.arg.{i}")) {
                "" if i > 0 => break,
                "" => {}
                x => args.push(x.to_string()),
            }
        }
        if args.is_empty() {
            args.push("--execute".into());
        }
        c.args(args);
        let f = self.fichier()?;
        let j = self.jetons(a);
        let config: BTreeMap<String, String> = a
            .noms()
            .filter_map(|k| Some((k.strip_prefix("param.")?.to_string(), a.param(k))))
            .map(|(k, v)| (k, j.remplacer(v)))
            .collect();
        self.lancer(c, &programme, a, |cle| {
            let faits = [
                ("app", self.r.app.clone()),
                ("owner", self.r.proprietaire.clone()),
                ("results_file", f.chemin.to_string_lossy().into_owned()),
                ("results_link", self.lien_resultats(a)),
                ("server_host", self.app.noeud.nom.clone()),
                ("server_uri", self.app.adresse.clone()),
                ("session_key", cle.to_string()),
                ("sid", self.sid.clone()),
                ("search_name", self.r.nom.clone()),
            ];
            if a.du_systeme("payload_format") == "json" {
                let mut o: serde_json::Map<String, Value> = faits
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.into()))
                    .collect();
                o.insert("configuration".into(), json!(config));
                o.insert("result".into(), self.premier());
                return Value::Object(o).to_string();
            }
            description_xml(&a.nom, &faits, &config, &self.premier())
        })
    }

    /// Lance un programme et attend sa fin. `entree` recoit une session du
    /// proprietaire, fermee ensuite.
    fn lancer(
        &self,
        mut c: Command,
        programme: &Path,
        a: &Action,
        entree: impl FnOnce(&str) -> String,
    ) -> Result<()> {
        let cle = self
            .id
            .as_ref()
            .map(|id| self.app.ouvrir_session(&id.username, None));
        let texte = entree(cle.as_deref().unwrap_or_default());
        let nom = programme.display().to_string();
        let dossier = programme.parent().map(|d| {
            let d = d.to_string_lossy();
            PathBuf::from(d.strip_prefix(r"\\?\").unwrap_or(&d))
        });
        c.current_dir(dossier.context("repertoire du programme")?)
            .env("SPLUNK_HOME", std::path::absolute(self.home())?);
        let issue = attendre(c, texte, a.delai(), &nom);
        if let Some(cle) = cle {
            self.app.fermer_session(&cle);
        }
        issue
    }
}

/// Fichier de resultats d'un declenchement ; il ne survit pas a l'action.
struct Resultats {
    base: PathBuf,
    chemin: PathBuf,
}

impl Drop for Resultats {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.chemin);
        // Seulement s'ils sont vides : une autre action peut s'en servir.
        let _ = std::fs::remove_dir(self.base.join("per_result_alert"));
        let _ = std::fs::remove_dir(&self.base);
    }
}

fn attendre(mut c: Command, entree: String, delai: Duration, nom: &str) -> Result<()> {
    let mut enfant = c
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("lancement de {nom}"))?;
    if let Some(mut stdin) = enfant.stdin.take() {
        // Un programme peut finir sans lire son entree.
        std::thread::spawn(move || stdin.write_all(entree.as_bytes()));
    }
    if let Some(stderr) = enfant.stderr.take() {
        let nom = nom.to_string();
        std::thread::spawn(move || {
            for l in BufReader::new(stderr.take(1 << 20)).lines() {
                let Ok(l) = l else { return };
                tracing::warn!("{nom} : {l}");
            }
        });
    }
    let debut = Instant::now();
    loop {
        if let Some(etat) = enfant.try_wait()? {
            if !etat.success() {
                bail!("{nom} : {etat}");
            }
            return Ok(());
        }
        if debut.elapsed() > delai {
            enfant.kill()?;
            enfant.wait()?;
            bail!("{nom} : arrete apres {} s", delai.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Windows ne lit pas la ligne `#!` d'un script : elle nomme l'interprete.
fn interprete(programme: &Path) -> Result<Command> {
    let ext = programme.extension().and_then(|e| e.to_str());
    let direct = ["bat", "cmd", "exe", "com", "py"];
    if !cfg!(windows) || ext.is_some_and(|e| direct.contains(&e.to_lowercase().as_str())) {
        return Ok(lanceur(programme));
    }
    let mut tete = String::new();
    BufReader::new(std::fs::File::open(programme)?.take(1024)).read_line(&mut tete)?;
    let i = tete.strip_prefix("#!").map(str::trim);
    let i = i
        .filter(|i| !i.is_empty())
        .ok_or_else(|| anyhow!("{} : ni .bat, ni .cmd, ni ligne #!", programme.display()))?;
    let mut c = Command::new(i);
    c.arg(programme);
    Ok(c)
}

/// Un nom de fichier, sans chemin.
fn nom_de_script(nom: &str) -> Result<&str> {
    let nom = nom.trim();
    if nom.is_empty() || nom.starts_with('.') || nom.contains(['/', '\\', ':', '\0', '\n', '$']) {
        bail!("Invalid script name '{nom}': a file name without a path is expected.");
    }
    Ok(nom)
}

fn entre_guillemets(t: &str) -> String {
    format!("\"{}\"", t.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Code un texte pour une adresse.
pub fn pour_adresse(t: &str) -> String {
    t.bytes()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) => (c as char).to_string(),
            c => format!("%{c:02X}"),
        })
        .collect()
}

fn textes(v: &Value) -> Vec<String> {
    match v {
        Value::Array(l) => l.iter().flat_map(textes).collect(),
        Value::String(t) => vec![t.clone()],
        v => vec![v.to_string()],
    }
}

fn description_xml(
    action: &str,
    faits: &[(&str, String)],
    config: &BTreeMap<String, String>,
    premier: &Value,
) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<alert>\n");
    for (k, v) in faits {
        out += &format!("  <{k}>{}</{k}>\n", xml(v));
    }
    out += &format!("  <configuration>\n    <stanza name=\"{}\">\n", xml(action));
    for (k, v) in config {
        out += &format!("      <param name=\"{}\">{}</param>\n", xml(k), xml(v));
    }
    out += "    </stanza>\n  </configuration>\n  <result>\n";
    for (k, v) in premier.as_object().into_iter().flatten() {
        out += &format!("    <field k=\"{}\">", xml(k));
        for t in textes(v) {
            out += &format!("<value><text>{}</text></value>", xml(&t));
        }
        out += "</field>\n";
    }
    out + "  </result>\n</alert>\n"
}

/// Vrai si une cle `allowlist.*` admet l'adresse. Une liste vide n'admet
/// rien, la ou Splunk admet tout.
fn dans_la_liste(url: &str, a: &Action) -> Result<bool> {
    let l = a.conf.iter().filter(|(k, _)| k.starts_with("allowlist."));
    for (k, v) in l {
        let r =
            regex::Regex::new(&v.replace("\\/", "/")).with_context(|| format!("{CONF} : {k}"))?;
        if r.is_match(url) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Adresse et chemin d'un webhook ; 80 est le port par defaut de http.
fn adresse_http(url: &str) -> Result<(HttpClient, String)> {
    let (schema, reste) = url
        .split_once("://")
        .ok_or_else(|| anyhow!("adresse de webhook invalide : {url}"))?;
    if url.contains(char::is_whitespace) || url.contains(char::is_control) {
        bail!("adresse de webhook invalide : {url:?}");
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l_adresse_du_webhook_garde_son_chemin() {
        let (c, chemin) = adresse_http("http://exemple.test/a/b?c=1").unwrap();
        assert_eq!(
            (c.host.as_str(), c.port, chemin.as_str()),
            ("exemple.test", 80, "/a/b?c=1")
        );
        assert_eq!(adresse_http("https://exemple.test").unwrap().0.port, 443);
        assert!(adresse_http("exemple.test").is_err());
        // Une variable remplacee ne doit pas ajouter d'en-tete.
        assert!(adresse_http("http://a/b\r\nX: y").is_err());
    }

    #[test]
    fn un_script_se_nomme_sans_chemin() {
        assert_eq!(nom_de_script(" a b.sh ").unwrap(), "a b.sh");
        for n in ["", "../a", "a/b", "C:a", ".cache", "a\\b", "$HOME"] {
            assert!(nom_de_script(n).is_err(), "{n}");
        }
    }

    #[test]
    fn la_liste_des_webhooks_ferme_ce_qu_elle_ne_nomme_pas() {
        let a = |l: &[(&str, &str)]| Action {
            nom: "webhook".into(),
            conf: l
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            propres: BTreeMap::new(),
            dossier: None,
        };
        let une = a(&[("allowlist.a", r"^https:\/\/ok\.test\/.*")]);
        assert!(dans_la_liste("https://ok.test/x", &une).unwrap());
        assert!(!dans_la_liste("https://ko.test/x", &une).unwrap());
        assert!(!dans_la_liste("https://ok.test/x", &a(&[])).unwrap());
        assert!(dans_la_liste("x", &a(&[("allowlist.a", "(")])).is_err());
    }
}

//! Lecture des fichiers de configuration .conf de Splunk.
//!
//! Format : stanzas [nom], paires clé = valeur, commentaires '#', une stanza
//! [default] au plus par fichier. La précédence (system/local > apps/*/local >
//! apps/*/default > system/default) est appliquée par le chargeur.

use crate::bases::Bases;
use crate::cluster::ClusterConfig;
use crate::connaissances::Connaissances;
use crate::index::ScriptDeGel;
use crate::ingest::Analyse;
use crate::tls::{creer_certificat, refuser_cle_chiffree, Confiance};
use anyhow::Context;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct ConfFile {
    /// Stanzas dans l'ordre de lecture ; la clé est le nom de stanza.
    pub stanzas: BTreeMap<String, BTreeMap<String, String>>,
}

impl ConfFile {
    pub fn get(&self, stanza: &str, key: &str) -> Option<&str> {
        self.stanzas.get(stanza)?.get(key).map(|s| s.as_str())
    }

    /// Valeur d'une cle, ou a defaut celle de la stanza [default].
    pub fn valeur(&self, stanza: &str, key: &str) -> Option<&str> {
        self.get(stanza, key).or_else(|| self.get("default", key))
    }

    /// Noms des stanzas, sans [default].
    pub fn noms(&self) -> impl Iterator<Item = &str> {
        self.stanzas
            .keys()
            .map(String::as_str)
            .filter(|n| *n != "default" && !n.is_empty())
    }

    /// Cles d'une stanza, completees par celles de [default].
    pub fn cles(&self, stanza: &str) -> BTreeMap<&str, &str> {
        ["default", stanza]
            .iter()
            .filter_map(|s| self.stanzas.get(*s))
            .flatten()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    /// Toutes les stanzas qui correspondent au préfixe (ex. "tcpout").
    pub fn stanzas_with_prefix(&self, prefix: &str) -> Vec<(&str, &BTreeMap<String, String>)> {
        self.stanzas
            .iter()
            .filter(|(name, _)| name.starts_with(prefix))
            .map(|(name, kv)| (name.as_str(), kv))
            .collect()
    }
}

/// Booleen d'un .conf : `1`, `true`, `t`, `yes`, `enabled`.
pub fn booleen(v: &str) -> bool {
    ["1", "true", "t", "yes", "y", "enabled"]
        .iter()
        .any(|x| v.trim().eq_ignore_ascii_case(x))
}

/// Parse le contenu d'un .conf. Une ligne finie par `\` continue sur la
/// suivante.
pub fn parse_conf(content: &str) -> ConfFile {
    let mut file = ConfFile::default();
    let mut current = String::from("default");
    let mut lignes = content.lines();
    while let Some(raw) = lignes.next() {
        let mut entiere = raw.to_string();
        while !raw.trim_start().starts_with('#') && entiere.ends_with('\\') {
            entiere.pop();
            match lignes.next() {
                Some(suite) => entiere = format!("{entiere}\n{suite}"),
                None => break,
            }
        }
        let line = entiere.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current = name.trim().to_string();
            file.stanzas.entry(current.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let value = v.trim().to_string();
            file.stanzas
                .entry(current.clone())
                .or_default()
                .insert(key, value);
        }
    }
    file
}

/// Remplace une stanza d'un .conf, ou la supprime, sans toucher au reste du
/// fichier. Le fichier est cree s'il manque.
pub fn ecrire_stanza(
    chemin: &Path,
    nom: &str,
    cles: Option<&BTreeMap<String, String>>,
) -> anyhow::Result<()> {
    let ancien = match std::fs::read_to_string(chemin) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let (mut texte, mut dedans, mut suite) = (String::new(), false, false);
    for ligne in ancien.lines() {
        let l = ligne.trim();
        if !suite {
            if let Some(n) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                dedans = n.trim() == nom;
            }
        }
        suite = ligne.ends_with('\\') && (suite || !l.starts_with('#'));
        if !dedans {
            texte += ligne;
            texte.push('\n');
        }
    }
    if let Some(cles) = cles {
        texte += &format!("[{nom}]\n");
        for (k, v) in cles {
            let v = v.replace("\r\n", "\n").replace('\n', "\\\n");
            // Un `\` final annoncerait une suite.
            let fin = if v.ends_with('\\') { " " } else { "" };
            texte += &format!("{k} = {v}{fin}\n");
        }
        texte.push('\n');
    }
    if let Some(dir) = chemin.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Par fichier temporaire : un arret brutal ne tronque rien.
    let temporaire = chemin.with_extension("conf.tmp");
    std::fs::write(&temporaire, texte)?;
    Ok(std::fs::rename(&temporaire, chemin)?)
}

/// Charge un .conf depuis le disque.
pub fn load_conf(path: &Path) -> anyhow::Result<ConfFile> {
    let content = std::fs::read_to_string(path)?;
    Ok(parse_conf(&content))
}

/// Configuration effective, fusionnée selon la précédence de Splunk.
#[derive(Debug, Clone, Default)]
pub struct ConfTree {
    /// chemin relatif (ex. "system/default/props.conf") -> contenu fusionné
    files: BTreeMap<PathBuf, ConfFile>,
    /// Data models : nom -> contenu JSON le plus prioritaire.
    pub modeles: BTreeMap<String, String>,
    /// Application de chaque data model, ou `system`.
    pub apps_des_modeles: BTreeMap<String, String>,
}

/// Fichiers d'une extension dans un repertoire, absent compris.
fn fichiers(dir: &Path, extension: &str) -> anyhow::Result<Vec<String>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut noms = Vec::new();
    for entree in std::fs::read_dir(dir)? {
        let chemin = entree?.path();
        if chemin.extension().and_then(|e| e.to_str()) == Some(extension) {
            noms.extend(chemin.file_name().map(|n| n.to_string_lossy().into_owned()));
        }
    }
    noms.sort();
    Ok(noms)
}

/// Applications en service, par ordre alphabetique : `[install] state` ne
/// ferme pas, dans leur `app.conf`, celles que l'administrateur a coupees.
pub fn applications(etc: &Path) -> Vec<String> {
    let mut noms: Vec<String> = std::fs::read_dir(etc.join("apps"))
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| application_active(&etc.join("apps").join(n)))
        .collect();
    noms.sort();
    noms
}

/// Vrai si une application, ou une qui n'existe pas encore, est en service.
pub fn application_active(dossier: &Path) -> bool {
    let etat = ["local", "default"].iter().find_map(|c| {
        let conf = load_conf(&dossier.join(c).join("app.conf")).ok()?;
        conf.get("install", "state").map(str::to_string)
    });
    etat.is_none_or(|e| !e.trim().eq_ignore_ascii_case("disabled"))
}

/// Rang de précédence d'un fichier : plus il est élevé, plus ses valeurs
/// l'emportent sur celles des autres fichiers de même nom.
fn precedence_rank(path: &Path) -> u8 {
    let parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    let parts: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
    match parts.as_slice() {
        ["apps", _, "local", _] => 3,
        ["apps", _, "default", _] => 2,
        [_, "local", _] => 4,
        [_, "default", _] => 1,
        _ => 2,
    }
}

impl ConfTree {
    /// Ajoute un fichier .conf en appliquant la précédence : un fichier de plus
    /// haute priorité écrase les valeurs déjà connues.
    pub fn insert(&mut self, relative: PathBuf, file: ConfFile) {
        let entry = self.files.entry(relative.clone()).or_default();
        for (stanza, kv) in file.stanzas {
            let target = entry.stanzas.entry(stanza).or_default();
            for (k, v) in kv {
                target.insert(k, v);
            }
        }
    }

    /// Retire un fichier de l'arbre lu.
    pub fn oublier(&mut self, relative: &Path) {
        self.files.remove(relative);
    }

    /// Retire tous les fichiers d'une application.
    pub fn oublier_application(&mut self, nom: &str) {
        let dossier = Path::new("apps").join(nom);
        self.files.retain(|f, _| !f.starts_with(&dossier));
    }

    pub fn get(&self, relative: &Path, stanza: &str, key: &str) -> Option<&str> {
        self.files.get(relative)?.get(stanza, key)
    }

    pub fn file(&self, relative: &Path) -> Option<&ConfFile> {
        self.files.get(relative)
    }

    /// Fichier fusionné par nom (ex. "props.conf"), tous emplacements confondus,
    /// selon la précédence. C'est ce que voit réellement le moteur.
    pub fn merged(&self, name: &str) -> ConfFile {
        let mut paths: Vec<&PathBuf> = self
            .files
            .keys()
            .filter(|p| p.file_name().and_then(|f| f.to_str()) == Some(name))
            .collect();
        // La premiere application par ordre alphabetique gagne : elle passe
        // donc en dernier.
        paths.sort_by_key(|p| {
            let nom = p.to_string_lossy().to_string();
            (precedence_rank(p), std::cmp::Reverse(nom))
        });
        let mut out = ConfFile::default();
        for path in paths {
            let Some(file) = self.files.get(path) else {
                continue;
            };
            for (stanza, kv) in &file.stanzas {
                let target = out.stanzas.entry(stanza.clone()).or_default();
                for (k, v) in kv {
                    target.insert(k.clone(), v.clone());
                }
            }
        }
        out
    }

    /// Répertoire (`system` ou `apps/<app>`) du fichier le plus prioritaire qui
    /// déclare une stanza.
    pub fn application(&self, name: &str, stanza: &str) -> Option<PathBuf> {
        self.files
            .iter()
            .filter(|(p, f)| {
                p.file_name().and_then(|f| f.to_str()) == Some(name)
                    && f.stanzas.contains_key(stanza)
            })
            .map(|(p, _)| p)
            .max_by_key(|p| {
                let nom = p.to_string_lossy().to_string();
                (precedence_rank(p), std::cmp::Reverse(nom))
            })
            .and_then(|p| Some(p.parent()?.parent()?.to_path_buf()))
    }

    /// Fichiers de ce nom qui declarent une stanza.
    pub fn declarations(&self, name: &str, stanza: &str) -> Vec<PathBuf> {
        self.files
            .iter()
            .filter(|(p, f)| {
                p.file_name().and_then(|f| f.to_str()) == Some(name)
                    && f.stanzas.contains_key(stanza)
            })
            .map(|(p, _)| p.clone())
            .collect()
    }

    /// Charge l'arborescence $SPLUNK_HOME/etc en appliquant la précédence :
    /// system/local > apps/<app>/local > apps/<app>/default > system/default.
    pub fn load_etc(root: &Path) -> anyhow::Result<ConfTree> {
        let mut tree = ConfTree::default();
        let mut dossiers = vec![PathBuf::from("system/default")];
        // Entre deux applications, la premiere par ordre alphabetique gagne.
        let mut apps = applications(root);
        apps.reverse();
        for couche in ["default", "local"] {
            for app in &apps {
                dossiers.push(Path::new("apps").join(app).join(couche));
            }
        }
        dossiers.push(PathBuf::from("system/local"));
        for rel in dossiers {
            for nom in fichiers(&root.join(&rel), "conf")? {
                let conf = load_conf(&root.join(&rel).join(&nom))?;
                tree.insert(rel.join(&nom), conf);
            }
            for nom in fichiers(&root.join(&rel).join("data/models"), "json")? {
                let contenu =
                    std::fs::read_to_string(root.join(&rel).join("data/models").join(&nom))?;
                let nom = nom.trim_end_matches(".json").to_string();
                let app = rel.parent().and_then(|p| p.file_name());
                let app = app.unwrap_or_default().to_string_lossy().into_owned();
                tree.apps_des_modeles.insert(nom.clone(), app);
                tree.modeles.insert(nom, contenu);
            }
        }
        Ok(tree)
    }
}

/// Un volume d'indexes.conf (`[volume:<nom>]`) : un emplacement que plusieurs
/// index partagent, et sa taille maximale.
#[derive(Debug, Clone, PartialEq)]
pub struct Volume {
    pub nom: String,
    pub path: PathBuf,
    /// `maxVolumeDataSizeMB` ; sans limite si la cle manque.
    pub max_bytes: Option<u64>,
}

impl Volume {
    fn lire(conf: &ConfFile, nom: &str, home: &Path, db: &Path) -> anyhow::Result<Volume> {
        let stanza = format!("volume:{nom}");
        let v = |cle: &str| conf.get(&stanza, cle).filter(|v| !v.is_empty());
        if !conf.stanzas.contains_key(&stanza) {
            anyhow::bail!("indexes.conf : le volume '{nom}' n'est pas defini");
        }
        if v("storageType").is_some_and(|t| t != "local") {
            anyhow::bail!("indexes.conf [{stanza}] : seul storageType = local est pris en charge");
        }
        let path = v("path")
            .map(|p| resolve_path(p, home, db))
            .with_context(|| format!("indexes.conf [{stanza}] : path est obligatoire"))?;
        let mo = v("maxVolumeDataSizeMB")
            .map(|n| n.parse::<u64>())
            .transpose()
            .with_context(|| format!("indexes.conf [{stanza}] : maxVolumeDataSizeMB invalide"))?;
        Ok(Volume {
            nom: nom.to_string(),
            path,
            max_bytes: mo.filter(|n| *n > 0).map(|n| n.saturating_mul(MO)),
        })
    }
}

/// Configuration d'un index, lue dans indexes.conf.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexConfig {
    pub name: String,
    /// Repertoire des buckets hot et warm (`homePath`).
    pub home_path: PathBuf,
    /// Repertoire des buckets cold (`coldPath`).
    pub cold_path: PathBuf,
    /// Volumes de `homePath` et de `coldPath`, s'ils en citent un.
    pub home_volume: Option<Volume>,
    pub cold_volume: Option<Volume>,
    /// Repertoire des buckets restaures (`thawedPath`).
    pub thawed_path: PathBuf,
    /// Index de metriques (`datatype = metric`).
    pub metriques: bool,
    /// Taille d'un bucket hot avant roulement (`maxDataSize`).
    pub max_data_bytes: u64,
    /// Etendue de temps d'un bucket hot (`maxHotSpanSecs`).
    pub max_hot_span_secs: i64,
    /// Buckets hot ouverts ensemble, sans celui de quarantaine (`maxHotBuckets`).
    pub max_hot: usize,
    /// Repos apres lequel un bucket hot roule (`maxHotIdleSecs`) ; 0 : jamais.
    pub max_hot_idle_secs: i64,
    /// Dates au-dela desquelles un evenement va dans le bucket de quarantaine
    /// (`quarantinePastSecs`, `quarantineFutureSecs`).
    pub quarantine_past_secs: i64,
    pub quarantine_future_secs: i64,
    /// Nombre de buckets warm avant passage en cold (`maxWarmDBCount`).
    pub max_warm: usize,
    /// Age des evenements avant gel (`frozenTimePeriodInSecs`).
    pub frozen_secs: i64,
    /// Taille totale de l'index avant gel (`maxTotalDataSizeMB`).
    pub max_total_bytes: u64,
    /// Destination des buckets geles (`coldToFrozenDir`) ; sinon supprimes.
    pub frozen_dir: Option<PathBuf>,
    /// Programme qui les archive (`coldToFrozenScript`), sans `frozen_dir`.
    pub frozen_script: Option<ScriptDeGel>,
    /// Taille des buckets hot et warm (`homePath.maxDataSizeMB`), puis cold
    /// (`coldPath.maxDataSizeMB`) ; 0 : sans limite.
    pub max_home_bytes: u64,
    pub max_cold_bytes: u64,
}

const MO: u64 = 1024 * 1024;

impl IndexConfig {
    /// Valeurs par defaut de Splunk, sous `$SPLUNK_DB/<nom>`.
    pub fn defaut(name: &str, db: &Path) -> IndexConfig {
        let base = db.join(name);
        IndexConfig {
            name: name.to_string(),
            home_path: base.join("db"),
            cold_path: base.join("colddb"),
            home_volume: None,
            cold_volume: None,
            thawed_path: base.join("thaweddb"),
            metriques: false,
            max_data_bytes: 750 * MO,
            max_hot_span_secs: 7_776_000,
            max_hot: 3,
            max_hot_idle_secs: 0,
            quarantine_past_secs: 77_760_000,
            quarantine_future_secs: 2_592_000,
            max_warm: 300,
            frozen_secs: 188_697_600,
            max_total_bytes: 500_000 * MO,
            frozen_dir: None,
            frozen_script: None,
            max_home_bytes: 0,
            max_cold_bytes: 0,
        }
    }

    fn lire(conf: &ConfFile, name: &str, home: &Path, db: &Path) -> anyhow::Result<IndexConfig> {
        let mut c = IndexConfig::defaut(name, db);
        let v = |cle: &str| {
            conf.valeur(name, cle)
                .map(str::trim)
                .filter(|v| !v.is_empty())
        };
        let chemin =
            |cle: &str| v(cle).map(|p| resolve_path(&p.replace("$_index_name", name), home, db));
        let nombre = |cle: &str, defaut: u64| match v(cle).map(str::parse) {
            Some(Ok(n)) => n,
            Some(Err(_)) => {
                tracing::warn!("indexes.conf [{name}] : valeur de {cle} invalide, ignoree");
                defaut
            }
            None => defaut,
        };
        // `volume:<nom>/<chemin>` ; sans chemin, le nom de l'index.
        let place = |cle: &str, defaut: PathBuf| -> anyhow::Result<(PathBuf, Option<Volume>)> {
            let Some(reference) = v(cle).and_then(|p| p.strip_prefix("volume:")) else {
                return Ok((chemin(cle).unwrap_or(defaut), None));
            };
            let (nom, suite) = reference.split_once(['/', '\\']).unwrap_or((reference, ""));
            let volume = Volume::lire(conf, nom, home, db)?;
            let suite = match suite.trim_matches(['/', '\\']) {
                "" => name.to_string(),
                s => s.replace("$_index_name", name),
            };
            Ok((volume.path.join(suite), Some(volume)))
        };
        (c.home_path, c.home_volume) = place("homePath", c.home_path)?;
        (c.cold_path, c.cold_volume) = place("coldPath", c.cold_path)?;
        for cle in ["thawedPath", "coldToFrozenDir"] {
            if v(cle).is_some_and(|p| p.starts_with("volume:")) {
                anyhow::bail!("indexes.conf [{name}] : {cle} ne peut pas citer un volume");
            }
        }
        c.thawed_path = chemin("thawedPath").unwrap_or(c.thawed_path);
        c.frozen_dir = chemin("coldToFrozenDir");
        c.frozen_script = v("coldToFrozenScript").map(|s| ScriptDeGel {
            commande: s.to_string(),
            home: home.to_path_buf(),
            etc: home.join("etc"),
        });
        c.metriques = v("datatype").is_some_and(|t| t.eq_ignore_ascii_case("metric"));
        c.max_data_bytes = match v("maxDataSize") {
            Some("auto") => 750 * MO,
            Some("auto_high_volume") => 10_240 * MO,
            _ => nombre("maxDataSize", c.max_data_bytes / MO) * MO,
        };
        c.max_hot_span_secs = nombre("maxHotSpanSecs", c.max_hot_span_secs as u64) as i64;
        if v("maxHotBuckets") != Some("auto") {
            c.max_hot = nombre("maxHotBuckets", c.max_hot as u64) as usize;
        }
        let secondes =
            |cle: &str, defaut: i64| i64::try_from(nombre(cle, defaut as u64)).unwrap_or(i64::MAX);
        c.max_hot_idle_secs = secondes("maxHotIdleSecs", c.max_hot_idle_secs);
        c.quarantine_past_secs = secondes("quarantinePastSecs", c.quarantine_past_secs);
        c.quarantine_future_secs = secondes("quarantineFutureSecs", c.quarantine_future_secs);
        c.max_warm = nombre("maxWarmDBCount", c.max_warm as u64) as usize;
        c.frozen_secs = nombre("frozenTimePeriodInSecs", c.frozen_secs as u64) as i64;
        c.max_total_bytes = nombre("maxTotalDataSizeMB", c.max_total_bytes / MO) * MO;
        c.max_home_bytes = nombre("homePath.maxDataSizeMB", 0).saturating_mul(MO);
        c.max_cold_bytes = nombre("coldPath.maxDataSizeMB", 0).saturating_mul(MO);
        Ok(c)
    }
}

/// Un jeton de collecte (inputs.conf, [http://<nom>]).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JetonHec {
    pub nom: String,
    pub token: String,
    pub index: String,
    /// Index permis ; tous si la liste est vide.
    pub indexes: Vec<String>,
    pub sourcetype: String,
    pub source: String,
    pub host: String,
    /// Accuses de reception (`useACK`).
    pub accuses: bool,
}

/// Collecte HTTP (inputs.conf, [http]), sur son propre port.
#[derive(Debug, Clone, PartialEq)]
pub struct HecConfig {
    pub port: u16,
    pub tls: bool,
    pub jetons: Vec<JetonHec>,
    /// Silence apres lequel un canal d'accuses s'oublie (`ackIdleCleanup`,
    /// `maxIdleTime`) ; jamais par defaut.
    pub oubli_canal: Option<std::time::Duration>,
}

impl HecConfig {
    /// La collecte est fermee tant que `[http] disabled = 0` n'est pas ecrit.
    pub fn lire(conf: &ConfFile) -> Option<HecConfig> {
        let ferme = conf.get("http", "disabled").is_none_or(booleen);
        (!ferme).then(|| HecConfig::reglages(conf))
    }

    /// Les reglages, meme si la collecte est fermee.
    pub fn reglages(conf: &ConfFile) -> HecConfig {
        let g = |cle: &str| conf.get("http", cle);
        let jetons = conf.noms().filter_map(|stanza| {
            let nom = stanza.strip_prefix("http://")?;
            let v = |cle: &str| conf.valeur(stanza, cle).unwrap_or_default().to_string();
            if booleen(&v("disabled")) || v("token").is_empty() {
                return None;
            }
            Some(JetonHec {
                nom: nom.to_string(),
                token: v("token"),
                index: Some(v("index"))
                    .filter(|i| i != "default")
                    .unwrap_or_default(),
                indexes: v("indexes")
                    .split(',')
                    .map(|i| i.trim().to_string())
                    .filter(|i| !i.is_empty())
                    .collect(),
                sourcetype: v("sourcetype"),
                source: v("source"),
                host: Some(v("host"))
                    .filter(|h| h != "$decideOnStartup")
                    .unwrap_or_default(),
                accuses: booleen(&v("useACK")),
            })
        });
        let muet = g("maxIdleTime").and_then(|v| v.parse().ok()).unwrap_or(600);
        HecConfig {
            oubli_canal: g("ackIdleCleanup")
                .is_some_and(booleen)
                .then(|| std::time::Duration::from_secs(muet)),
            port: g("port").and_then(|p| p.parse().ok()).unwrap_or(8088),
            tls: g("enableSSL").is_none_or(booleen),
            jetons: jetons.collect(),
        }
    }
}

/// Duree d'un .conf : `3600`, `60s`, `30m`, `1h`, `2d`.
pub fn duree(v: &str) -> Option<i64> {
    let v = v.trim();
    let fin = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    let n: i64 = v[..fin].parse().ok()?;
    let unite = match v[fin..].trim() {
        "" | "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        "d" | "day" | "days" => 86_400,
        _ => return None,
    };
    n.checked_mul(unite)
}

/// Configuration effective du serveur, assemblée depuis les .conf.
#[derive(Debug, Clone)]
pub struct ServerSettings {
    /// Adresse de gestion (web.conf, [settings] mgmtHostPort).
    pub bind: String,
    /// Adresse ou servir le front (web.conf, [settings] startwebserver, httpport,
    /// server.socket_host) ; rien par defaut.
    pub web: Option<String>,
    /// Le front en TLS ([settings] enableSplunkWebSSL).
    pub web_tls: bool,
    /// Nom du serveur (server.conf, [general] serverName).
    pub nom: String,
    /// Role du noeud (server.conf, [clustering]).
    pub cluster: ClusterConfig,
    /// Indexeurs interroges (distsearch.conf, [distributedSearch] servers).
    pub pairs_recherche: Vec<String>,
    /// Collecte HTTP (inputs.conf, [http]).
    pub hec: Option<HecConfig>,
    /// Port de gestion en TLS (server.conf, [sslConfig] enableSplunkdSSL).
    pub tls: bool,
    /// Un port `[tcp-ssl:]` ou `[splunktcp-ssl:]` se sert du certificat du serveur.
    pub tcp_ssl: bool,
    /// Certificat et cle du serveur (server.conf, [sslConfig] serverCert).
    pub certificat: PathBuf,
    /// Autorite des autres noeuds (server.conf, [sslConfig] sslRootCAPath).
    pub autorite: Option<PathBuf>,
    /// Controle leur certificat ([sslConfig] sslVerifyServerCert).
    pub verifier: bool,
    /// Duree d'une session (server.conf, [general] sessionTimeout).
    pub session_timeout_secs: i64,
    /// Extractions, eventtypes, tags et data models du search head.
    pub connaissances: Connaissances,
    /// Bases externes (db_connections.conf, identities.conf).
    pub bases: Bases,
    /// Base d'adresses IP (limits.conf, [iplocation] db_path).
    pub geoip: PathBuf,
    /// Index declares dans indexes.conf.
    pub indexes: Vec<IndexConfig>,
    /// Decoupage et horodatage de l'indexeur (props.conf, transforms.conf).
    pub analyse: Analyse,
}

/// Un GUID tire au hasard.
pub fn guid_neuf() -> String {
    let mut o = [0u8; 16];
    getrandom::fill(&mut o).expect("source d'aleatoire disponible");
    o[6] = o[6] & 0x0f | 0x40;
    o[8] = o[8] & 0x3f | 0x80;
    let h: String = o.iter().map(|b| format!("{b:02X}")).collect();
    let (a, b, c, d, e) = (&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    format!("{a}-{b}-{c}-{d}-{e}")
}

/// Identifiant du noeud ou du forwarder, tire au premier demarrage et garde dans
/// `etc/instance.cfg`.
pub fn guid(etc: &Path) -> anyhow::Result<String> {
    let fichier = etc.join("instance.cfg");
    if fichier.is_file() {
        if let Some(g) = load_conf(&fichier)?.get("general", "guid") {
            return Ok(g.to_string());
        }
    }
    let g = guid_neuf();
    std::fs::create_dir_all(etc)?;
    std::fs::write(&fichier, format!("[general]\nguid = {g}\n"))
        .with_context(|| format!("ecriture de {}", fichier.display()))?;
    Ok(g)
}

impl Default for ServerSettings {
    fn default() -> Self {
        ServerSettings {
            bind: "127.0.0.1:8089".to_string(),
            web: None,
            web_tls: false,
            nom: machine(),
            cluster: ClusterConfig::default(),
            pairs_recherche: Vec::new(),
            hec: None,
            tls: true,
            tcp_ssl: false,
            certificat: PathBuf::new(),
            autorite: None,
            verifier: true,
            session_timeout_secs: 3600,
            connaissances: Connaissances::default(),
            bases: Bases::default(),
            geoip: PathBuf::new(),
            indexes: Vec::new(),
            analyse: Analyse::default(),
        }
    }
}

/// Nom de la machine, valeur par defaut de `serverName`.
fn machine() -> String {
    ["HOSTNAME", "COMPUTERNAME"]
        .iter()
        .find_map(|v| std::env::var(v).ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "urbex".into())
}

/// Dossier d'archive designe par `coldToFrozenDir`, ou la raison d'un refus.
pub fn dossier_d_archive(v: &str, index: &str, home: &Path, db: &Path) -> Result<PathBuf, String> {
    if v.starts_with("volume:") {
        return Err("it cannot be on a volume".into());
    }
    let ecrit = Path::new(v);
    let remonte = ecrit.components().any(|c| c == Component::ParentDir);
    let absolu =
        ecrit.is_absolute() || ecrit.starts_with("$SPLUNK_HOME") || ecrit.starts_with("$SPLUNK_DB");
    if !absolu || remonte || v.chars().any(char::is_control) {
        return Err("use an absolute path, without '..'".into());
    }
    Ok(resolve_path(&v.replace("$_index_name", index), home, db))
}

/// Résout les variables d'environnement Splunk d'un chemin configuré.
fn resolve_path(value: &str, home: &Path, db: &Path) -> PathBuf {
    let v = value
        .replace("$SPLUNK_HOME", &home.to_string_lossy())
        .replace("$SPLUNK_DB", &db.to_string_lossy());
    PathBuf::from(v)
}

/// Emplacement du certificat cree au premier demarrage.
fn certificat_par_defaut(etc: &Path) -> PathBuf {
    etc.join("auth/server.pem")
}

impl ServerSettings {
    /// Certificats que ce noeud accepte des autres.
    pub fn confiance(&self) -> anyhow::Result<Confiance> {
        let lire = |p: &PathBuf| {
            std::fs::read(p).with_context(|| format!("sslRootCAPath : lecture de {}", p.display()))
        };
        Ok(Confiance {
            autorite: self.autorite.as_ref().map(lire).transpose()?,
            verifier: self.verifier,
        })
    }

    /// Cree le certificat par defaut s'il manque et qu'un port s'en sert.
    /// Un autre `serverCert` appartient a l'administrateur.
    pub fn preparer_certificat(&self, etc: &Path) -> anyhow::Result<()> {
        let web = self.web.is_some() && self.web_tls;
        let utile = self.tls || web || self.tcp_ssl || self.hec.as_ref().is_some_and(|h| h.tls);
        if !utile {
            return Ok(());
        }
        if self.certificat.exists() {
            let pem = std::fs::read_to_string(&self.certificat)
                .with_context(|| format!("lecture de {}", self.certificat.display()))?;
            return refuser_cle_chiffree(&pem)
                .with_context(|| format!("serverCert {}", self.certificat.display()));
        }
        if self.certificat != certificat_par_defaut(etc) {
            anyhow::bail!("serverCert introuvable : {}", self.certificat.display());
        }
        let hote = |adresse: &str| {
            let h = adresse.rsplit_once(':').map_or(adresse, |(h, _)| h);
            h.trim_matches(['[', ']']).to_string()
        };
        let mut noms = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
        noms.extend([machine(), self.nom.clone(), hote(&self.bind)]);
        noms.extend(self.cluster.adresse.as_deref().map(hote));
        let mut vus = BTreeSet::new();
        noms.retain(|n: &String| {
            !["", "0.0.0.0", "::"].contains(&n.as_str()) && vus.insert(n.to_lowercase())
        });
        tracing::info!("certificat cree : {}", self.certificat.display());
        creer_certificat(&etc.join("auth"), &noms)
    }

    /// Charge la configuration depuis un répertoire $SPLUNK_HOME/etc.
    pub fn load(etc: &Path, db_root: &Path) -> anyhow::Result<ServerSettings> {
        let tree = ConfTree::load_etc(etc)?;
        let home = etc.parent().unwrap_or(Path::new("."));
        let mut settings = ServerSettings::default();

        let web = tree.merged("web.conf");
        if let Some(adresse) = web.get("settings", "mgmtHostPort") {
            settings.bind = adresse.to_string();
        }
        let reglage = |cle: &str| web.get("settings", cle).filter(|v| !v.is_empty());
        if reglage("startwebserver").is_some_and(booleen) {
            // Splunk ecoute partout ; ici, comme la gestion, ce poste seulement.
            let hote = reglage("server.socket_host").unwrap_or("127.0.0.1");
            let port = reglage("httpport").unwrap_or("8000");
            settings.web = Some(format!("{hote}:{port}"));
        }
        settings.web_tls = reglage("enableSplunkWebSSL").is_some_and(booleen);

        let server = tree.merged("server.conf");
        let chemin = |cle: &str| {
            server
                .get("sslConfig", cle)
                .filter(|v| !v.is_empty())
                .map(|v| resolve_path(v, home, db_root))
        };
        let vrai = |cle: &str| server.get("sslConfig", cle).is_none_or(booleen);
        settings.tls = vrai("enableSplunkdSSL");
        settings.verifier = vrai("sslVerifyServerCert");
        settings.certificat = chemin("serverCert").unwrap_or_else(|| certificat_par_defaut(etc));
        // L'autorite du premier demarrage n'existe pas encore partout ; celle
        // que l'administrateur designe doit exister.
        settings.autorite =
            chemin("sslRootCAPath").or_else(|| chemin("caCertFile").filter(|p| p.is_file()));
        if let Some(nom) = server.get("general", "serverName") {
            settings.nom = nom.to_string();
        }
        if let Some(d) = server.get("general", "sessionTimeout").and_then(duree) {
            settings.session_timeout_secs = d;
        }
        settings.cluster = ClusterConfig::lire(&server)?;

        let dist = tree.merged("distsearch.conf");
        settings.pairs_recherche = dist
            .get("distributedSearch", "servers")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let inputs = tree.merged("inputs.conf");
        settings.hec = HecConfig::lire(&inputs);
        settings.tcp_ssl = inputs.noms().any(|n| {
            (n.starts_with("tcp-ssl:") || n.starts_with("splunktcp-ssl:"))
                && !inputs.valeur(n, "disabled").is_some_and(booleen)
                && inputs
                    .valeur(n, "serverCert")
                    .or(inputs.get("SSL", "serverCert"))
                    .is_none()
        });
        settings.connaissances = Connaissances::lire(&tree);
        settings.bases = Bases::charger(etc, &tree)?;
        settings.bases.autorite = settings.autorite.clone();
        settings.bases.verifier = settings.verifier;
        // Comme chez Splunk, `db_path` ne developpe pas $SPLUNK_HOME.
        settings.geoip = tree
            .merged("limits.conf")
            .get("iplocation", "db_path")
            .filter(|v| !v.is_empty())
            .map_or_else(|| home.join("share/dbip-city-lite.mmdb"), PathBuf::from);
        settings.analyse = Analyse::new(tree.merged("props.conf"), tree.merged("transforms.conf"));

        let indexes = tree.merged("indexes.conf");
        settings.indexes = indexes
            .noms()
            // [volume:x] et [provider:x] ne sont pas des index.
            .filter(|n| !n.contains(':'))
            .filter(|n| !indexes.valeur(n, "disabled").is_some_and(booleen))
            .map(|n| {
                let mut c = IndexConfig::lire(&indexes, n, home, db_root)?;
                if let Some(s) = &mut c.frozen_script {
                    s.etc = etc.to_path_buf();
                }
                Ok(c)
            })
            .collect::<anyhow::Result<_>>()?;
        if !settings.indexes.iter().any(|i| i.name == "main") {
            settings.indexes.push(IndexConfig::defaut("main", db_root));
        }
        Ok(settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn une_stanza_se_remplace_sans_toucher_aux_autres() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-conf");
        let f = dir.join("savedsearches.conf");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&f, "# note\n[a]\nk = 1\n[b]\nsearch = x \\\n[piege]\n").unwrap();
        let cles = BTreeMap::from([("search".to_string(), "p\n| q\\".to_string())]);
        ecrire_stanza(&f, "a", Some(&cles)).unwrap();
        let c = load_conf(&f).unwrap();
        assert_eq!(c.get("a", "search"), Some("p\n| q\\"));
        assert_eq!(c.get("a", "k"), None);
        assert_eq!(c.get("b", "search"), Some("x \n[piege]"));
        assert!(std::fs::read_to_string(&f).unwrap().starts_with("# note\n"));
        ecrire_stanza(&f, "a", None).unwrap();
        assert!(!load_conf(&f).unwrap().stanzas.contains_key("a"));
    }

    #[test]
    fn parses_stanzas_and_keys() {
        let c = parse_conf("# comment\n[default]\nindex = main\n[props]\nsourcetype = web\n");
        assert_eq!(c.get("default", "index"), Some("main"));
        assert_eq!(c.get("props", "sourcetype"), Some("web"));
    }

    #[test]
    fn precedence_keeps_last_inserted_value() {
        let mut tree = ConfTree::default();
        tree.insert(
            PathBuf::from("system/default/props.conf"),
            parse_conf("[a]\nk = 1\n"),
        );
        tree.insert(
            PathBuf::from("system/local/props.conf"),
            parse_conf("[a]\nk = 2\n"),
        );
        assert_eq!(
            tree.get(Path::new("system/local/props.conf"), "a", "k"),
            Some("2")
        );
    }

    #[test]
    fn merged_applies_precedence_across_locations() {
        let mut tree = ConfTree::default();
        tree.insert(
            PathBuf::from("system/default/server.conf"),
            parse_conf("[splunkd]\nlisten = 8089\n"),
        );
        tree.insert(
            PathBuf::from("system/local/server.conf"),
            parse_conf("[splunkd]\nlisten = 9999\n"),
        );
        let merged = tree.merged("server.conf");
        assert_eq!(merged.get("splunkd", "listen"), Some("9999"));
    }

    #[test]
    fn merged_prefers_local_over_apps() {
        let mut tree = ConfTree::default();
        tree.insert(
            PathBuf::from("system/default/server.conf"),
            parse_conf("[splunkd]\nlisten = 8089\n"),
        );
        tree.insert(
            PathBuf::from("apps/mon_app/default/server.conf"),
            parse_conf("[splunkd]\nlisten = 8181\n"),
        );
        let merged = tree.merged("server.conf");
        assert_eq!(merged.get("splunkd", "listen"), Some("8181"));
    }

    #[test]
    fn le_local_d_une_application_l_emporte_sur_son_default() {
        let mut tree = ConfTree::default();
        for (f, k) in [
            ("apps/a/local/x.conf", "a-local"),
            ("apps/a/default/x.conf", "a-defaut"),
            ("apps/b/local/x.conf", "b-local"),
            ("system/default/x.conf", "systeme"),
        ] {
            tree.insert(f.into(), parse_conf(&format!("[s]\nk = {k}\n[{k}]\n")));
        }
        assert_eq!(tree.merged("x.conf").get("s", "k"), Some("a-local"));
        assert_eq!(tree.application("x.conf", "s"), Some("apps/a".into()));
        assert_eq!(tree.application("x.conf", "b-local"), Some("apps/b".into()));
        assert_eq!(tree.application("x.conf", "absente"), None);
    }

    fn charger(nom: &str, fichiers: &[(&str, &str)]) -> anyhow::Result<ServerSettings> {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-config")
            .join(nom);
        let _ = std::fs::remove_dir_all(&base);
        for (chemin, contenu) in fichiers {
            let f = base.join("etc").join(chemin);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, contenu).unwrap();
        }
        ServerSettings::load(&base.join("etc"), Path::new("/db"))
    }

    #[test]
    fn les_reglages_du_serveur_viennent_des_fichiers_de_splunk() {
        let s = charger(
            "serveur",
            &[
                ("system/default/web.conf", "[settings]\nmgmtHostPort = 0.0.0.0:9089\n"),
                (
                    "system/local/server.conf",
                    "[general]\nserverName = idx1\nsessionTimeout = 30m\n[sslConfig]\nserverCert = $SPLUNK_HOME/etc/auth/server.pem\n[clustering]\nmode = peer\nmanager_uri = https://cm:8089\npass4SymmKey = s\n",
                ),
                ("system/local/limits.conf", "[iplocation]\ndb_path = /bases/ville.mmdb\n"),
                ("system/local/distsearch.conf", "[distributedSearch]\nservers = https://a:8089, https://b:8089\n"),
                (
                    "apps/x/local/inputs.conf",
                    "[http]\ndisabled = 0\nenableSSL = 0\n[http://app]\ntoken = t1\nindex = web\nindexes = web, main\n[http://vieux]\ntoken = t2\ndisabled = 1\n",
                ),
            ],
        )
        .unwrap();
        assert_eq!((s.bind.as_str(), s.nom.as_str()), ("0.0.0.0:9089", "idx1"));
        assert_eq!(s.session_timeout_secs, 1800);
        assert!(s.tls && s.verifier && s.certificat.ends_with("etc/auth/server.pem"));
        assert_eq!(s.pairs_recherche.len(), 2);
        assert_eq!(s.geoip, Path::new("/bases/ville.mmdb"));
        assert_eq!(s.cluster.mode, crate::cluster::Mode::Peer);
        let hec = s.hec.unwrap();
        assert_eq!((hec.port, hec.tls, hec.jetons.len()), (8088, false, 1));
        assert_eq!(hec.jetons[0].indexes, ["web", "main"]);
    }

    #[test]
    fn sans_configuration_la_collecte_est_fermee() {
        let s = charger("vide", &[]).unwrap();
        assert!(s.hec.is_none() && s.tls);
        assert!(s.certificat.ends_with("etc/auth/server.pem"));
        assert!(
            s.geoip.ends_with("vide/share/dbip-city-lite.mmdb"),
            "{:?}",
            s.geoip
        );
        assert_eq!(s.indexes, [IndexConfig::defaut("main", Path::new("/db"))]);
    }

    #[test]
    fn indexes_conf_suit_les_cles_de_splunk() {
        let s = charger(
            "index",
            &[(
                "system/local/indexes.conf",
                "[default]\nfrozenTimePeriodInSecs = 86400\n[volume:v]\npath = /v\n[web]\nhomePath = $SPLUNK_DB/$_index_name/db\nmaxDataSize = auto_high_volume\nmaxWarmDBCount = 2\nhomePath.maxDataSizeMB = 5\ncoldToFrozenScript = a.sh\n[vieux]\ndisabled = 1\n[logs]\nmaxDataSize = 10\nfrozenTimePeriodInSecs = 60\n",
            )],
        )
        .unwrap();
        let noms: Vec<_> = s.indexes.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(noms, ["logs", "web", "main"]);
        assert_eq!(
            (s.indexes[0].max_data_bytes, s.indexes[0].frozen_secs),
            (10 * MO, 60)
        );
        let web = &s.indexes[1];
        assert_eq!(
            (web.max_data_bytes, web.max_warm, web.frozen_secs),
            (10_240 * MO, 2, 86_400)
        );
        assert_eq!(web.home_path, Path::new("/db/web/db"));
        assert_eq!((web.max_home_bytes, web.max_cold_bytes), (5 * MO, 0));
        assert_eq!(web.frozen_script.as_ref().unwrap().commande, "a.sh");
    }

    #[test]
    fn un_index_se_range_dans_des_volumes() {
        let conf = |t: &str| charger("volumes", &[("system/local/indexes.conf", t)]);
        let volumes = "[volume:vif]\npath = $SPLUNK_DB/vif\nmaxVolumeDataSizeMB = 10\n[volume:lent]\npath = /lent\n";
        let s = conf(&format!(
            "{volumes}[web]\nhomePath = volume:vif/web/db\ncoldPath = volume:lent/$_index_name/colddb\n[nu]\nhomePath = volume:vif\n"
        ))
        .unwrap();
        let (nu, web) = (&s.indexes[0], &s.indexes[1]);
        assert_eq!(web.home_path, Path::new("/db/vif/web/db"));
        assert_eq!(web.cold_path, Path::new("/lent/web/colddb"));
        assert_eq!(web.home_volume.as_ref().unwrap().max_bytes, Some(10 * MO));
        assert_eq!(web.cold_volume.as_ref().unwrap().max_bytes, None);
        assert_eq!(nu.home_path, Path::new("/db/vif/nu"));
        assert_eq!(
            (&nu.cold_path, &nu.cold_volume),
            (&PathBuf::from("/db/nu/colddb"), &None)
        );
        for faux in [
            "homePath = volume:absent/x",
            "thawedPath = volume:vif/x",
            "coldToFrozenDir = volume:vif/x",
            "homePath = volume:loin/x\n[volume:loin]\nstorageType = remote\npath = s3://b",
            "homePath = volume:vide/x\n[volume:vide]\n",
        ] {
            assert!(
                conf(&format!("{volumes}[web]\n{faux}\n")).is_err(),
                "{faux}"
            );
        }
    }

    #[test]
    fn les_modeles_suivent_la_precedence() {
        let m = |d: &str| format!("{{\"description\":\"{d}\",\"objects\":[]}}");
        let s = charger(
            "modeles",
            &[
                ("apps/a/default/data/models/Web.json", &m("defaut")),
                ("apps/a/local/data/models/Web.json", &m("local")),
            ],
        )
        .unwrap();
        assert_eq!(
            s.connaissances.modeles.0["Web"].json["description"],
            "local"
        );
    }

    #[test]
    fn une_ligne_se_prolonge_par_une_barre_inverse() {
        let c = parse_conf("[a]\nsearch = x \\\n  y\nk = 1\n");
        assert_eq!(c.get("a", "search"), Some("x \n  y"));
        assert_eq!(c.get("a", "k"), Some("1"));
        assert_eq!(duree("2 h"), Some(7200));
        assert_eq!(duree("x"), None);
    }
}

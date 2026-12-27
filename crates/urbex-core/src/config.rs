//! Lecture des fichiers de configuration .conf de Splunk.
//!
//! Format : stanzas [nom], paires clé = valeur, commentaires '#', une stanza
//! [default] au plus par fichier. La précédence (system/local > apps/*/local >
//! apps/*/default > system/default) est appliquée par le chargeur.

use crate::cluster::ClusterConfig;
use crate::datamodel::{DataModelRegistry, TagStore};
use crate::ingest::ExtractionRules;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct ConfFile {
    /// Stanzas dans l'ordre de lecture ; la clé est le nom de stanza.
    pub stanzas: BTreeMap<String, BTreeMap<String, String>>,
}

impl ConfFile {
    pub fn get(&self, stanza: &str, key: &str) -> Option<&str> {
        self.stanzas.get(stanza)?.get(key).map(|s| s.as_str())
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

/// Parse le contenu d'un .conf.
pub fn parse_conf(content: &str) -> ConfFile {
    let mut file = ConfFile::default();
    let mut current = String::from("default");
    for raw in content.lines() {
        let line = raw.trim();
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
        [_, "apps", _, "local", _] => 3,
        [_, "apps", _, "default", _] => 2,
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
        paths.sort_by_key(|p| (precedence_rank(p), p.to_string_lossy().to_string()));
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

    /// Charge l'arborescence $SPLUNK_HOME/etc en appliquant la précédence :
    /// system/local > apps/<app>/local > apps/<app>/default > system/default.
    pub fn load_etc(root: &Path) -> anyhow::Result<ConfTree> {
        let mut tree = ConfTree::default();
        let system_default = root.join("system/default");
        if system_default.is_dir() {
            for entry in std::fs::read_dir(&system_default)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) == Some("conf") {
                    let rel = Path::new("system/default").join(path.file_name().unwrap());
                    tree.insert(rel, load_conf(&path)?);
                }
            }
        }
        let apps = root.join("apps");
        if apps.is_dir() {
            for app in std::fs::read_dir(&apps)? {
                let app_path = app?.path();
                if !app_path.is_dir() {
                    continue;
                }
                let app_name = app_path.file_name().unwrap().to_string_lossy().to_string();
                for kind in ["default", "local"] {
                    let dir = app_path.join(kind);
                    if !dir.is_dir() {
                        continue;
                    }
                    for entry in std::fs::read_dir(&dir)? {
                        let path = entry?.path();
                        if path.extension().and_then(|e| e.to_str()) == Some("conf") {
                            let rel = Path::new("apps")
                                .join(&app_name)
                                .join(kind)
                                .join(path.file_name().unwrap());
                            tree.insert(rel, load_conf(&path)?);
                        }
                    }
                }
            }
        }
        let system_local = root.join("system/local");
        if system_local.is_dir() {
            for entry in std::fs::read_dir(&system_local)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) == Some("conf") {
                    let rel = Path::new("system/local").join(path.file_name().unwrap());
                    tree.insert(rel, load_conf(&path)?);
                }
            }
        }
        Ok(tree)
    }
}

/// Configuration d'un index, lue dans indexes.conf.
#[derive(Debug, Clone)]
pub struct IndexConfig {
    pub name: String,
    /// Répertoire des buckets chauds (homePath).
    pub home_path: PathBuf,
    /// Répertoire des buckets froids (coldPath), s'il est défini.
    pub cold_path: Option<PathBuf>,
    /// Taille maximale d'un bucket (octets).
    pub max_bucket_bytes: u64,
    /// Nombre maximum de documents dans un bucket.
    pub max_bucket_docs: u64,
    /// Durée de vie d'un bucket chaud avant bascule en cold (secondes).
    pub max_age_secs: i64,
    /// Durée de vie d'un bucket cold avant suppression (secondes).
    pub max_total_age_secs: i64,
    /// Nombre maximum de buckets archives (maxBuckets).
    pub max_buckets: Option<u64>,
}

impl Default for IndexConfig {
    fn default() -> Self {
        IndexConfig {
            name: "main".to_string(),
            home_path: PathBuf::from("main"),
            cold_path: None,
            max_bucket_bytes: 256 * 1024 * 1024,
            max_bucket_docs: 50_000,
            max_age_secs: 7 * 24 * 3600,
            max_total_age_secs: 90 * 24 * 3600,
            max_buckets: None,
        }
    }
}

/// Configuration effective du serveur, assemblée depuis les .conf.
#[derive(Debug, Clone)]
pub struct ServerSettings {
    /// Adresse d'écoute (server.conf, [splunkd] listen).
    pub bind: String,
    /// Configuration du cluster (server.conf, [clustering]).
    pub cluster: ClusterConfig,
    /// Jeton exige par la collecte HEC (server.conf, [hec] token).
    pub hec_token: Option<String>,
    /// Certificat TLS du serveur (server.conf, [ssl] cert), en PEM.
    pub tls_cert: Option<PathBuf>,
    /// Cle privee TLS du serveur (server.conf, [ssl] key), en PEM.
    pub tls_key: Option<PathBuf>,
    /// Duree de validite d une session (secondes). Server.conf,
    /// [auth] sessionTimeout, exprime en minutes.
    pub session_timeout_secs: i64,
    /// Duree de validite d un resume tstats (secondes). Server.conf,
    /// [datamodel] summaryTTL.
    pub summary_ttl_secs: u64,
    /// Data models declares (datamodels.conf).
    pub data_models: DataModelRegistry,
    /// Tags declares (tags.conf).
    pub tags: TagStore,
    /// Index déclarés dans indexes.conf.
    pub indexes: Vec<IndexConfig>,
    /// Règles d'extraction index-time, par sourcetype.
    pub rules_by_sourcetype: BTreeMap<String, ExtractionRules>,
    /// Règles d'extraction par défaut (stanza [default] de props.conf).
    pub default_rules: ExtractionRules,
}

impl Default for ServerSettings {
    fn default() -> Self {
        ServerSettings {
            bind: "127.0.0.1:8089".to_string(),
            cluster: ClusterConfig::default(),
            hec_token: None,
            tls_cert: None,
            tls_key: None,
            session_timeout_secs: 3600,
            summary_ttl_secs: 300,
            data_models: DataModelRegistry::default(),
            tags: TagStore::default(),
            indexes: Vec::new(),
            rules_by_sourcetype: BTreeMap::new(),
            default_rules: ExtractionRules::default(),
        }
    }
}

/// Résout les variables d'environnement Splunk d'un chemin configuré.
fn resolve_path(value: &str, home: &Path, db: &Path) -> PathBuf {
    let v = value
        .replace("$SPLUNK_HOME", &home.to_string_lossy())
        .replace("$SPLUNK_DB", &db.to_string_lossy());
    PathBuf::from(v)
}

impl ServerSettings {
    /// Charge la configuration depuis un répertoire $SPLUNK_HOME/etc.
    ///
    /// Un répertoire absent ou incomplet n'est pas une erreur : on retombe sur
    /// les valeurs par defaut (un index "main", une adresse locale).
    pub fn load(etc: &Path, db_root: &Path) -> anyhow::Result<ServerSettings> {
        let tree = ConfTree::load_etc(etc)?;
        let home = etc.parent().unwrap_or(Path::new("."));
        let mut settings = ServerSettings::default();

        // server.conf : [splunkd] listen = 8089
        let server = tree.merged("server.conf");
        if let Some(listen) = server.get("splunkd", "listen") {
            let listen = listen.trim();
            if !listen.is_empty() {
                settings.bind = if listen.contains(':') {
                    listen.to_string()
                } else {
                    format!("127.0.0.1:{listen}")
                };
            }
        }

        // server.conf : [clustering] mode, peers, RF et SF.
        let clustering = server
            .get("clustering", "mode")
            .map(|m| m.trim().to_ascii_lowercase());
        if let Some(mode) = clustering {
            settings.cluster.mode = mode;
        }
        if let Some(master) = server.get("clustering", "master_uri") {
            settings.cluster.master_uri = Some(master.trim().to_string());
        }
        if let Some(peers) = server.get("clustering", "peers") {
            settings.cluster.peers = peers
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
        }
        if let Some(v) = server
            .get("clustering", "replication_factor")
            .and_then(|v| v.trim().parse().ok())
        {
            settings.cluster.replication_factor = v;
        }
        if let Some(v) = server
            .get("clustering", "search_factor")
            .and_then(|v| v.trim().parse().ok())
        {
            settings.cluster.search_factor = v;
        }
        if let Some(site) = server.get("clustering", "site") {
            settings.cluster.site = site.trim().to_string();
        }
        // pass4SymmKey : la casse de la cle est tolerée, comme chez Splunk.
        if let Some(secret) = server
            .stanzas
            .get("clustering")
            .and_then(|kv| {
                kv.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("pass4symmkey"))
                    .map(|(_, v)| v.as_str())
            })
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            settings.cluster.secret = Some(secret.to_string());
        }

        // server.conf : [ssl] cert et key, certificat et cle du serveur en
        // PEM. Les deux sont exiges ensemble.
        let cert = server
            .get("ssl", "cert")
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let key = server
            .get("ssl", "key")
            .map(str::trim)
            .filter(|v| !v.is_empty());
        match (cert, key) {
            (Some(c), Some(k)) => {
                settings.tls_cert = Some(resolve_path(c, home, db_root));
                settings.tls_key = Some(resolve_path(k, home, db_root));
            }
            (None, None) => {}
            _ => {
                anyhow::bail!("server.conf [ssl] : cert et key doivent etre declares ensemble");
            }
        }

        // server.conf : [hec] token, exige par la collecte.
        if let Some(token) = server.get("hec", "token") {
            let token = token.trim();
            if !token.is_empty() {
                settings.hec_token = Some(token.to_string());
            }
        }

        // server.conf : [auth] sessionTimeout, duree de vie d une session
        // exprimee en minutes.
        if let Some(v) = server
            .get("auth", "sessionTimeout")
            .and_then(|v| v.trim().parse::<i64>().ok())
        {
            if v > 0 {
                settings.session_timeout_secs = v * 60;
            }
        }

        // server.conf : [datamodel] summaryTTL, duree de validite des resumes
        // tstats, en secondes.
        if let Some(v) = server
            .get("datamodel", "summaryTTL")
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            if v > 0 {
                settings.summary_ttl_secs = v;
            }
        }

        // datamodels.conf : les data models.
        settings.data_models = DataModelRegistry::from_conf(&tree.merged("datamodels.conf"));

        // tags.conf : les tags poses sur les evenements.
        settings.tags = TagStore::from_conf(&tree.merged("tags.conf"));

        // indexes.conf : une stanza par index.
        let indexes = tree.merged("indexes.conf");
        for (name, kv) in &indexes.stanzas {
            if name == "default" || name.is_empty() {
                continue;
            }
            let mut cfg = IndexConfig {
                name: name.clone(),
                ..Default::default()
            };
            if let Some(home_path) = kv.get("homePath") {
                cfg.home_path = resolve_path(home_path, home, db_root);
            } else {
                cfg.home_path = db_root.join(name);
            }
            if let Some(cold_path) = kv.get("coldPath") {
                cfg.cold_path = Some(resolve_path(cold_path, home, db_root));
            }
            if let Some(v) = kv
                .get("maxBucketSize")
                .and_then(|v| v.trim().parse::<u64>().ok())
            {
                cfg.max_bucket_bytes = v * 1024 * 1024;
            }
            if let Some(v) = kv
                .get("maxBuckets")
                .and_then(|v| v.trim().parse::<u64>().ok())
            {
                cfg.max_buckets = Some(v);
            }
            if let Some(v) = kv.get("maxAge").and_then(|v| v.trim().parse::<i64>().ok()) {
                cfg.max_age_secs = v * 24 * 3600;
            }
            if let Some(v) = kv
                .get("maxTotalAge")
                .and_then(|v| v.trim().parse::<i64>().ok())
            {
                cfg.max_total_age_secs = v * 24 * 3600;
            }
            settings.indexes.push(cfg);
        }

        // props.conf : regles d'extraction index-time.
        let props = tree.merged("props.conf");
        settings.default_rules = ExtractionRules::from_props(&props, "");
        for name in props.stanzas.keys() {
            if let Some(st) = name.strip_prefix("sourcetype::") {
                let rules = ExtractionRules::from_props(&props, st);
                settings.rules_by_sourcetype.insert(st.to_string(), rules);
            }
        }

        // Sans indexes.conf, on garde un index "main" implicite.
        if settings.indexes.is_empty() {
            settings.indexes.push(IndexConfig {
                name: "main".to_string(),
                home_path: db_root.join("main"),
                ..Default::default()
            });
        }
        Ok(settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn settings_read_indexes_and_server() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-config")
            .join("etc");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("system/default")).unwrap();
        std::fs::write(
            dir.join("system/default/server.conf"),
            "[splunkd]\nlisten = 8090\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("system/default/indexes.conf"),
            "[main]\nhomePath = $SPLUNK_DB/main\nmaxBucketSize = 10\nmaxAge = 3\n",
        )
        .unwrap();
        let db =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-config/db");
        let settings = ServerSettings::load(&dir, &db).unwrap();
        assert_eq!(settings.bind, "127.0.0.1:8090");
        assert_eq!(settings.indexes.len(), 1);
        assert_eq!(settings.indexes[0].name, "main");
        assert_eq!(settings.indexes[0].max_bucket_bytes, 10 * 1024 * 1024);
        assert_eq!(settings.indexes[0].max_age_secs, 3 * 24 * 3600);
        assert_eq!(settings.indexes[0].home_path, db.join("main"));
    }

    #[test]
    fn settings_read_cluster_secret() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-config-cluster");
        let dir = base.join("etc");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(dir.join("system/default")).unwrap();
        std::fs::write(
            dir.join("system/default/server.conf"),
            "[clustering]\nmode = master\npeers = http://p1:8089, http://p2:8089\nreplication_factor = 2\nsearch_factor = 2\npass4SymmKey = s3cret\n",
        )
        .unwrap();
        let db = base.join("db");
        let settings = ServerSettings::load(&dir, &db).unwrap();
        assert_eq!(settings.cluster.mode, "master");
        assert_eq!(settings.cluster.peers.len(), 2);
        assert_eq!(settings.cluster.replication_factor, 2);
        assert_eq!(settings.cluster.search_factor, 2);
        assert_eq!(settings.cluster.secret.as_deref(), Some("s3cret"));
    }

    #[test]
    fn settings_read_ssl_certificate() {
        let base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-config-ssl");
        let dir = base.join("etc");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(dir.join("system/default")).unwrap();
        std::fs::write(
            dir.join("system/default/server.conf"),
            "[ssl]\ncert = $SPLUNK_HOME/etc/auth/server.pem\nkey = $SPLUNK_HOME/etc/auth/server.key\n",
        )
        .unwrap();
        let db = base.join("db");
        let settings = ServerSettings::load(&dir, &db).unwrap();
        assert_eq!(
            settings.tls_cert,
            Some(base.join("etc").join("auth").join("server.pem"))
        );
        assert_eq!(
            settings.tls_key,
            Some(base.join("etc").join("auth").join("server.key"))
        );

        // Un seul des deux fichiers est refuse.
        std::fs::write(
            dir.join("system/default/server.conf"),
            "[ssl]\ncert = $SPLUNK_HOME/etc/auth/server.pem\n",
        )
        .unwrap();
        let err = ServerSettings::load(&dir, &db).unwrap_err();
        assert!(err.to_string().contains("[ssl]"));
    }
}

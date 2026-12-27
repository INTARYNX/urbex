//! Configuration du forwarder.
//!
//! Un forwarder se configure comme un indexeur : par des .conf lus dans
//! $SPLUNK_HOME/etc (forwarder.conf pour la destination, inputs.conf pour
//! les entrees), avec surcharge possible par la ligne de commande.

use anyhow::Result;
use std::path::PathBuf;
use urbex_core::config::ConfTree;

use crate::sender::Target;

/// Fichier surveille et son contexte.
#[derive(Debug, Clone)]
pub struct MonitorSpec {
    pub path: PathBuf,
    pub index: String,
    pub sourcetype: String,
}

/// Configuration effective du forwarder.
#[derive(Debug, Clone)]
pub struct ForwarderConfig {
    /// Indexeurs destinataires. Le premier est utilise ; les suivants
    /// prennent le relais si le premier est indisponible.
    pub targets: Vec<Target>,
    /// Cle de session utilisee pour l'authentification.
    pub token: Option<String>,
    /// Repertoire du spool (file d'attente sur disque).
    pub spool_dir: PathBuf,
    /// Nombre d'evenements par lot envoye.
    pub batch_size: usize,
    /// Fenetre de remplissage d'un lot, en millisecondes.
    pub flush_ms: u64,
    /// Capacite de la file d'attente en memoire.
    pub queue_capacity: usize,
    /// Nombre de tentatives d'envoi avant d'abandonner.
    pub max_retries: u32,
    /// Adresse d'ecoute de la collecte HTTP (desactivee si absente).
    pub listen: Option<String>,
    /// Fichiers surveilles.
    pub monitors: Vec<MonitorSpec>,
}

impl Default for ForwarderConfig {
    fn default() -> Self {
        ForwarderConfig {
            targets: vec![
                Target::parse("http://127.0.0.1:8089", "/services/collector/batch")
                    .expect("cible par defaut valide"),
            ],
            token: None,
            spool_dir: PathBuf::from("./spool"),
            batch_size: 100,
            flush_ms: 1000,
            queue_capacity: 10_000,
            max_retries: 3,
            listen: None,
            monitors: Vec::new(),
        }
    }
}

impl ForwarderConfig {
    /// Charge la configuration depuis $SPLUNK_HOME/etc.
    ///
    /// forwarder.conf : destination, spool, lots, retentatives.
    /// inputs.conf : les entrees [monitor://...] et [tcp://...].
    pub fn load(etc: &std::path::Path) -> Result<ForwarderConfig> {
        let tree = ConfTree::load_etc(etc)?;
        let mut cfg = ForwarderConfig::default();

        let forwarder = tree.merged("forwarder.conf");
        if let Some(target) = forwarder.get("forwarder", "target") {
            cfg.targets = vec![Target::parse(target, "/services/collector/batch")?];
        }
        // Cibles supplementaires : une stanza [target:<nom>] avec une cle
        // « url ». Elles prennent le relais si la premiere est indisponible.
        for (nom, kv) in &forwarder.stanzas {
            if !nom.starts_with("target:") {
                continue;
            }
            let Some(url) = kv.get("url") else {
                continue;
            };
            cfg.targets
                .push(Target::parse(url, "/services/collector/batch")?);
        }
        if let Some(token) = forwarder.get("forwarder", "token") {
            cfg.token = Some(token.trim().to_string());
        }
        if let Some(v) = forwarder.get("forwarder", "spool") {
            cfg.spool_dir = PathBuf::from(v.trim());
        }
        if let Some(v) = forwarder
            .get("forwarder", "batchSize")
            .and_then(|v| v.trim().parse().ok())
        {
            cfg.batch_size = v;
        }
        if let Some(v) = forwarder
            .get("forwarder", "flushMs")
            .and_then(|v| v.trim().parse().ok())
        {
            cfg.flush_ms = v;
        }
        if let Some(v) = forwarder
            .get("forwarder", "queueCapacity")
            .and_then(|v| v.trim().parse().ok())
        {
            cfg.queue_capacity = v;
        }
        if let Some(v) = forwarder
            .get("forwarder", "maxRetries")
            .and_then(|v| v.trim().parse().ok())
        {
            cfg.max_retries = v;
        }
        if let Some(v) = forwarder.get("forwarder", "listen") {
            let v = v.trim();
            if !v.is_empty() {
                cfg.listen = Some(v.to_string());
            }
        }

        let inputs = tree.merged("inputs.conf");
        for (name, kv) in &inputs.stanzas {
            let Some(path) = name.strip_prefix("monitor://") else {
                continue;
            };
            cfg.monitors.push(MonitorSpec {
                path: PathBuf::from(path),
                index: kv
                    .get("index")
                    .cloned()
                    .unwrap_or_else(|| "main".to_string()),
                sourcetype: kv
                    .get("sourcetype")
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string()),
            });
        }
        Ok(cfg)
    }
}

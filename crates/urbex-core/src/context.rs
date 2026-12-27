//! Contexte d'execution SPL : ressources annexes du moteur.
//!
//! Le moteur SPL travaille sur un `Backend` qui sait chercher dans les
//! index. Certaines commandes ont besoin de plus : une table de
//! correspondance (KV store), un data model, des tags. Le contexte les
//! reunionit et est transmis au moteur.

use crate::datamodel::{DataModelRegistry, TagStore};
use crate::kvstore::{KvStore, KvTable};
use crate::summary::SummaryCache;
use anyhow::Result;
use std::sync::{Arc, Mutex};

/// Ressources annexes disponibles pendant l'execution d'un pipeline.
#[derive(Debug)]
pub struct SplContext {
    /// Data models declares dans datamodels.conf.
    pub models: DataModelRegistry,
    /// Tags declares dans tags.conf.
    pub tags: TagStore,
    /// Tables de correspondance.
    pub kvstore: Mutex<KvStore>,
    /// Resumes tstats memorises : la commande tstats s en sert au lieu de
    /// relire l index a chaque execution.
    pub summaries: SummaryCache,
}

impl SplContext {
    /// Construit un contexte sans aucune ressource.
    pub fn empty() -> Arc<SplContext> {
        Arc::new(SplContext {
            models: DataModelRegistry::default(),
            tags: TagStore::default(),
            kvstore: Mutex::new(KvStore::new()),
            summaries: SummaryCache::default(),
        })
    }

    /// Construit un contexte a partir de ses ressources.
    pub fn new(models: DataModelRegistry, tags: TagStore, kvstore: KvStore) -> Arc<SplContext> {
        Arc::new(SplContext {
            models,
            tags,
            kvstore: Mutex::new(kvstore),
            summaries: SummaryCache::default(),
        })
    }

    /// Une copie d'une table de correspondance.
    pub fn table(&self, name: &str) -> Option<KvTable> {
        let guard = self.kvstore.lock().ok()?;
        guard.get(name).cloned()
    }

    /// Ecrit une table de correspondance.
    pub fn write_table(&self, table: KvTable) -> Result<()> {
        let mut guard = self
            .kvstore
            .lock()
            .map_err(|_| anyhow::anyhow!("magain de tables verrouille"))?;
        guard.put(table)
    }

    /// Supprime une table de correspondance.
    pub fn remove_table(&self, name: &str) -> Result<bool> {
        let mut guard = self
            .kvstore
            .lock()
            .map_err(|_| anyhow::anyhow!("magasin de tables verrouille"))?;
        guard.remove(name)
    }

    /// Noms des tables de correspondance.
    pub fn table_names(&self) -> Vec<String> {
        self.kvstore.lock().map(|g| g.names()).unwrap_or_default()
    }
}

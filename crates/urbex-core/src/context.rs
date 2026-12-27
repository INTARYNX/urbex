//! Contexte d'execution SPL : ressources annexes du moteur.
//!
//! Le moteur SPL travaille sur un `Backend` qui sait chercher dans les
//! index. Certaines commandes ont besoin de plus : une table de
//! correspondance (KV store), un data model, des tags. Le contexte les
//! reunit et est transmis au moteur.

use crate::connaissances::Connaissances;
use crate::kvstore::{KvStore, KvTable};
use anyhow::Result;
use std::sync::{Arc, Mutex};

/// Ressources annexes disponibles pendant l'execution d'un pipeline.
#[derive(Debug)]
pub struct SplContext {
    /// Extractions, eventtypes, tags et data models.
    pub connaissances: Connaissances,
    /// Tables de correspondance.
    pub kvstore: Mutex<KvStore>,
}

impl SplContext {
    /// Construit un contexte sans aucune ressource.
    pub fn empty() -> Arc<SplContext> {
        Arc::new(SplContext {
            connaissances: Connaissances::default(),
            kvstore: Mutex::new(KvStore::new()),
        })
    }

    /// Construit un contexte a partir de ses ressources.
    pub fn new(connaissances: Connaissances, kvstore: KvStore) -> Arc<SplContext> {
        Arc::new(SplContext {
            connaissances,
            kvstore: Mutex::new(kvstore),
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
            .map_err(|_| anyhow::anyhow!("magasin de tables verrouille"))?;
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

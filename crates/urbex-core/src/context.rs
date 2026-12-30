//! UPL execution context: side resources of the engine.
//!
//! The UPL engine works on a `Backend` that can search in indexes. Some commands
//! need more: a lookup table (KV store), a data model, tags. The context gathers
//! them and is passed to the engine.

use crate::bases::{Bases, Partagees};
use crate::connaissances::Connaissances;
use crate::geoip::Geoip;
use crate::kvstore::{KvStore, KvTable};
use anyhow::Result;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

/// Side resources available during the execution of a pipeline.
#[derive(Debug)]
pub struct Contexte {
    /// Extractions, eventtypes, tags and data models.
    connaissances: RwLock<Arc<Connaissances>>,
    /// Lookup tables.
    pub kvstore: Mutex<KvStore>,
    /// External databases.
    pub bases: Partagees,
    /// Places of IP addresses, for `iplocation`.
    pub geoip: Geoip,
}

impl Contexte {
    /// Builds a context without any resource.
    pub fn empty() -> Arc<Contexte> {
        Arc::new(Contexte {
            connaissances: RwLock::default(),
            kvstore: Mutex::new(KvStore::new()),
            bases: Partagees::default(),
            geoip: Geoip::default(),
        })
    }

    /// Builds a context from its resources.
    pub fn new(
        connaissances: Connaissances,
        kvstore: KvStore,
        bases: Bases,
        geoip: Geoip,
    ) -> Arc<Contexte> {
        Arc::new(Contexte {
            connaissances: RwLock::new(Arc::new(connaissances)),
            kvstore: Mutex::new(kvstore),
            bases: Arc::new(RwLock::new(bases)),
            geoip,
        })
    }

    /// The knowledge of this instant: a search keeps its own.
    pub fn connaissances(&self) -> Arc<Connaissances> {
        self.connaissances.read().unwrap().clone()
    }

    pub fn changer_connaissances(&self, c: Connaissances) {
        *self.connaissances.write().unwrap() = Arc::new(c);
    }

    /// The databases, as they are configured at this instant.
    pub fn bases(&self) -> Bases {
        self.bases.read().unwrap().clone()
    }

    /// A copy of a lookup table.
    pub fn table(&self, name: &str) -> Option<KvTable> {
        let guard = self.kvstore.lock().ok()?;
        guard.get(name).cloned()
    }

    /// A table, named with or without the extension of its file.
    pub fn trouver_table(&self, nom: &str) -> Option<KvTable> {
        self.table(nom)
            .or_else(|| self.table(nom.trim_end_matches(".csv")))
            .or_else(|| self.table(&format!("{nom}.csv")))
    }

    /// Writes a lookup table.
    pub fn write_table(&self, table: KvTable) -> Result<()> {
        let mut guard = self
            .kvstore
            .lock()
            .map_err(|_| anyhow::anyhow!("magasin de tables verrouille"))?;
        guard.put(table)
    }

    /// Adds rows to a table, created if needed. The lock is held from reading to
    /// writing: two simultaneous additions are not lost.
    pub fn completer_table(
        &self,
        name: &str,
        ajouter: impl FnOnce(&mut KvTable) -> Result<()>,
    ) -> Result<()> {
        let mut guard = self
            .kvstore
            .lock()
            .map_err(|_| anyhow::anyhow!("magasin de tables verrouille"))?;
        let mut table = guard
            .get(name)
            .cloned()
            .unwrap_or_else(|| KvTable::new(name));
        ajouter(&mut table)?;
        guard.put(table)
    }

    /// Removes a lookup table.
    pub fn remove_table(&self, name: &str) -> Result<bool> {
        let mut guard = self
            .kvstore
            .lock()
            .map_err(|_| anyhow::anyhow!("magasin de tables verrouille"))?;
        guard.remove(name)
    }

    /// File of a lookup table.
    pub fn fichier_de_table(&self, name: &str) -> Option<PathBuf> {
        self.kvstore.lock().ok()?.fichier(name)
    }

    /// Names of the lookup tables.
    pub fn table_names(&self) -> Vec<String> {
        self.kvstore.lock().map(|g| g.names()).unwrap_or_default()
    }
}

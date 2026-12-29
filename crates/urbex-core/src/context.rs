//! Contexte d'execution UPL : ressources annexes du moteur.
//!
//! Le moteur UPL travaille sur un `Backend` qui sait chercher dans les
//! index. Certaines commandes ont besoin de plus : une table de
//! correspondance (KV store), un data model, des tags. Le contexte les
//! reunit et est transmis au moteur.

use crate::bases::{Bases, Partagees};
use crate::connaissances::Connaissances;
use crate::geoip::Geoip;
use crate::kvstore::{KvStore, KvTable};
use anyhow::Result;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

/// Ressources annexes disponibles pendant l'execution d'un pipeline.
#[derive(Debug)]
pub struct Contexte {
    /// Extractions, eventtypes, tags et data models.
    connaissances: RwLock<Arc<Connaissances>>,
    /// Tables de correspondance.
    pub kvstore: Mutex<KvStore>,
    /// Bases de donnees externes.
    pub bases: Partagees,
    /// Lieux des adresses IP, pour `iplocation`.
    pub geoip: Geoip,
}

impl Contexte {
    /// Construit un contexte sans aucune ressource.
    pub fn empty() -> Arc<Contexte> {
        Arc::new(Contexte {
            connaissances: RwLock::default(),
            kvstore: Mutex::new(KvStore::new()),
            bases: Partagees::default(),
            geoip: Geoip::default(),
        })
    }

    /// Construit un contexte a partir de ses ressources.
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

    /// Les connaissances de cet instant : une recherche garde les siennes.
    pub fn connaissances(&self) -> Arc<Connaissances> {
        self.connaissances.read().unwrap().clone()
    }

    pub fn changer_connaissances(&self, c: Connaissances) {
        *self.connaissances.write().unwrap() = Arc::new(c);
    }

    /// Les bases, telles qu'elles sont configurees a cet instant.
    pub fn bases(&self) -> Bases {
        self.bases.read().unwrap().clone()
    }

    /// Une copie d'une table de correspondance.
    pub fn table(&self, name: &str) -> Option<KvTable> {
        let guard = self.kvstore.lock().ok()?;
        guard.get(name).cloned()
    }

    /// Une table, nommee avec ou sans l'extension de son fichier.
    pub fn trouver_table(&self, nom: &str) -> Option<KvTable> {
        self.table(nom)
            .or_else(|| self.table(nom.trim_end_matches(".csv")))
            .or_else(|| self.table(&format!("{nom}.csv")))
    }

    /// Ecrit une table de correspondance.
    pub fn write_table(&self, table: KvTable) -> Result<()> {
        let mut guard = self
            .kvstore
            .lock()
            .map_err(|_| anyhow::anyhow!("magasin de tables verrouille"))?;
        guard.put(table)
    }

    /// Ajoute des lignes a une table, creee au besoin. Le verrou est garde de
    /// la lecture a l'ecriture : deux ajouts simultanes ne se perdent pas.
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

    /// Supprime une table de correspondance.
    pub fn remove_table(&self, name: &str) -> Result<bool> {
        let mut guard = self
            .kvstore
            .lock()
            .map_err(|_| anyhow::anyhow!("magasin de tables verrouille"))?;
        guard.remove(name)
    }

    /// Fichier d'une table de correspondance.
    pub fn fichier_de_table(&self, name: &str) -> Option<PathBuf> {
        self.kvstore.lock().ok()?.fichier(name)
    }

    /// Noms des tables de correspondance.
    pub fn table_names(&self) -> Vec<String> {
        self.kvstore.lock().map(|g| g.names()).unwrap_or_default()
    }
}

//! Acces au moteur d'index : ouverture des index, execution SPL, inventaire.
//!
//! Ce module isole le moteur : le serveur MCP ne connait que l'API publique
//! d'urbex-core (configuration, magasin d'index, moteur SPL).

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use urbex_core::backend::{Backend, SearchRequest};
use urbex_core::config::{IndexConfig, ServerSettings};
use urbex_core::index::{BucketConfig, IndexStore};
use urbex_core::splunk::{self, Periode, MAX_EVENEMENTS};

/// Nombre d'evenements renvoyes par defaut.
pub const MAX_PAR_DEFAUT: usize = 100;
/// Borne haute du nombre d'evenements renvoyes par une recherche.
pub const MAX_ABSOLU: usize = 10_000;
/// Nombre d'evenements echantillonnes pour l'inventaire des champs.
pub const ECHANTILLON_CHAMPS: usize = 200;

/// Champs toujours presents dans un evenement.
const CHAMPS_FIXES: &[&str] = &["_time", "_raw", "index", "host", "source", "sourcetype"];

/// Le moteur d'index, ouvert une fois pour toute la duree du serveur.
pub struct Engine {
    /// Magasin d'index : les index locaux, par buckets.
    store: IndexStore,
    /// Instant de demarrage du serveur.
    demarre_a: DateTime<Utc>,
    /// Data models declares.
    models: urbex_core::datamodel::DataModelRegistry,
    /// Tags declares.
    tags: urbex_core::datamodel::TagStore,
    /// Recherches sauvegardees.
    recherches: Vec<urbex_core::saved::SavedSearch>,
}

impl Engine {
    /// Ouvre les index locaux d'apres la configuration $SPLUNK_HOME/etc.
    ///
    /// Un repertoire de configuration absent n'est pas une erreur : le moteur
    /// retombe alors sur l'index « main » implicite.
    pub fn open(data: &Path, etc: &Path) -> Result<Engine> {
        let settings = ServerSettings::load(etc, data)
            .with_context(|| format!("lecture de la configuration {}", etc.display()))?;
        let par_index: HashMap<String, IndexConfig> = settings
            .indexes
            .iter()
            .map(|c| (c.name.clone(), c.clone()))
            .collect();
        let mut store = IndexStore::open_with(data, BucketConfig::default(), par_index)
            .with_context(|| format!("ouverture des index {}", data.display()))?;
        // Les commandes lookup, datamodel et tags lisent ces ressources.
        let tables = urbex_core::kvstore::KvStore::open(data.join("kvstore")).unwrap_or_default();
        store.set_context(urbex_core::context::SplContext::new(
            settings.data_models.clone(),
            settings.tags.clone(),
            tables,
        ));
        // Les index declares doivent exister, meme vides.
        for cfg in &settings.indexes {
            store
                .ensure_index(&cfg.name)
                .with_context(|| format!("creation de l'index {}", cfg.name))?;
        }
        // Les recherches sauvegardees sont lues sur disque ; leur absence
        // n est pas une erreur.
        let recherches =
            match urbex_core::saved::SavedSearchStore::open(data.join("saved-searches.json")) {
                Ok(magasin) => magasin.list().into_iter().cloned().collect(),
                Err(_) => Vec::new(),
            };
        Ok(Engine {
            store,
            demarre_a: Utc::now(),
            models: settings.data_models.clone(),
            tags: settings.tags.clone(),
            recherches,
        })
    }

    /// Data models declares.
    pub fn lister_datamodels(&self) -> Value {
        let mut liste = Vec::new();
        for nom in self.models.names() {
            if let Some(modele) = self.models.get(&nom) {
                liste.push(json!({
                    "nom": modele.name,
                    "description": modele.description,
                    "recherche": modele.search,
                    "champs": modele.fields.iter().map(|f| f.name.clone()).collect::<Vec<String>>(),
                    "tags": modele.tags,
                }));
            }
        }
        json!({ "nombre": liste.len(), "datamodels": liste })
    }

    /// Tags declares.
    pub fn lister_tags(&self) -> Value {
        let mut evenement = Vec::new();
        for (tag, champs) in &self.tags.eventtype {
            evenement.push(json!({ "tag": tag, "type": "eventtype", "champs": champs }));
        }
        for (tag, types) in &self.tags.sourcetype {
            evenement.push(json!({ "tag": tag, "type": "sourcetype", "champs": types }));
        }
        json!({ "nombre": evenement.len(), "tags": evenement })
    }

    /// Recherches sauvegardees.
    pub fn lister_recherches(&self) -> Value {
        let liste: Vec<Value> = self
            .recherches
            .iter()
            .map(|r| {
                json!({
                    "nom": r.name,
                    "recherche": r.search,
                    "description": r.description,
                    "cron": r.cron,
                    "active": r.enabled,
                })
            })
            .collect();
        json!({ "nombre": liste.len(), "recherches": liste })
    }

    /// Nombre d'index ouverts.
    pub fn nombre_index(&self) -> usize {
        self.store.index_names().len()
    }

    /// Execute une requete SPL. `max_count` borne les lignes rendues, pas les
    /// evenements lus : un `stats count` reste exact.
    pub fn rechercher(&self, requete: &str, max_count: usize) -> Result<Vec<Value>> {
        if requete.trim().is_empty() {
            bail!("requete SPL vide");
        }
        let r = splunk::executer(&self.store, requete, Periode::lire("", ""), MAX_EVENEMENTS)
            .with_context(|| format!("execution de la requete « {requete} »"))?;
        let limite = max_count.clamp(1, MAX_ABSOLU);
        Ok(r.lignes.iter().take(limite).map(|l| r.objet(l)).collect())
    }

    /// Inventaire des index : nombre de buckets et nombre d'evenements.
    pub fn lister_index(&self) -> Value {
        let mut index = Vec::new();
        for nom in self.store.index_names() {
            let buckets = self.store.bucket_summary(&nom);
            let evenements: u64 = buckets.iter().map(|b| b.4).sum();
            let detail: Vec<Value> = buckets
                .iter()
                .map(|(id, etat, debut, fin, docs)| {
                    json!({
                        "id": id,
                        "etat": etat,
                        "debut_ms": debut,
                        "fin_ms": fin,
                        "evenements": docs
                    })
                })
                .collect();
            index.push(json!({
                "index": nom,
                "buckets": buckets.len(),
                "evenements": evenements,
                "detail": detail
            }));
        }
        let nombre = index.len();
        json!({ "nombre": nombre, "index": index })
    }

    /// Informations sur le serveur : version, index, demarrage.
    pub fn infos_serveur(&self) -> Value {
        let maintenant = Utc::now();
        let index = self.store.index_names();
        let nombre = index.len();
        json!({
            "nom": "urbex",
            "version": urbex_core::VERSION,
            "demarrage": self.demarre_a.to_rfc3339(),
            "duree_secondes": (maintenant - self.demarre_a).num_seconds(),
            "nombre_index": nombre,
            "index": index
        })
    }

    /// Champs disponibles : metadonnees indexees et champs extraits vus dans
    /// un echantillon d'evenements de chaque index.
    pub fn lister_champs(&self) -> Value {
        let mut index = Vec::new();
        for nom in self.store.index_names() {
            let mut champs: BTreeSet<String> = CHAMPS_FIXES.iter().map(|c| c.to_string()).collect();
            let requete = SearchRequest {
                indexes: vec![nom.clone()],
                limit: ECHANTILLON_CHAMPS,
                ..Default::default()
            };
            if let Ok(evenements) = self.store.search(&requete) {
                for evenement in evenements {
                    for champ in evenement.fields.keys() {
                        champs.insert(champ.clone());
                    }
                }
            }
            index.push(json!({
                "index": nom,
                "champs": champs.into_iter().collect::<Vec<String>>()
            }));
        }
        json!({ "index": index })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_inventaires_sont_disponibles() {
        let dossier = crate::testutil::dossier_temporaire("inventaire");
        let data = dossier.join("data");
        let etc = dossier.join("etc");
        let defauts = etc.join("system/default");
        std::fs::create_dir_all(&defauts).expect("dossier de configuration");
        std::fs::write(
            defauts.join("datamodels.conf"),
            "[Web]\nsearch = search index=main\n\n[Web.fields]\nuri = uri\n",
        )
        .expect("datamodels.conf");
        std::fs::write(defauts.join("tags.conf"), "[eventtype]\nweb_access = uri\n")
            .expect("tags.conf");
        let engine = Engine::open(&data, &etc).expect("ouverture du moteur");

        let modeles = engine.lister_datamodels();
        let liste = modeles
            .get("datamodels")
            .and_then(|v| v.as_array())
            .expect("liste des data models");
        assert_eq!(liste.len(), 1);
        assert_eq!(liste[0].get("nom").and_then(|v| v.as_str()), Some("Web"));

        let tags = engine.lister_tags();
        let liste = tags
            .get("tags")
            .and_then(|v| v.as_array())
            .expect("liste des tags");
        assert_eq!(liste.len(), 1);
        assert_eq!(
            liste[0].get("tag").and_then(|v| v.as_str()),
            Some("web_access")
        );

        let recherches = engine.lister_recherches();
        assert!(recherches
            .get("recherches")
            .and_then(|v| v.as_array())
            .is_some());
        let _ = std::fs::remove_dir_all(&dossier);
    }
}

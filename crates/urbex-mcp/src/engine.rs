//! Acces au moteur d'index : ouverture des index, execution SPL, inventaire.
//!
//! Ce module isole le moteur : le serveur MCP ne connait que l'API publique
//! d'urbex-core (configuration, magasin d'index, moteur SPL).

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use urbex_core::config::{IndexConfig, ServerSettings};
use urbex_core::event::{Event, FieldValue};
use urbex_core::index::{BucketConfig, IndexStore};
use urbex_core::spl::{Backend, Pipeline, SearchRequest};

/// Nombre d'evenements renvoyes par defaut.
pub const MAX_PAR_DEFAUT: usize = 100;
/// Borne haute du nombre d'evenements renvoyes par une recherche.
pub const MAX_ABSOLU: usize = 10_000;
/// Nombre d'evenements echantillonnes pour l'inventaire des champs.
pub const ECHANTILLON_CHAMPS: usize = 200;

/// Champs toujours presents dans un evenement.
const CHAMPS_FIXES: &[&str] = &["_time", "_raw", "index", "host", "source", "sourcetype"];

/// Commandes SPL acceptees en tete de pipeline.
const COMMANDES_SPL: &[&str] = &[
    "search",
    "where",
    "fields",
    "rename",
    "eval",
    "stats",
    "sort",
    "head",
    "tail",
    "regex",
    "rex",
    "dedup",
    "table",
    "fillnull",
    "lookup",
    "inputlookup",
    "outputlookup",
    "tstats",
    "datamodel",
    "tags",
    "top",
    "rare",
    "chart",
    "bin",
    "timechart",
    "gentimes",
    "makeresults",
    "eventstats",
    "streamstats",
    "spath",
    "transaction",
    "append",
    "union",
    "multisearch",
    "join",
    "map",
];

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
        let store = IndexStore::open_with(data, BucketConfig::default(), par_index)
            .with_context(|| format!("ouverture des index {}", data.display()))?;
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

    /// Execute une requete SPL et renvoie les evenements trouves.
    pub fn rechercher(&self, requete: &str, max_count: usize) -> Result<Vec<Value>> {
        let pipeline = self.analyser(requete)?;
        let limite = max_count.clamp(1, MAX_ABSOLU);
        let evenements = urbex_core::spl::execute(&self.store, &pipeline, limite)
            .with_context(|| format!("execution de la requete « {requete} »"))?;
        Ok(evenements.iter().map(evenement_json).collect())
    }

    /// Traduit une requete SPL en pipeline.
    ///
    /// Une requete qui ne commence pas par une commande SPL est traitee comme
    /// une recherche plein texte (« search <requete> »).
    fn analyser(&self, requete: &str) -> Result<Pipeline> {
        let texte = requete.trim();
        if texte.is_empty() {
            bail!("requete SPL vide");
        }
        let source = if est_pipeline(texte) {
            texte.to_string()
        } else {
            format!("search {texte}")
        };
        urbex_core::spl::parse(&source).map_err(|e| anyhow!("requete SPL invalide : {e}"))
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

/// Rend un evenement au format JSON, avec les noms de champs de Splunk.
fn evenement_json(event: &Event) -> Value {
    let mut objet = Map::new();
    objet.insert("_time".to_string(), json!(event.time));
    objet.insert("_time_iso".to_string(), json!(horodatage_iso(event.time)));
    objet.insert("index".to_string(), json!(event.index));
    objet.insert("host".to_string(), json!(event.host));
    objet.insert("source".to_string(), json!(event.source));
    objet.insert("sourcetype".to_string(), json!(event.sourcetype));
    objet.insert("_raw".to_string(), json!(event.raw));
    objet.insert("fields".to_string(), champs_json(&event.fields));
    Value::Object(objet)
}

/// Rend une valeur de champ en JSON.
fn valeur_json(valeur: &FieldValue) -> Value {
    match valeur {
        FieldValue::Str(s) => Value::String(s.clone()),
        // Un nombre entier reste entier dans le JSON : 200, pas 200.0.
        FieldValue::Num(n) => {
            if n.fract() == 0.0 && n.is_finite() {
                Value::Number(serde_json::Number::from(*n as i64))
            } else {
                serde_json::Number::from_f64(*n)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            }
        }
        FieldValue::Bool(b) => Value::Bool(*b),
        FieldValue::Multi(valeurs) => Value::Array(valeurs.iter().map(valeur_json).collect()),
        FieldValue::Null => Value::Null,
    }
}

/// Rend les champs extraits d'un evenement.
fn champs_json(champs: &BTreeMap<String, FieldValue>) -> Value {
    let mut objet = Map::new();
    for (nom, valeur) in champs {
        objet.insert(nom.clone(), valeur_json(valeur));
    }
    Value::Object(objet)
}

/// Rend un horodatage (millisecondes) en RFC 3339.
fn horodatage_iso(millisecondes: i64) -> String {
    DateTime::from_timestamp_millis(millisecondes)
        .map(|d| d.to_rfc3339())
        .unwrap_or_default()
}

/// Vrai si le texte est deja un pipeline SPL : une commande connue, ou un
/// tube qui commence par « | ».
fn est_pipeline(texte: &str) -> bool {
    let premier = texte
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    premier == "|" || COMMANDES_SPL.contains(&premier.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_commandes_spl_sont_reconnues() {
        assert!(est_pipeline("search erreur"));
        assert!(est_pipeline("stats count"));
        assert!(est_pipeline("| head 10"));
        assert!(!est_pipeline("erreur"));
        assert!(!est_pipeline(""));
    }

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

    #[test]
    fn un_evenement_est_rendu_au_format_json() {
        let mut champs = BTreeMap::new();
        champs.insert("status".to_string(), FieldValue::Num(200.0));
        let event = Event {
            time: 1_700_000_000_000,
            index: "main".to_string(),
            host: "web01".to_string(),
            source: "access.log".to_string(),
            sourcetype: "access".to_string(),
            raw: "GET / HTTP/1.1 200".to_string(),
            fields: champs,
        };
        let json = evenement_json(&event);
        assert_eq!(
            json.get("_raw").and_then(|v| v.as_str()),
            Some("GET / HTTP/1.1 200")
        );
        assert_eq!(json.get("host").and_then(|v| v.as_str()), Some("web01"));
        assert_eq!(
            json.get("_time").and_then(|v| v.as_i64()),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            json.get("fields")
                .and_then(|f| f.get("status"))
                .and_then(|v| v.as_i64()),
            Some(200)
        );
    }
}

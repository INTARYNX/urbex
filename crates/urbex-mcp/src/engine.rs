//! Acces au moteur d'index : ouverture des index, execution UPL, inventaire.
//!
//! Ce module isole le moteur : le serveur MCP ne connait que l'API publique
//! d'urbex-core (configuration, magasin d'index, moteur UPL).

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use urbex_core::backend::{Backend, SearchRequest};
use urbex_core::config::{booleen, load_conf, ConfFile, ConfTree, IndexConfig, ServerSettings};
use urbex_core::connaissances::Connaissances;
use urbex_core::index::{BucketConfig, IndexStore};
use urbex_core::langage::{self, Periode, MAX_EVENEMENTS};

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
    /// Data models, tags et eventtypes.
    connaissances: Connaissances,
    /// Recherches de `savedsearches.conf`.
    recherches: Vec<Value>,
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
        let tables = urbex_core::kvstore::KvStore::des_applications(etc)?;
        store.set_context(urbex_core::context::Contexte::new(
            settings.connaissances.clone(),
            tables,
            // Sans compte, aucun droit a controler : pas de base externe.
            Default::default(),
            urbex_core::geoip::Geoip::new(settings.geoip.clone()),
        ));
        // Les index declares doivent exister, meme vides.
        for cfg in &settings.indexes {
            store
                .ensure_index(&cfg.name)
                .with_context(|| format!("creation de l'index {}", cfg.name))?;
        }
        Ok(Engine {
            store,
            demarre_a: Utc::now(),
            connaissances: settings.connaissances,
            recherches: recherches(etc)?,
        })
    }

    /// Data models declares.
    pub fn lister_datamodels(&self) -> Value {
        let liste: Vec<Value> = self
            .connaissances
            .modeles
            .0
            .values()
            .map(|m| {
                let objets = m.objets.iter().map(|o| {
                    json!({
                        "nom": o.nom,
                        "parent": o.parent,
                        "lignee": o.lignee,
                        "contraintes": o.contraintes,
                        "champs": o.champs.iter().map(|c| &c.nom).collect::<Vec<_>>(),
                    })
                });
                json!({
                    "nom": m.nom,
                    "acceleration": m.acceleration,
                    "objets": objets.collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({ "nombre": liste.len(), "datamodels": liste })
    }

    /// Tags declares.
    pub fn lister_tags(&self) -> Value {
        let mut liste = Vec::new();
        for (champ, valeurs) in &self.connaissances.tags.0 {
            for (valeur, tags) in valeurs {
                for tag in tags {
                    liste.push(json!({ "tag": tag, "champ": champ, "valeur": valeur }));
                }
            }
        }
        json!({ "nombre": liste.len(), "tags": liste })
    }

    /// Recherches sauvegardees.
    pub fn lister_recherches(&self) -> Value {
        json!({ "nombre": self.recherches.len(), "recherches": self.recherches })
    }

    /// Nombre d'index ouverts.
    pub fn nombre_index(&self) -> usize {
        self.store.index_names().len()
    }

    /// Execute une requete UPL. `max_count` borne les lignes rendues, pas les
    /// evenements lus : un `stats count` reste exact.
    pub fn rechercher(&self, requete: &str, max_count: usize) -> Result<Vec<Value>> {
        if requete.trim().is_empty() {
            bail!("requete UPL vide");
        }
        let r = langage::executer(
            &self.store,
            &langage::completer(requete),
            Periode::lire("", ""),
            MAX_EVENEMENTS,
        )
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

/// Recherches sauvegardees des applications, puis celles des comptes.
fn recherches(etc: &Path) -> Result<Vec<Value>> {
    const FICHIER: &str = "savedsearches.conf";
    fn ajouter(conf: &ConfFile, proprietaire: &str, out: &mut Vec<Value>) {
        for nom in conf.noms() {
            let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default();
            out.push(json!({
                "nom": nom,
                "proprietaire": proprietaire,
                "recherche": v("search"),
                "description": v("description"),
                "cron": v("cron_schedule"),
                "active": booleen(v("enableSched")) && !booleen(v("disabled")),
            }));
        }
    }
    let mut out = Vec::new();
    ajouter(
        &ConfTree::load_etc(etc)?.merged(FICHIER),
        "nobody",
        &mut out,
    );
    let sous = |dir: &Path| -> Vec<std::path::PathBuf> {
        let l = std::fs::read_dir(dir).into_iter().flatten().flatten();
        l.map(|e| e.path()).collect()
    };
    for compte in sous(&etc.join("users")) {
        for app in sous(&compte) {
            let fichier = app.join("local").join(FICHIER);
            if fichier.is_file() {
                let nom = compte.file_name().unwrap_or_default().to_string_lossy();
                ajouter(&load_conf(&fichier)?, &nom, &mut out);
            }
        }
    }
    Ok(out)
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
        let prive = etc.join("users/bob/search/local");
        for (fichier, texte) in [
            (
                defauts.join("data/models/Web.json"),
                r#"{"objects":[{"objectName":"Acces","parentName":"BaseEvent","constraints":[{"search":"index=main"}],"fields":[{"fieldName":"uri"}]}]}"#,
            ),
            (defauts.join("tags.conf"), "[host=web-01]\nprod = enabled\n"),
            (
                prive.join("savedsearches.conf"),
                "[Erreurs]\nsearch = index=main error\nenableSched = 1\n",
            ),
        ] {
            std::fs::create_dir_all(fichier.parent().unwrap()).expect("dossier");
            std::fs::write(fichier, texte).expect("configuration");
        }
        let engine = Engine::open(&data, &etc).expect("ouverture du moteur");

        let modeles = engine.lister_datamodels();
        let liste = modeles
            .get("datamodels")
            .and_then(|v| v.as_array())
            .expect("liste des data models");
        assert_eq!(liste.len(), 1);
        assert_eq!(liste[0]["nom"], "Web");
        assert_eq!(liste[0]["objets"][0]["champs"], json!(["uri"]));

        let tags = engine.lister_tags();
        let liste = tags
            .get("tags")
            .and_then(|v| v.as_array())
            .expect("liste des tags");
        assert_eq!(liste.len(), 1);
        assert_eq!(
            liste[0],
            json!({ "tag": "prod", "champ": "host", "valeur": "web-01" })
        );

        let recherches = engine.lister_recherches();
        let erreurs = &recherches["recherches"][0];
        assert_eq!(erreurs["proprietaire"], "bob");
        assert_eq!(erreurs["active"], true);
        let _ = std::fs::remove_dir_all(&dossier);
    }
}

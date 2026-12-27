//! Ce que le moteur de recherche attend d'un magasin d'evenements.

use crate::context::SplContext;
use crate::event::Event;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Contraintes indexables transmises au magasin. C'est aussi le corps de la
/// recherche qu'un master de cluster envoie a ses pairs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchRequest {
    /// Index demandes, jokers admis ; tous, sauf les internes, si vide.
    pub indexes: Vec<String>,
    /// Index que le compte a le droit de lire ; sans restriction si vide.
    pub permis: Vec<String>,
    /// Bornes en millisecondes, incluses.
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
    /// (champ, valeur, negation) sur les metadonnees indexees.
    pub field_filters: Vec<(String, String, bool)>,
    /// Termes plein texte : (groupe, terme). Les termes d'un meme groupe sont
    /// cumules (ET), les groupes sont cumules entre eux (OU).
    pub terms: Vec<(usize, String)>,
    /// (champ, valeurs) : la metadonnee vaut l'une des valeurs, jokers admis,
    /// sans tenir compte de la casse. Les entrees sont cumulees (ET).
    pub metadata_any: Vec<(String, Vec<String>)>,
    pub limit: usize,
}

/// Magasin d'evenements, local (Tantivy) ou distribue.
pub trait Backend {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>>;

    /// Ressources annexes : tables de correspondance, data models, tags.
    /// Leur absence n'est pas une erreur : seules les commandes qui en ont
    /// besoin echouent.
    fn context(&self) -> Option<Arc<SplContext>> {
        None
    }

    /// Index cherches quand la requete n'en nomme aucun
    /// (`srchIndexesDefault`) ; tous si la liste est vide.
    fn index_defaut(&self) -> Vec<String> {
        Vec::new()
    }

    /// Ajoute des evenements a un index (commande `collect`).
    fn collect(&self, index: &str, events: &[Event]) -> Result<()> {
        let _ = (index, events);
        Err(anyhow::anyhow!(
            "collect n'est pas disponible sur ce magasin"
        ))
    }
}

//! Ce que le moteur de recherche attend d'un magasin d'evenements.

use crate::connaissances::Cles;
use crate::context::Contexte;
use crate::event::Event;
use crate::langage::Resultat;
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
    /// Index qu'il n'a pas le droit de lire ; ils l'emportent sur `permis`.
    pub interdits: Vec<String>,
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

/// Job dont `loadjob` relit les resultats.
#[derive(Debug, Clone, Copy)]
pub enum RefJob<'a> {
    Sid(&'a str),
    /// Derniere execution planifiee d'une recherche ; `rang` 1 designe la
    /// precedente.
    Sauvegardee {
        compte: &'a str,
        app: &'a str,
        nom: &'a str,
        rang: usize,
    },
}

/// Magasin d'evenements, local (Tantivy) ou distribue.
pub trait Backend {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>>;

    /// Ressources annexes : tables de correspondance, data models, tags.
    /// Leur absence n'est pas une erreur : seules les commandes qui en ont
    /// besoin echouent.
    fn context(&self) -> Option<Arc<Contexte>> {
        None
    }

    /// Index cherches quand la requete n'en nomme aucun
    /// (`srchIndexesDefault`) ; tous si la liste est vide.
    fn index_defaut(&self) -> Vec<String> {
        Vec::new()
    }

    /// Filtre impose par les roles du compte (`srchFilter`).
    fn filtre(&self) -> Option<String> {
        None
    }

    /// Stanza de `macros.conf` : `nom`, ou `nom(2)` pour deux arguments.
    fn macro_de(&self, stanza: &str) -> Option<Cles> {
        self.context()?.connaissances.macros.get(stanza).cloned()
    }

    /// Parametres d'une recherche de `savedsearches.conf`.
    fn recherche_sauvegardee(&self, nom: &str) -> Option<Cles> {
        let _ = nom;
        None
    }

    /// Resultats gardes d'un job que le compte a le droit de lire.
    fn job(&self, job: &RefJob) -> Option<Arc<Resultat>> {
        let _ = job;
        None
    }

    /// Lit une adresse de l'API de gestion : le nom du serveur, et le corps
    /// JSON ou l'etat HTTP du refus.
    fn rest(&self, adresse: &str) -> Result<(String, Result<serde_json::Value, String>)> {
        let _ = adresse;
        Err(anyhow::anyhow!(
            "The rest command is only available on a running server."
        ))
    }

    /// Message a joindre aux resultats.
    fn avertir(&self, texte: String) {
        tracing::warn!("{texte}");
    }

    /// Ajoute des evenements a un index (commande `collect`).
    fn collect(&self, index: &str, events: &[Event]) -> Result<()> {
        let _ = (index, events);
        Err(anyhow::anyhow!(
            "collect n'est pas disponible sur ce magasin"
        ))
    }
}

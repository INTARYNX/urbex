//! urbex-core : modèle de données, indexation Tantivy, moteur UPL,
//! pipeline d'ingestion.
//!
//! Objectif : réimplémenter les comportements observables de Splunk Enterprise
//! (indexation orientée tokens, schéma déterminé par la recherche, langage UPL en tubes)
//! sans copier ni le code ni les formats binaires de l'original.

pub mod annuaire;
pub mod audit;
pub mod auth;
pub mod backend;
pub mod bases;
pub mod cluster;
pub mod config;
pub mod connaissances;
pub mod context;
pub mod courriel;
pub mod cron;
pub mod datamodel;
pub mod deploiement;
pub mod entrees;
pub mod event;
pub mod geoip;
pub mod http;
pub mod index;
pub mod ingest;
pub mod joker;
pub mod kvstore;
pub mod langage;
pub mod metadata;
pub mod paquet;
mod parallele;
pub mod relance;
pub mod s2s;
pub mod saml;
pub mod secrets;
pub mod segment;
pub mod time;
pub mod tls;

/// Version du moteur, exposée par /services/server/info.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

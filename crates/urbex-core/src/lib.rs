//! urbex-core : modèle de données, indexation Tantivy, moteur SPL,
//! pipeline d'ingestion.
//!
//! Objectif : réimplémenter les comportements observables de Splunk Enterprise
//! (indexation orientée tokens, schéma déterminé par la recherche, SPL en tubes)
//! sans copier ni le code ni les formats binaires de l'original.

pub mod audit;
pub mod auth;
pub mod cluster;
pub mod config;
pub mod context;
pub mod datamodel;
pub mod event;
pub mod http;
pub mod index;
pub mod ingest;
pub mod joker;
pub mod kvstore;
pub mod saved;
pub mod segment;
pub mod spl;
pub mod splunk;
pub mod summary;
pub mod time;
pub mod tls;

/// Version du moteur, exposée par /services/server/info.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

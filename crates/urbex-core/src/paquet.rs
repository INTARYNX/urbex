//! Ce qu'un search head envoie a ses indexeurs pour qu'ils tiennent les resumes
//! de ses data models : les modeles acceleres, et tout ce qui donne leurs champs
//! aux evenements. Splunk l'appelle « knowledge bundle ».
//!
//! Rien d'autre n'y entre : ni compte, ni mot de passe, ni recherche.

use crate::cluster::hash64;
use crate::connaissances::{Connaissances, Sources};
use crate::context::Contexte;
use crate::kvstore::{KvStore, KvTable};
use crate::langage::{mots, nu};
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Taille au-dela de laquelle une table de correspondance ne voyage pas : ce
/// qui en depend se lit alors dans les evenements.
const TABLE_MAX: usize = if cfg!(test) { 1000 } else { 32 << 20 };

#[derive(Serialize, Deserialize)]
struct Paquet {
    sources: Sources,
    /// Tables de correspondance, en CSV.
    tables: BTreeMap<String, String>,
    fuseau: String,
}

/// Le paquet d'un search head et son empreinte ; `None` s'il n'accelere rien.
pub fn composer(c: &Contexte) -> Result<Option<(String, Vec<u8>)>> {
    let connaissances = c.connaissances();
    let modeles = connaissances.modeles.0.values();
    let acceleres: Vec<_> = modeles.filter(|m| m.acceleration).collect();
    if acceleres.is_empty() {
        return Ok(None);
    }
    let mut sources = (*connaissances.sources).clone();
    sources
        .modeles
        .retain(|nom, _| acceleres.iter().any(|m| m.nom == *nom));
    let des_props = connaissances.props.0.iter().flat_map(|(_, r)| &r.lookups);
    let des_modeles = acceleres
        .iter()
        .flat_map(|m| &m.objets)
        .flat_map(|o| &o.calculs)
        .filter(|c| c.commande == "lookup")
        .map(|c| &c.arguments);
    let noms: BTreeSet<String> = des_props
        .chain(des_modeles)
        .filter_map(|args| mots(args).first().map(|m| nu(m)))
        .collect();
    let mut tables = BTreeMap::new();
    for t in noms.iter().filter_map(|n| c.trouver_table(n)) {
        let csv = t.to_csv();
        if csv.len() > TABLE_MAX {
            tracing::warn!(
                "table {} trop grande pour les indexeurs : les data models qui la lisent n'y seront pas resumes",
                t.name
            );
        } else if !csv.is_empty() {
            tables.insert(t.name, csv);
        }
    }
    let texte = serde_json::to_vec(&Paquet {
        sources,
        tables,
        fuseau: fuseau_du_serveur().ecrire(),
    })?;
    let octets = lz4_flex::compress_prepend_size(&texte);
    Ok(Some((empreinte(&octets), octets)))
}

pub fn empreinte(octets: &[u8]) -> String {
    format!("{:016x}", hash64(octets))
}

/// Les connaissances d'un paquet recu, et l'heure a laquelle calculer.
pub fn ouvrir(octets: &[u8]) -> Result<(Arc<Contexte>, Fuseau)> {
    let p: Paquet = serde_json::from_slice(&lz4_flex::decompress_size_prepended(octets)?)?;
    let fuseau = Fuseau::relire(&p.fuseau).context("fuseau inconnu")?;
    let mut tables = KvStore::new();
    for (nom, csv) in &p.tables {
        tables.put(KvTable::from_csv(nom, csv)?)?;
    }
    let c = Contexte::new(
        Connaissances::des_sources(p.sources),
        tables,
        Default::default(),
        Default::default(),
    );
    Ok((c, fuseau))
}

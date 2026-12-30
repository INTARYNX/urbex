//! Sending through `[tcpout]`, with the protocol of Splunk forwarders.

use crate::annonce::{systeme, PERIODE};
use anyhow::Result;
use std::time::Duration;
use urbex_core::entrees::{Donnees, Sortie};
use urbex_core::ingest::RawLine;
use urbex_core::s2s::envoi::{Groupe, Moi, Reglages};

pub struct Envoi(Vec<Groupe>);

impl Envoi {
    pub fn new(groupes: Vec<Reglages>, nom: String, guid: String) -> Envoi {
        let moi = Moi {
            nom,
            guid,
            version: env!("CARGO_PKG_VERSION").into(),
            os: systeme().into(),
        };
        Envoi(
            groupes
                .into_iter()
                .map(|g| Groupe::new(g, moi.clone()))
                .collect(),
        )
    }

    /// Stays connected, even with nothing to send.
    pub fn veiller(&self) {
        std::thread::scope(|s| {
            for g in &self.0 {
                s.spawn(move || loop {
                    g.veiller();
                    std::thread::sleep(PERIODE);
                });
            }
        });
    }

    /// Once the first group is served, a failure is no longer returned: everything
    /// would go again, and it would receive twice.
    fn livrer(&self, lignes: &[RawLine]) -> Result<()> {
        for (i, g) in self.0.iter().enumerate() {
            let mut pause = Duration::from_secs(1);
            while let Err(e) = g.envoyer(lignes) {
                if i == 0 {
                    return Err(e);
                }
                tracing::warn!("[tcpout:{}] nouvel essai : {e:#}", g.nom());
                std::thread::sleep(pause);
                pause = (pause * 2).min(PERIODE);
            }
        }
        Ok(())
    }
}

impl Sortie for Envoi {
    fn envoyer(&self, d: &Donnees) -> Result<()> {
        let ligne = |texte: &str| RawLine {
            modifie: d.modifie,
            ..RawLine::new(texte, d.meta.clone())
        };
        if d.evenements.is_empty() {
            return self.livrer(&[ligne(&d.texte)]);
        }
        let l = d.evenements.iter().map(|(t, texte)| RawLine {
            entier: true,
            time: Some(*t),
            ..ligne(texte)
        });
        self.livrer(&l.collect::<Vec<_>>())
    }

    fn soumettre(&self, lignes: &mut Vec<RawLine>) -> Result<()> {
        self.livrer(lignes)?;
        lignes.clear();
        Ok(())
    }

    fn jalon(&self) -> Vec<u64> {
        self.0.iter().map(Groupe::rang).collect()
    }

    fn acquis(&self, jalon: &[u64]) -> Result<bool> {
        Ok(self.0.iter().zip(jalon).all(|(g, n)| g.acquis(*n)))
    }

    /// An acknowledgement takes a second or more: big batches absorb it.
    fn taille_lot(&self) -> usize {
        512 * 1024
    }

    fn enregistrer(&self) -> Result<()> {
        self.0.iter().for_each(Groupe::enregistrer);
        Ok(())
    }
}

//! Resumes tenus par un indexeur : il les lit, filtre, compte, et n'envoie au
//! search head que des groupes d'evenements.

use super::colonnes::{ecrire, lire, nombre};
use super::*;
use crate::backend::Rendus;
use anyhow::Context;
use serde::{Deserialize, Serialize};

const SIGNATURE: &[u8; 6] = b"URESG1";

/// Ce qu'un search head demande a un indexeur.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemandeDeResumes {
    /// Index, droits et periode.
    pub recherche: SearchRequest,
    pub empreinte: String,
    /// Champs a lire, filtre compris.
    champs: Vec<String>,
    grain: i64,
    filtre: recherche::R,
    /// Champs et precision des dates a rendre.
    rendre: Vec<String>,
    grain_rendu: i64,
}

/// La reponse d'un indexeur.
#[derive(Debug, Default)]
pub struct GroupesDeResumes {
    pub rendus: Rendus,
    groupes: Vec<Pesee>,
}

impl GroupesDeResumes {
    pub(super) fn contient(&self, f: impl Fn(&Pesee) -> bool) -> bool {
        self.groupes.iter().any(f)
    }

    pub(super) fn separer(self) -> (Rendus, Vec<Pesee>) {
        (self.rendus, self.groupes)
    }

    /// Lit la reponse d'un indexeur.
    pub fn relire(octets: &[u8]) -> Result<GroupesDeResumes> {
        let corps = octets.strip_prefix(SIGNATURE);
        let brut = lz4_flex::decompress_size_prepended(corps.context("signature inconnue")?)?;
        let mut o = &brut[..];
        let instance = nombre(&mut o)? as u64;
        let mut couverts = Vec::new();
        for _ in 0..nombre(&mut o)? {
            couverts.push((nombre(&mut o)? as u64, nombre(&mut o)? as u64));
        }
        let mut noms = Vec::new();
        for _ in 0..nombre(&mut o)? {
            noms.push(lire(&mut o)?.texte());
        }
        let mut groupes = Vec::new();
        while !o.is_empty() {
            let (n, min, max) = (nombre(&mut o)?, nombre(&mut o)?, nombre(&mut o)?);
            let mut ligne = Ligne::new();
            for nom in &noms {
                match lire(&mut o)? {
                    Val::Nul => {}
                    v => drop(ligne.insert(nom.clone(), v)),
                }
            }
            groupes.push(Pesee {
                ligne,
                n: n as u64,
                min,
                max,
            });
        }
        Ok(GroupesDeResumes {
            rendus: Rendus { instance, couverts },
            groupes,
        })
    }
}

impl DemandeDeResumes {
    pub(super) fn new(
        recherche: SearchRequest,
        empreinte: &str,
        d: &Demande,
        ou: &Recherche,
        (rendre, grain_rendu): (Vec<String>, i64),
    ) -> DemandeDeResumes {
        DemandeDeResumes {
            recherche,
            empreinte: empreinte.into(),
            champs: d.champs.clone(),
            grain: d.grain,
            filtre: ou.r.clone(),
            rendre,
            grain_rendu,
        }
    }

    /// La meme, avec des dates a la seconde.
    pub(super) fn a_la_seconde(mut self) -> DemandeDeResumes {
        self.grain = self.grain.min(1000);
        self.grain_rendu = 1000;
        self
    }

    /// La reponse de ce magasin.
    pub fn servir(&self, store: &IndexStore) -> Result<Vec<u8>> {
        let demande = Demande {
            champs: self.champs.clone(),
            grain: self.grain,
            earliest: self.recherche.earliest.unwrap_or(i64::MIN),
            latest: self.recherche.latest.unwrap_or(i64::MAX),
        };
        // Un groupe : les octets de ses valeurs, et sa tranche de temps.
        type Groupes = HashMap<(Vec<u8>, i64), (u64, i64, i64)>;
        let verser = |g: &mut Groupes, cle, (n, min, max): (u64, i64, i64)| {
            let x = g.entry(cle).or_insert((0, min, max));
            *x = (x.0 + n, x.1.min(min), x.2.max(max));
        };
        let resumes = crate::backend::Backend::resumes(store, &self.recherche, &self.empreinte)?;
        let (lots, couverts) = lire_les_resumes(&resumes, |chemin| {
            let mut g = Groupes::new();
            for p in demande.lire(chemin, None)? {
                if !self.filtre.accepte(&p.ligne) {
                    continue;
                }
                let valeurs = self.rendre.iter().flat_map(|nom| {
                    let v = p.ligne.get(nom);
                    v.map_or_else(|| ecrire(&Val::Nul), ecrire)
                });
                let tranche = match self.grain_rendu {
                    0 => 0,
                    grain => p.min.div_euclid(grain),
                };
                verser(&mut g, (valeurs.collect(), tranche), (p.n, p.min, p.max));
            }
            Ok(g)
        });
        let mut total = Groupes::new();
        for g in lots {
            if total.is_empty() {
                total = g;
            } else {
                g.into_iter().for_each(|(k, x)| verser(&mut total, k, x));
            }
        }
        let mut o = Vec::new();
        let mut poser = |x: i64| o.extend(x.to_le_bytes());
        poser(store.instance() as i64);
        poser(couverts.len() as i64);
        for (cle, a) in couverts {
            poser(cle as i64);
            poser(a as i64);
        }
        poser(self.rendre.len() as i64);
        for nom in &self.rendre {
            o.extend(ecrire(&Val::txt(nom)));
        }
        for ((valeurs, _), (n, min, max)) in total {
            for x in [n as i64, min, max] {
                o.extend(x.to_le_bytes());
            }
            o.extend(valeurs);
        }
        anyhow::ensure!(u32::try_from(o.len()).is_ok(), "reponse trop grande");
        let mut out = SIGNATURE.to_vec();
        out.extend(lz4_flex::compress_prepend_size(&o));
        Ok(out)
    }
}

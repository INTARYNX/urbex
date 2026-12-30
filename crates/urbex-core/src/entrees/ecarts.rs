//! Cumulative counters of a database (`delta_columns`): what they gained since the
//! previous reading.
//!
//! A reset never gives a negative gap: the counter is then worth what it counted
//! since. The query must return all its counters every time, otherwise an old
//! counter would pass for new.

use crate::bases::{Classe, Colonne, Rangee};
use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;

/// Added column: seconds between the two readings.
const DUREE: &str = "delta_seconds";

/// Columns that designate a counter, and those that count.
#[derive(Debug, Clone)]
pub(super) struct Reglage {
    pub cles: Vec<String>,
    pub compteurs: Vec<String>,
    /// Index the first reading too, with its whole values.
    pub premiere: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Nombre {
    Entier(i128),
    Reel(f64),
}

impl Nombre {
    fn lire(v: &str) -> Option<Nombre> {
        let entier = v.parse().ok().map(Nombre::Entier);
        entier.or_else(|| {
            let r = v.parse().ok().filter(|r: &f64| r.is_finite());
            r.map(Nombre::Reel)
        })
    }

    fn reel(self) -> f64 {
        match self {
            Nombre::Entier(n) => n as f64,
            Nombre::Reel(r) => r,
        }
    }

    fn moins(self, avant: Nombre) -> Nombre {
        match (self, avant) {
            (Nombre::Entier(a), Nombre::Entier(b)) => Nombre::Entier(a - b),
            _ => Nombre::Reel(self.reel() - avant.reel()),
        }
    }

    fn texte(self) -> String {
        match self {
            Nombre::Entier(n) => n.to_string(),
            Nombre::Reel(r) => r.to_string(),
        }
    }
}

type Compteurs = Vec<Option<Nombre>>;

/// A reading: its time in milliseconds, and its counters by key.
#[derive(Debug)]
pub(super) struct Lecture {
    ms: i64,
    compteurs: HashMap<Vec<Option<String>>, Compteurs>,
}

fn rangs(noms: &[String], colonnes: &[Colonne]) -> Result<Vec<usize>> {
    let rang = |n: &String| {
        let exact = colonnes.iter().position(|c| c.nom == *n);
        exact
            .or_else(|| colonnes.iter().position(|c| c.nom.eq_ignore_ascii_case(n)))
            .ok_or_else(|| anyhow!("the query does not return the column {n}"))
    };
    noms.iter().map(rang).collect()
}

impl Reglage {
    /// Replaces the counters by their gaps and only keeps the rows that moved.
    /// Without a previous reading, nothing: it only serves as a mark, unless
    /// `premiere` asks for it.
    pub fn ecarts(
        &self,
        avant: Option<&Lecture>,
        ms: i64,
        colonnes: &mut Vec<Colonne>,
        lignes: Vec<Rangee>,
    ) -> Result<(Vec<Rangee>, Lecture)> {
        let cles = rangs(&self.cles, colonnes)?;
        let rangs = rangs(&self.compteurs, colonnes)?;
        colonnes.push(Colonne::new(DUREE, Classe::Decimal));
        let mut lecture = Lecture {
            ms,
            compteurs: HashMap::with_capacity(lignes.len()),
        };
        let duree = avant.map(|a| format!("{:.3}", (ms - a.ms).max(0) as f64 / 1000.0));
        let mut out = Vec::new();
        for mut l in lignes {
            let mut lus: Compteurs = Vec::with_capacity(rangs.len());
            for r in &rangs {
                lus.push(match &l[*r] {
                    None => None,
                    Some(v) => Some(
                        Nombre::lire(v)
                            .ok_or_else(|| anyhow!("{} is not a number: {v}", colonnes[*r].nom))?,
                    ),
                });
            }
            let cle: Vec<_> = cles.iter().map(|r| l[*r].clone()).collect();
            if avant.is_some() || self.premiere {
                let connus = avant.and_then(|a| a.compteurs.get(&cle));
                // A single counter going back: all started again from zero.
                let recule = connus.is_some_and(|c| {
                    let paires = c.iter().zip(&lus);
                    paires.into_iter().any(|p| match p {
                        (Some(a), Some(b)) => b.reel() < a.reel(),
                        _ => false,
                    })
                });
                let mut bouge = false;
                for (i, r) in rangs.iter().enumerate() {
                    let base = connus.filter(|_| !recule).and_then(|c| c[i]);
                    let ecart = lus[i].map(|n| base.map_or(n, |b| n.moins(b)));
                    bouge |= ecart.is_some_and(|e| e.reel() != 0.0);
                    l[*r] = ecart.map(Nombre::texte);
                }
                if bouge {
                    l.push(duree.clone());
                    out.push(l);
                }
            }
            if lecture.compteurs.insert(cle, lus).is_some() {
                bail!("two rows have the same delta_key");
            }
        }
        Ok((out, lecture))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jouer(avant: Option<&Lecture>, ms: i64, l: &[(&str, &str)]) -> (Vec<String>, Lecture) {
        let r = Reglage {
            cles: vec!["nom".into()],
            compteurs: vec!["N".into()],
            premiere: false,
        };
        let mut c = vec![
            Colonne::new("nom", Classe::Texte),
            Colonne::new("n", Classe::Entier),
        ];
        let l = l.iter().map(|(a, b)| {
            let n = Some(b.to_string()).filter(|b| !b.is_empty());
            vec![Some(a.to_string()), n]
        });
        let (l, lecture) = r.ecarts(avant, ms, &mut c, l.collect()).unwrap();
        assert_eq!(c[2].nom, DUREE);
        let dire = |l: &Rangee| {
            let l = l.iter().map(|v| v.as_deref().unwrap_or("-"));
            l.collect::<Vec<_>>().join(" ")
        };
        (l.iter().map(dire).collect(), lecture)
    }

    #[test]
    fn un_compteur_cumule_devient_son_ecart() {
        let grand = "9007199254740993";
        let (l, a) = jouer(
            None,
            0,
            &[("a", "10"), ("b", "5"), ("g", grand), ("r", "1.5")],
        );
        assert!(l.is_empty());
        let lues = [
            ("a", "12"),
            // Unchanged: no event.
            ("b", "5"),
            // Beyond what a float keeps exactly.
            ("g", "9007199254740994"),
            ("r", "2.25"),
            ("neuf", "7"),
            ("vide", ""),
        ];
        let (l, b) = jouer(Some(&a), 1003, &lues);
        assert_eq!(
            l,
            ["a 2 1.003", "g 1 1.003", "r 0.75 1.003", "neuf 7 1.003"]
        );
        // Reset, then counted up to 3.
        let (l, _) = jouer(Some(&b), 2003, &[("a", "3")]);
        assert_eq!(l, ["a 3 1.000"]);
    }

    #[test]
    fn la_premiere_lecture_se_garde_a_la_demande() {
        let r = Reglage {
            cles: vec!["k".into()],
            compteurs: vec!["vu".into()],
            premiere: true,
        };
        let c = || {
            vec![
                Colonne::new("k", Classe::Texte),
                Colonne::new("vu", Classe::Entier),
            ]
        };
        let l = |k: &str| vec![Some(k.to_string()), Some("1".to_string())];
        let (vus, a) = r.ecarts(None, 0, &mut c(), vec![l("x")]).unwrap();
        // Without a previous reading, no duration.
        assert_eq!(vus, [[l("x"), vec![None]].concat()]);
        // A constant as counter: each key only passes once.
        let (vus, _) = r
            .ecarts(Some(&a), 1000, &mut c(), vec![l("x"), l("y")])
            .unwrap();
        assert_eq!(vus.len(), 1);
        assert_eq!(vus[0][0].as_deref(), Some("y"));
    }

    #[test]
    fn deux_lignes_de_meme_cle_sont_refusees() {
        let r = Reglage {
            cles: vec!["k".into()],
            compteurs: vec!["n".into()],
            premiere: false,
        };
        let c = || {
            vec![
                Colonne::new("k", Classe::Texte),
                Colonne::new("n", Classe::Entier),
            ]
        };
        let l = |n: &str| vec![Some("x".to_string()), Some(n.to_string())];
        let e = |l| r.ecarts(None, 0, &mut c(), l).unwrap_err().to_string();
        assert!(e(vec![l("1"), l("2")]).contains("same delta_key"));
        assert!(e(vec![l("abc")]).contains("not a number"));
    }
}

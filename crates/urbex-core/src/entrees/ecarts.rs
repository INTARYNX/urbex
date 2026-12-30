//! Compteurs cumules d'une base (`delta_columns`) : ce qu'ils ont gagne depuis
//! la lecture d'avant.
//!
//! Une remise a zero ne donne jamais d'ecart negatif : le compteur vaut alors
//! ce qu'il a compte depuis. La requete doit rendre tous ses compteurs a chaque
//! fois, sinon un compteur ancien passerait pour nouveau.

use crate::bases::{Classe, Colonne, Rangee};
use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;

/// Colonne ajoutee : secondes entre les deux lectures.
const DUREE: &str = "delta_seconds";

/// Colonnes qui designent un compteur, et celles qui comptent.
#[derive(Debug, Clone)]
pub(super) struct Reglage {
    pub cles: Vec<String>,
    pub compteurs: Vec<String>,
    /// Indexer aussi la premiere lecture, avec ses valeurs entieres.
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

/// Une lecture : son heure en millisecondes, et ses compteurs par cle.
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
    /// Remplace les compteurs par leurs ecarts et ne garde que les lignes qui
    /// ont bouge. Sans lecture d'avant, rien : elle ne sert que de repere, sauf
    /// si `premiere` la demande.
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
                // Un seul compteur qui recule : tous sont repartis de zero.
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
            // Inchange : pas d'evenement.
            ("b", "5"),
            // Au-dela de ce qu'un flottant garde exactement.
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
        // Remis a zero, puis compte jusqu'a 3.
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
        // Sans lecture d'avant, pas de duree.
        assert_eq!(vus, [[l("x"), vec![None]].concat()]);
        // Une constante pour compteur : chaque cle ne passe qu'une fois.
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

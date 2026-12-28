//! `cluster` : regroupe les evenements dont un champ se ressemble.

use super::commandes::poser;
use super::geo::{booleen, option};
use super::valeur::{Nb, Val};
use super::{nu, Options, Tab};
use anyhow::{bail, Result};
use std::collections::HashMap;

/// Ce que l'on compare d'un texte a l'autre.
#[derive(Clone, Copy, PartialEq)]
enum Mesure {
    /// Mots, chacun a sa place.
    Liste,
    /// Mots, quel que soit leur ordre.
    Ensemble,
    /// Suites de trois octets.
    Trigrammes,
}

/// Un groupe est represente par son premier evenement.
struct Groupe {
    ligne: usize,
    termes: Vec<usize>,
    total: usize,
}

impl Mesure {
    /// Termes d'un texte. Un mot qui commence par un chiffre ne compte pas.
    fn termes<'a>(self, s: &'a [u8], separateurs: Option<&[u8]>) -> Vec<&'a [u8]> {
        if self == Mesure::Trigrammes {
            return s.windows(3).collect();
        }
        let separe = |c: &u8| match separateurs {
            Some(l) => l.contains(c),
            None => !(c.is_ascii_alphanumeric() || *c == b'_'),
        };
        s.split(separe)
            .filter(|m| m.first().is_some_and(|c| !c.is_ascii_digit()))
            .collect()
    }

    /// Termes communs. Hors `Liste`, les termes sont tries.
    fn communs(self, a: &[usize], b: &[usize]) -> usize {
        if self == Mesure::Liste {
            return a.iter().zip(b).filter(|(x, y)| x == y).count();
        }
        let (mut i, mut j, mut n) = (0, 0, 0);
        while i < a.len() && j < b.len() {
            n += usize::from(a[i] == b[j]);
            let (x, y) = (a[i], b[j]);
            i += usize::from(x <= y);
            j += usize::from(y <= x);
        }
        n
    }
}

pub(super) fn commande(args: &str, mut tab: Tab) -> Result<Tab> {
    let o = Options::lire(
        args,
        &[
            "t",
            "field",
            "labelfield",
            "countfield",
            "labelonly",
            "showcount",
            "match",
            "delims",
        ],
    );
    if let Some(x) = o.reste.first() {
        bail!("Invalid argument: '{}'", nu(x));
    }
    let seuil = option(&o, "t", "numerical", |v| Nb::lire(v).map(|n| n.v))?.unwrap_or(0.8);
    if seuil <= 0.0 || seuil >= 1.0 {
        bail!("The threshold must be > 0.0 and < 1.0.");
    }
    let mesure = match o.ou("match", "termlist").to_lowercase().as_str() {
        "termlist" => Mesure::Liste,
        "termset" => Mesure::Ensemble,
        "ngramset" => Mesure::Trigrammes,
        _ => bail!(
            "The 'match' type is unknown. Valid values are 'termlist', 'termset', and 'ngramset'."
        ),
    };
    let tous = booleen(&o, "labelonly", false)?;
    let compter = booleen(&o, "showcount", false)?;
    let champ = o.ou("field", "_raw");
    let separateurs = o.texte("delims").filter(|s| !s.is_empty());

    let mut numeros: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut groupes: Vec<Groupe> = Vec::new();
    let mut place: Vec<Option<usize>> = Vec::new();
    for (ligne, l) in tab.lignes.iter().enumerate() {
        let texte = l.get(&champ).map(Val::texte).unwrap_or_default();
        let mut termes = Vec::new();
        for t in mesure.termes(texte.as_bytes(), separateurs.map(str::as_bytes)) {
            let suivant = numeros.len();
            termes.push(*numeros.entry(t.to_vec()).or_insert(suivant));
        }
        // Un evenement sans terme n'entre dans aucun groupe.
        if termes.is_empty() {
            place.push(None);
            continue;
        }
        if mesure != Mesure::Liste {
            termes.sort_unstable();
        }
        // Le groupe le plus proche ; a egalite, le dernier cree.
        let mut meilleur = (seuil, None);
        for (i, g) in groupes.iter().enumerate() {
            let (n, m) = (g.termes.len(), termes.len());
            let norme = ((n * m) as f64).sqrt();
            if n.min(m) as f64 / norme < meilleur.0 {
                continue;
            }
            let s = mesure.communs(&g.termes, &termes) as f64 / norme;
            if s >= meilleur.0 {
                meilleur = (s, Some(i));
            }
        }
        let i = meilleur.1.unwrap_or_else(|| {
            let total = 0;
            groupes.push(Groupe {
                ligne,
                termes,
                total,
            });
            groupes.len() - 1
        });
        groupes[i].total += 1;
        place.push(Some(i));
    }

    let (label, compte) = (
        o.ou("labelfield", "cluster_label"),
        o.ou("countfield", "cluster_count"),
    );
    if groupes.is_empty() {
        let mut cols = tab.colonnes();
        if !tous || !cols.contains(&champ) {
            return Ok(Tab::default());
        }
        // Splunk montre quand meme la colonne, vide.
        if !cols.contains(&label) {
            cols.push(label);
        }
        if tab.cols.is_empty() {
            cols.sort();
        }
        tab.cols = cols;
        return Ok(tab);
    }
    let lignes = std::mem::take(&mut tab.lignes);
    for (n, (mut l, i)) in lignes.into_iter().zip(place).enumerate() {
        if let Some(i) = i {
            let g = &groupes[i];
            if !tous && g.ligne != n {
                continue;
            }
            poser(&mut l, label.clone(), Val::nb((i + 1) as f64));
            if compter {
                poser(&mut l, compte.clone(), Val::nb(g.total as f64));
            }
        } else if !tous {
            continue;
        }
        tab.lignes.push(l);
    }
    Ok(tab)
}

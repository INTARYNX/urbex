//! Regroupements que l'index sait faire seul : des comptes par metadonnee et
//! par tranche de temps. Tout autre calcul lit les evenements.

use super::agregats::{Accu, Agregat, Arg, Plan, Reduit, Resume, F};
use super::enrichir::produits;
use super::flux::{reduire_avec, Connu, Lecture, Prepare};
use super::graphes::Intervalle;
use super::recherche::{self, Recherche, R};
use super::temps::Unite;
use super::valeur::{Ligne, Val};
use super::{Moteur, Tab};
use crate::backend::{Compte, DemandeDeComptes, SearchRequest};
use anyhow::Result;
use std::sync::atomic::Ordering;

const COLONNES: [&str; 3] = ["host", "source", "sourcetype"];

/// Metadonnees dont tous les evenements d'un groupe partagent la valeur.
fn constante(champ: &str) -> bool {
    champ == "index" || COLONNES.contains(&champ)
}

/// Vrai si le resultat ne depend que du nombre d'evenements et de leurs dates
/// extremes, dans un groupe ou les metadonnees sont constantes.
fn calculable(a: &Agregat) -> bool {
    match (&a.f, &a.arg) {
        (F::Count, Arg::Rien) => true,
        (F::Count | F::Dc | F::Values, Arg::Champ(c)) => constante(c),
        (F::Min | F::Max | F::Range, Arg::Champ(c)) => c == "_time",
        _ => false,
    }
}

/// Largeur, en millisecondes, de tranches dont aucune n'est a cheval sur deux
/// intervalles ; `ajuster` arrondit d'abord les dates a la seconde.
fn tranche(i: &Intervalle) -> i64 {
    let Intervalle::Temps(p) = i else {
        return 1000;
    };
    match p.unite {
        Unite::Fixe(u) if (u * p.n).fract() == 0.0 && u * p.n < 1e9 => (u * p.n) as i64 * 1000,
        Unite::Fixe(_) => 1000,
        Unite::Semaine | Unite::Mois(_) => 86_400_000,
    }
}

fn ligne(c: &Compte, t: i64) -> Ligne {
    Ligne::from([
        ("_time".to_string(), Val::nb(t as f64 / 1000.0)),
        ("host".into(), Val::txt(&c.host)),
        ("index".into(), Val::txt(&c.index)),
        ("source".into(), Val::txt(&c.source)),
        ("sourcetype".into(), Val::txt(&c.sourcetype)),
    ])
}

/// Resultat du plan sur tous les evenements d'un groupe ; `None` s'ils ne
/// tombent pas tous dans la meme case.
fn reduire_un_compte(plan: &Plan, c: &Compte, ajuster: impl Fn(&mut Vec<Ligne>)) -> Option<Reduit> {
    // Le premier et le dernier evenement encadrent tous les autres.
    let mut extremes = vec![ligne(c, c.min), ligne(c, c.max)];
    ajuster(&mut extremes);
    let mut r = plan.reduire(&extremes);
    if r.groupes.len() > 1 {
        return None;
    }
    r.lignes = c.n as usize;
    for accus in r.groupes.values_mut() {
        for (a, accu) in plan.aggs.iter().zip(accus) {
            if a.f == F::Count && !accu.vide() {
                let resume = Resume {
                    n: c.n,
                    ..Default::default()
                };
                *accu = Accu::resume(F::Count, resume);
            }
        }
    }
    Some(r)
}

impl Moteur<'_> {
    /// Comme `reduire_la_lecture`, mais demande des comptes a l'index quand ils
    /// donnent exactement le meme resultat.
    pub(super) fn reduire_les_comptes<'a>(
        &self,
        r: &Recherche,
        lecture: Lecture,
        preparer: impl Fn(&Connu) -> Result<(Prepare<'a>, Option<Intervalle>)>,
        ajuster: impl Fn(&mut Vec<Ligne>, Option<&Intervalle>) + Sync,
    ) -> Result<Tab> {
        let mut lus = 0;
        let mut impossible = false;
        if let Some(filtree) = self.recherche_de_comptes(r, lecture) {
            let rendu = reduire_avec(&preparer, |plan, i| {
                match self.compter(&filtree, plan, i, &ajuster)? {
                    Some(total) => {
                        lus = total.lignes;
                        Ok(total)
                    }
                    None => {
                        impossible = true;
                        anyhow::bail!("comptes indisponibles")
                    }
                }
            });
            if !impossible {
                self.bilan.lus.fetch_add(lus, Ordering::Relaxed);
                return rendu;
            }
        }
        self.reduire_la_lecture(r, lecture, preparer, ajuster)
    }

    /// La recherche et le filtre du role, s'ils ne portent que sur des
    /// metadonnees que rien ne change a la recherche.
    fn recherche_de_comptes(&self, r: &Recherche, lecture: Lecture) -> Option<Recherche> {
        if let Some(c) = self.backend.context() {
            // Une regle de props.conf qui produit un champ `host`, ou un champ
            // dont le nom n'est pas connu, impose de lire les evenements.
            let p = produits(&c.connaissances);
            let change = p.par_champ.keys().any(|c| constante(c) || c == "_time");
            if change || !p.partout.is_empty() {
                return None;
            }
        }
        let mut filtree = r.clone();
        if let Some(f) = self.backend.filtre().filter(|_| !lecture.sans_filtre) {
            // Un filtre refuse l'est par la lecture normale.
            let f = recherche::analyser(&f).ok()?;
            if f.earliest.is_some() || f.latest.is_some() {
                return None;
            }
            filtree.r = R::Et(vec![filtree.r, f.r]);
        }
        filtree.r.champs_lus(&constante).then_some(filtree)
    }

    fn compter(
        &self,
        r: &Recherche,
        plan: &Plan,
        i: Option<&Intervalle>,
        ajuster: &impl Fn(&mut Vec<Ligne>, Option<&Intervalle>),
    ) -> Result<Option<Reduit>> {
        let connu = |c: &str| constante(c) || c == "_time";
        if !plan.champs_lus(connu) || !plan.aggs.iter().all(calculable) {
            return Ok(None);
        }
        // En millisecondes, comme les dates : une borne plus fine se verifie
        // sur chaque evenement.
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let bornes = [self.periode.earliest, self.periode.latest];
        let exacte = |t: &f64| ms(*t) as f64 / 1000.0 == *t;
        if !bornes.iter().flatten().all(exacte) {
            return Ok(None);
        }
        let lit =
            |champ: &str| !r.r.champs_lus(&|c| c != champ) || !plan.champs_lus(|c| c != champ);
        let demande = DemandeDeComptes {
            recherche: SearchRequest {
                indexes: r.r.valeurs_imposees("index").unwrap_or_default(),
                earliest: self.periode.earliest.map(ms),
                latest: self.periode.latest.map(|t| ms(t) - 1),
                ..Default::default()
            },
            par: COLONNES
                .iter()
                .filter(|c| lit(c))
                .map(|c| c.to_string())
                .collect(),
            tranche: i.map(tranche),
            dates: lit("_time"),
        };
        let Some(comptes) = self.backend.compter(&demande)? else {
            return Ok(None);
        };
        let mut total = Reduit::default();
        for c in &comptes {
            // Les bornes sont deja appliquees ; restent les metadonnees.
            if !r.r.accepte(&ligne(c, c.min)) {
                continue;
            }
            let Some(x) = reduire_un_compte(plan, c, |l| ajuster(l, i)) else {
                return Ok(None);
            };
            total.fusionner(x);
        }
        Ok(Some(total))
    }
}

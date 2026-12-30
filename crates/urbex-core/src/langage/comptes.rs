//! Groupings the index can do alone: counts by metadata and by time slice. Every
//! other computation reads the events.

use super::agregats::{Accu, Agregat, Arg, Plan, Reduit, Resume, F};
use super::enrichir::Prets;
use super::flux::{reduire_avec, Connu, Lecture, Prepare};
use super::graphes::Intervalle;
use super::metriques::TRANCHE;
use super::recherche::Recherche;
use super::temps::{Pas, Unite};
use super::utiles::{de_l_index, Noms};
use super::valeur::{Ligne, Val};
use super::{Moteur, Tab};
use crate::backend::{Compte, DemandeDeComptes, SearchRequest};
use crate::time::fuseau_courant;
use anyhow::{anyhow, Result};
use std::sync::atomic::Ordering;

const COLONNES: [&str; 3] = ["host", "source", "sourcetype"];

/// What brings the dates of rows down to the second, or coarser.
type Arrondi<'a> = Option<&'a dyn Fn(&mut Vec<Ligne>)>;

/// Metadata of which all the events of a group share the value.
fn constante(champ: &str) -> bool {
    champ == "index" || COLONNES.contains(&champ)
}

/// True if the result only depends on the number of events and their extreme dates,
/// in a group where metadata are constant. An unrounded date is displayed with the
/// decimals of all the events: `secondes`.
fn calculable(a: &Agregat, secondes: bool) -> bool {
    match (&a.f, &a.arg) {
        (F::Count, Arg::Rien) => true,
        (F::Count | F::Dc | F::Values, Arg::Champ(c)) => constante(c),
        (F::Min | F::Max | F::Range, Arg::Champ(c)) => secondes && c == "_time",
        _ => false,
    }
}

/// Width, in milliseconds, of slices none of which straddles two intervals;
/// `ajuster` first rounds dates to the second.
pub(super) fn tranche(p: &Pas) -> i64 {
    match p.unite {
        Unite::Fixe(u) if (u * p.n).fract() == 0.0 && u * p.n < 1e9 => (u * p.n) as i64 * 1000,
        Unite::Fixe(_) => 1000,
        Unite::Jour | Unite::Semaine | Unite::Mois(_) => fuseau_courant().grain(),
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

/// Result of the plan on all the events of a group; `None` if they do not all fall
/// into the same cell.
fn reduire_un_compte(plan: &Plan, c: &Compte, arrondir: Arrondi) -> Option<Reduit> {
    // The first and the last event frame all the others.
    let mut extremes = vec![ligne(c, c.min), ligne(c, c.max)];
    if let Some(f) = arrondir {
        f(&mut extremes);
    }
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
    /// Like `reduire_la_lecture`, but asks the index for counts when they give exactly
    /// the same result.
    pub(super) fn reduire_les_comptes<'a>(
        &self,
        r: &Recherche,
        lecture: Lecture,
        preparer: impl Fn(&Connu) -> Result<(Prepare<'a>, Option<Intervalle>)>,
        ajuster: impl Fn(&mut Vec<Ligne>, Option<&Intervalle>) + Sync,
    ) -> Result<Tab> {
        let mut lus = 0;
        let mut impossible = false;
        let rendu = reduire_avec(&preparer, |plan, i| {
            let comptes = self.compter(r, lecture, plan, i, Some(&|l| ajuster(l, i)))?;
            impossible = comptes.is_none();
            let total = comptes.ok_or_else(|| anyhow!("comptes indisponibles"))?;
            lus = total.lignes;
            Ok(total)
        });
        if impossible {
            return self.reduire_la_lecture(r, lecture, preparer, ajuster);
        }
        self.bilan.lus.fetch_add(lus, Ordering::Relaxed);
        rendu
    }

    /// The plan computes on counts from the index; `None` if the events have to be
    /// read. `arrondir` brings dates down to the second, or coarser.
    pub(super) fn compter(
        &self,
        r: &Recherche,
        lecture: Lecture,
        plan: &Plan,
        i: Option<&Intervalle>,
        arrondir: Arrondi,
    ) -> Result<Option<Reduit>> {
        // The counts of the store ignore federated tables.
        if super::bases::est_federee(&r.r) {
            return Ok(None);
        }
        // A refused filter is refused by the normal reading.
        let filtree;
        let r = if lecture.sans_filtre {
            r
        } else {
            let Ok(f) = self.avec_filtre(r) else {
                return Ok(None);
            };
            filtree = f;
            &filtree
        };
        // A condition is only judged on what a whole group shares.
        let mut lus = Noms::new();
        r.r.lus(&mut lus);
        if !lus.iter().all(|c| constante(c))
            || !plan.lus(&mut lus)
            || !plan.aggs.iter().all(|a| calculable(a, arrondir.is_some()))
        {
            return Ok(None);
        }
        if lus.remove(TRANCHE) {
            lus.insert("_time".into());
        }
        let pas = match (i, plan.pas()) {
            (Some(Intervalle::Temps(p)), _) | (None, Some(p)) => Some(p),
            // Almost every event would have its own group.
            (None, None) if plan.groupe_par("_time") => return Ok(None),
            _ => None,
        };
        // In milliseconds, like dates: a finer bound is checked on each event.
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let bornes = [self.periode.earliest, self.periode.latest];
        let exacte = |t: &f64| ms(*t) as f64 / 1000.0 == *t;
        if !lus.iter().all(|c| de_l_index(c)) || !bornes.iter().flatten().all(exacte) {
            return Ok(None);
        }
        // A rule may change a metadata field: its work is then judged on each origin.
        let contexte = self.backend.context().map(|c| c.connaissances());
        let prets = contexte
            .as_ref()
            .map(|c| Prets::new(c, Some(lus.clone())))
            .filter(|p| !p.origines_intactes());
        let par = COLONNES
            .iter()
            .filter(|c| prets.is_some() || lus.contains(**c));
        let demande = DemandeDeComptes {
            recherche: SearchRequest {
                indexes: r.r.valeurs_imposees("index").unwrap_or_default(),
                earliest: self.periode.earliest.map(ms),
                latest: self.periode.latest.map(|t| ms(t) - 1),
                genre: lecture.genre,
                ..Default::default()
            },
            par: par.map(|c| c.to_string()).collect(),
            tranche: pas.map(tranche),
            dates: lus.contains("_time"),
        };
        let Some(comptes) = self.backend.compter(&demande)? else {
            return Ok(None);
        };
        let mut total = Reduit::default();
        for c in &comptes {
            let change = |p: &Prets| !p.intacte(&c.sourcetype, &c.host, &c.source);
            if prets.as_ref().is_some_and(change) {
                return Ok(None);
            }
            // The bounds are already applied; the metadata remain.
            if !r.r.accepte(&ligne(c, c.min)) {
                continue;
            }
            let Some(x) = reduire_un_compte(plan, c, arrondir) else {
                return Ok(None);
            };
            total.fusionner(x);
        }
        Ok(Some(total))
    }
}

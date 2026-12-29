//! Regroupements que l'index sait faire seul : des comptes par metadonnee et
//! par tranche de temps. Tout autre calcul lit les evenements.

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

/// Ce qui ramene les dates des lignes a la seconde, ou plus large.
type Arrondi<'a> = Option<&'a dyn Fn(&mut Vec<Ligne>)>;

/// Metadonnees dont tous les evenements d'un groupe partagent la valeur.
fn constante(champ: &str) -> bool {
    champ == "index" || COLONNES.contains(&champ)
}

/// Vrai si le resultat ne depend que du nombre d'evenements et de leurs dates
/// extremes, dans un groupe ou les metadonnees sont constantes. Une date non
/// arrondie s'affiche avec les decimales de tous les evenements : `secondes`.
fn calculable(a: &Agregat, secondes: bool) -> bool {
    match (&a.f, &a.arg) {
        (F::Count, Arg::Rien) => true,
        (F::Count | F::Dc | F::Values, Arg::Champ(c)) => constante(c),
        (F::Min | F::Max | F::Range, Arg::Champ(c)) => secondes && c == "_time",
        _ => false,
    }
}

/// Largeur, en millisecondes, de tranches dont aucune n'est a cheval sur deux
/// intervalles ; `ajuster` arrondit d'abord les dates a la seconde.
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

/// Resultat du plan sur tous les evenements d'un groupe ; `None` s'ils ne
/// tombent pas tous dans la meme case.
fn reduire_un_compte(plan: &Plan, c: &Compte, arrondir: Arrondi) -> Option<Reduit> {
    // Le premier et le dernier evenement encadrent tous les autres.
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

    /// Le plan calcule sur des comptes de l'index ; `None` s'il faut lire les
    /// evenements. `arrondir` ramene les dates a la seconde, ou plus large.
    pub(super) fn compter(
        &self,
        r: &Recherche,
        lecture: Lecture,
        plan: &Plan,
        i: Option<&Intervalle>,
        arrondir: Arrondi,
    ) -> Result<Option<Reduit>> {
        // Les comptes du magasin ignorent les tables federees.
        if super::bases::est_federee(&r.r) {
            return Ok(None);
        }
        // Un filtre refuse l'est par la lecture normale.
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
        // Une condition ne se juge que sur ce que tout un groupe partage.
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
            // Presque chaque evenement aurait son groupe.
            (None, None) if plan.groupe_par("_time") => return Ok(None),
            _ => None,
        };
        // En millisecondes, comme les dates : une borne plus fine se verifie
        // sur chaque evenement.
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let bornes = [self.periode.earliest, self.periode.latest];
        let exacte = |t: &f64| ms(*t) as f64 / 1000.0 == *t;
        if !lus.iter().all(|c| de_l_index(c)) || !bornes.iter().flatten().all(exacte) {
            return Ok(None);
        }
        // Une regle peut changer une metadonnee : son travail se juge alors
        // sur chaque origine.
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
            // Les bornes sont deja appliquees ; restent les metadonnees.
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

//! Champs dont une recherche a besoin. Une commande qui ne garde que certains
//! champs dispense de calculer les autres : extractions, champs calcules,
//! correspondances, eventtypes et tags couteraient sinon a chaque evenement.

use super::agregats::Plan;
use super::commandes::{self, alias};
use super::enrichir::produits_par;
use super::flux::{est_reductible, Connu, Prepare};
use super::metriques::TRANCHE;
use super::recherche::{self, R};
use super::{crochets, expr, mots, nu, Moteur, Options};
use crate::connaissances::{Connaissances, Extraction, Regles};
use std::collections::{BTreeSet, HashSet};

/// Champs que l'index connait sans lire le texte des evenements.
pub(super) const METADONNEES: &[&str] = &["_time", "index", "host", "source", "sourcetype"];

/// Champs que tout evenement porte : une extraction ne les remplace pas.
const PRESENTS: &[&str] = &["_raw", "linecount", "splunk_server"];

pub(super) type Noms = HashSet<String>;

pub(super) fn de_l_index(champ: &str) -> bool {
    METADONNEES.contains(&champ)
}

fn present(champ: &str) -> bool {
    de_l_index(champ) || PRESENTS.contains(&champ)
}

/// Ajoute les champs que lit une commande. Faux si elle peut tous les lire,
/// ou si elle depend des noms presents.
pub(super) fn lus_par(nom: &str, args: &str, lus: &mut Noms) -> bool {
    match nom {
        "search" | "where" | "head" if !crochets(args).is_empty() => false,
        "search" => recherche::analyser(args).is_ok_and(|r| {
            r.r.lus(lus);
            true
        }),
        "where" => expr::analyser(args).is_ok_and(|e| e.lus(lus)),
        "head" => {
            let a = args.trim().trim_start_matches("limit=");
            a.is_empty() || a.parse::<usize>().is_ok()
        }
        "tail" | "reverse" => true,
        "regex" => {
            let champ = match args.split_once('=') {
                Some((c, _)) if !args.starts_with('"') => c.trim_end_matches('!').trim(),
                _ => "_raw",
            };
            lus.insert(champ.into());
            true
        }
        "rex" => {
            let o = Options::lire(args, &["field"]);
            lus.insert(o.texte("field").unwrap_or("_raw").into());
            true
        }
        "extract" | "kv" | "xmlkv" => {
            lus.insert("_raw".into());
            true
        }
        "spath" => {
            let o = Options::lire(args, &["input"]);
            lus.insert(o.texte("input").unwrap_or("_raw").into());
            true
        }
        // Sans `in`, la commande vise tous les champs.
        "replace" if !mots(args).iter().any(|m| m.eq_ignore_ascii_case("in")) => false,
        "fillnull" if Options::lire(args, &["value"]).reste.is_empty() => false,
        "fields" if args.trim_start().starts_with('-') => true,
        "fields" | "table" | "rename" | "convert" | "replace" | "fillnull" | "bin" | "bucket"
        | "discretize" | "rangemap" | "strcat" | "makemv" | "mvexpand" | "lookup" | "sort"
        | "dedup" | "iplocation" => mots(args).iter().all(|m| lire_mot(m, lus)),
        _ => false,
    }
}

/// Ajoute les champs qu'un argument peut nommer : `x`, `-x`, `option=x`,
/// `num(x)`. En ajouter trop est sans effet. Faux si un joker en nomme d'autres.
fn lire_mot(m: &str, lus: &mut Noms) -> bool {
    let mut l = vec![m];
    l.extend(m.split_once('=').map(|(_, v)| v));
    for m in l {
        let m = m.trim_start_matches(['-', '+']);
        let dedans = m
            .split_once('(')
            .map(|(_, r)| r.trim_end_matches(')').trim());
        for x in [Some(m), dedans].into_iter().flatten() {
            lus.insert(nu(x));
        }
    }
    !m.contains('*')
}

/// Champs que lit une suite de commandes dans les evenements.
#[derive(Default)]
struct Suite {
    lus: Noms,
    /// Champs poses par `eval` : les lire ensuite ne demande rien.
    poses: Noms,
}

impl Suite {
    /// Ajoute ce que `f` lit ; rend faux si elle peut tout lire.
    fn ajouter(&mut self, f: impl FnOnce(&mut Noms) -> bool) -> bool {
        let mut l = Noms::new();
        let connus = f(&mut l);
        let poses = &self.poses;
        self.lus
            .extend(l.into_iter().filter(|c| !poses.contains(c)));
        connus
    }

    fn commande(&mut self, nom: &str, args: &str) -> bool {
        if nom != "eval" {
            return self.ajouter(|l| lus_par(nom, args, l));
        }
        if !crochets(args).is_empty() {
            return false;
        }
        let Ok(a) = commandes::affectations(args) else {
            return false;
        };
        a.into_iter().all(|(dest, e)| {
            let connus = !dest.contains('{') && self.ajouter(|l| e.lus(l));
            self.poses.insert(dest);
            connus
        })
    }
}

impl Moteur<'_> {
    /// Champs utiles a une recherche dont la suite rend des lignes ; `None`
    /// s'ils peuvent tous servir.
    pub(super) fn utiles<'c>(
        &self,
        suite: impl IntoIterator<Item = (&'c str, &'c str)>,
    ) -> Option<Noms> {
        let mut s = Suite::default();
        let mut choisis = false;
        for (nom, args) in suite {
            if est_reductible(nom) {
                match self.preparer(nom, args, &Connu::default()) {
                    Ok(Prepare::Pret(plan, _)) if s.ajouter(|l| plan.lus(l)) => return Some(s.lus),
                    _ => break,
                }
            }
            if !s.commande(nom, args) {
                break;
            }
            match nom {
                "table" => return Some(s.lus),
                "fields" if !args.trim_start().starts_with('-') => choisis = true,
                _ => {}
            }
        }
        // `fields` garde le texte de l'evenement.
        choisis.then(|| {
            s.lus.insert("_raw".into());
            s.lus
        })
    }

    /// Les memes, quand la suite est appliquee au fil de la lecture.
    pub(super) fn utiles_au_plan(&self, suite: &[(&str, String)], plan: &Plan) -> Option<Noms> {
        let mut s = Suite::default();
        let connus = suite.iter().all(|(nom, args)| s.commande(nom, args));
        let complet = connus && s.ajouter(|l| plan.lus(l));
        // La tranche se deduit de l'heure, apres la lecture.
        if s.lus.remove(TRANCHE) {
            s.lus.insert("_time".into());
        }
        complet.then_some(s.lus)
    }
}

/// Ce qu'il faut appliquer aux evenements d'une meme origine.
pub(super) struct Travail<'a> {
    /// Champs a garder ; `None` : tous.
    pub champs: Option<Noms>,
    pub extractions: Vec<&'a Extraction>,
    pub automatique: bool,
    pub alias: Vec<&'a (String, String, bool)>,
    pub calculs: Vec<&'a (String, String)>,
    /// Arguments de `lookup`, dans l'ordre ou ils s'appliquent.
    pub lookups: BTreeSet<&'a str>,
}

impl<'a> Travail<'a> {
    /// `regles` : de la moins a la plus prioritaire. `utiles` : ce que lit la
    /// recherche, une fois ajoute ce que lisent tags et eventtypes.
    pub fn new(regles: &[&'a Regles], utiles: Option<&Noms>) -> Travail<'a> {
        let mode = regles.iter().rev().find_map(|r| r.kv_mode.as_deref());
        let mut t = Travail {
            champs: utiles.cloned(),
            extractions: regles.iter().rev().flat_map(|r| &r.extractions).collect(),
            automatique: mode != Some("none"),
            alias: regles.iter().flat_map(|r| &r.alias).collect(),
            calculs: regles.iter().flat_map(|r| &r.calculs).collect(),
            lookups: regles
                .iter()
                .flat_map(|r| &r.lookups)
                .map(String::as_str)
                .collect(),
        };
        t.reduire();
        t
    }

    /// Remonte des champs utiles a ce qui les produit, dans l'ordre inverse
    /// de l'application.
    fn reduire(&mut self) {
        let Some(mut utiles) = self.champs.take() else {
            return;
        };
        let mut lookups = std::mem::take(&mut self.lookups);
        for l in lookups.iter().rev().copied().collect::<Vec<_>>() {
            let m = mots(l);
            let sortie = |x: &String| x.to_uppercase().starts_with("OUTPUT");
            let i = m.iter().position(sortie).unwrap_or(m.len());
            let noms = |l: &[String]| -> Vec<String> {
                let l = alias(l).into_iter();
                l.map(|(c, a)| a.unwrap_or(c)).collect()
            };
            // Sans liste, toutes les colonnes de la table sortent.
            let sorties = m.get(i + 1..).map(noms).unwrap_or_default();
            if sorties.is_empty() || sorties.iter().any(|c| utiles.contains(c)) {
                utiles.extend(noms(m.get(1..i).unwrap_or_default()));
            } else {
                lookups.remove(l);
            }
        }
        self.lookups = lookups;

        self.calculs.retain(|(nom, _)| utiles.contains(nom));
        for (_, e) in &self.calculs {
            if expr::analyser(e).is_ok_and(|e| !e.lus(&mut utiles)) {
                // L'expression peut lire n'importe quel champ.
                return;
            }
        }
        let mut alias = Vec::new();
        for a in self.alias.drain(..).rev() {
            if utiles.contains(&a.1) {
                utiles.insert(a.0.clone());
                alias.push(a);
            }
        }
        alias.reverse();
        self.alias = alias;

        let mut extractions = Vec::new();
        for x in self.extractions.drain(..).rev() {
            let extraits = |c: &String| !present(c) && utiles.contains(c);
            let sert = match produits_par(x) {
                Some(l) => l.iter().any(extraits),
                None => utiles.iter().any(|c| !present(c)),
            };
            if sert {
                utiles.insert(x.source.clone());
                extractions.push(x);
            }
        }
        extractions.reverse();
        self.extractions = extractions;

        self.automatique &= utiles.iter().any(|c| !present(c));
        if self.automatique {
            utiles.insert("_raw".into());
        }
        self.champs = Some(utiles);
    }

    pub fn garde(&self, champ: &str) -> bool {
        self.champs.as_ref().is_none_or(|l| l.contains(champ))
    }

    /// Vrai si les champs utiles sont tels que l'index les donne.
    pub fn rien(&self) -> bool {
        self.sans_texte()
            && self.extractions.is_empty()
            && !self.automatique
            && self.alias.is_empty()
            && self.calculs.is_empty()
            && self.lookups.is_empty()
    }

    /// Vrai si l'index repond sans relire le texte des evenements.
    pub fn sans_texte(&self) -> bool {
        self.champs
            .as_ref()
            .is_some_and(|l| l.iter().all(|c| de_l_index(c)))
    }
}

/// Ajoute aux champs utiles ceux que lisent les tags et les eventtypes.
pub(super) fn avec_etiquettes(c: &Connaissances, eventtypes: &[&R], utiles: &mut Noms) {
    if utiles.iter().any(|c| c == "tag" || c.starts_with("tag::")) {
        utiles.extend(c.tags.0.keys().cloned());
    }
    if utiles.contains("eventtype") {
        eventtypes.iter().for_each(|r| r.lus(utiles));
    }
}

//! Streaming read: events arrive in pages, from the most recent to the oldest, and
//! each page is processed in parallel. The commands that follow the search are
//! applied as it goes as long as they allow it; only their result stays in memory.

use super::agregats::{Plan, Reduit};
use super::bases::{est_federee, faire_foi, Distante, Lieu};
use super::commandes::{self, sur_erreur};
use super::enrichir::{produits, Prets, Produits};
use super::graphes::Intervalle;
use super::recherche::{self, Recherche, R};
use super::utiles::{de_l_index, Noms};
use super::valeur::Ligne;
use super::{crochets, graphes, metriques, mots, Moteur, Options, Tab};
use crate::backend::{Genre, SearchRequest};
use crate::event::Event;
use crate::parallele::sur_les_lots;
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::sync::atomic::Ordering;

/// Size of a page: enough to keep all cores busy, without loading everything. Tests
/// reduce it to go through several.
const PAGE: usize = if cfg!(test) { 7 } else { 200_000 };

/// Events read and processed at once within a page: what a search holds in memory.
const TRANCHE_LUE: usize = if cfg!(test) { 4 } else { 20_000 };

/// Below this, a batch is not worth a thread.
const LOT: usize = if cfg!(test) { 3 } else { 500 };

/// What a first reading learned about the data.
#[derive(Default)]
pub struct Connu {
    /// Extent of the field asked for; `Some(None)` if it has no number.
    pub etendue: Option<Option<(f64, f64)>>,
    pub colonnes: Option<Vec<String>>,
}

type Finir<'a> = Box<dyn FnOnce(Reduit) -> Result<Tab> + 'a>;

/// Command ready to be computed in pieces, or what it first needs to know about the
/// data.
pub enum Prepare<'a> {
    Pret(Plan, Finir<'a>),
    Etendue(String),
    Colonnes,
}

impl<'a> Prepare<'a> {
    pub fn pret(plan: Plan, finir: impl FnOnce(Reduit) -> Result<Tab> + 'a) -> Prepare<'a> {
        Prepare::Pret(plan, Box::new(finir))
    }
}

/// Prepares a command, rereads the data as many times as needed, then builds its
/// result. `passe` computes a plan on all the rows.
pub fn reduire_avec<'a>(
    preparer: impl Fn(&Connu) -> Result<(Prepare<'a>, Option<Intervalle>)>,
    mut passe: impl FnMut(&Plan, Option<&Intervalle>) -> Result<Reduit>,
) -> Result<Tab> {
    let mut connu = Connu::default();
    loop {
        let (p, i) = preparer(&connu)?;
        match p {
            Prepare::Pret(plan, finir) => return finir(passe(&plan, i.as_ref())?),
            Prepare::Etendue(c) => {
                let r = passe(&Plan::releve(Some(c)), i.as_ref())?;
                connu.etendue = Some(r.etendue);
            }
            Prepare::Colonnes => {
                let r = passe(&Plan::releve(None), i.as_ref())?;
                connu.colonnes = Some(r.colonnes.into_iter().collect());
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Lecture {
    /// Ignores the role's filter.
    pub sans_filtre: bool,
    pub genre: Genre,
    /// Size of the first page; the following ones grow.
    pub page: usize,
}

impl Default for Lecture {
    fn default() -> Self {
        Lecture {
            sans_filtre: false,
            genre: Genre::default(),
            page: PAGE,
        }
    }
}

/// How to reduce the rows kept, when the following command allows it.
enum Tri<'a> {
    /// The command, applied to pieces then to the whole, gives the same result as only
    /// once on the whole.
    Commande(&'a str, &'a str),
    /// The first `n` rows are enough.
    Debut(usize),
    /// The last `n`.
    Fin(usize),
    Rien,
}

impl<'a> Tri<'a> {
    fn de(commande: Option<&'a (String, String)>) -> Tri<'a> {
        let Some((nom, args)) = commande else {
            return Tri::Rien;
        };
        let nombre = |s: &str| {
            if s.is_empty() {
                Some(10)
            } else {
                s.parse().ok()
            }
        };
        match nom.as_str() {
            "head" => {
                let a = args.trim().trim_start_matches("limit=");
                nombre(a).map_or(Tri::Rien, Tri::Debut)
            }
            "tail" => nombre(args.trim()).map_or(Tri::Rien, Tri::Fin),
            "dedup" => {
                let o = Options::lire(args, &["keepevents", "consecutive"]);
                let trie = o.reste.iter().any(|m| m.eq_ignore_ascii_case("sortby"));
                if trie || o.bool("keepevents", false) || o.bool("consecutive", false) {
                    Tri::Rien
                } else {
                    Tri::Commande(nom, args)
                }
            }
            "sort" => {
                let o = Options::lire(args, &["limit"]);
                let premier = o.reste.first().and_then(|m| m.parse::<usize>().ok());
                match premier.or(o.nombre("limit", 10_000).ok()) {
                    None | Some(0) => Tri::Rien,
                    Some(_) => Tri::Commande(nom, args),
                }
            }
            _ => Tri::Rien,
        }
    }

    fn appliquer(&self, m: &mut Moteur, tab: &mut Tab) -> Result<()> {
        match *self {
            Tri::Commande(nom, args) => {
                *tab = m.commande(nom, args, std::mem::take(tab), false)?;
            }
            Tri::Debut(n) => tab.lignes.truncate(n),
            Tri::Fin(n) => drop(tab.lignes.drain(..tab.lignes.len().saturating_sub(n))),
            Tri::Rien => {}
        }
        Ok(())
    }
}

/// True if the command processes each row without looking at the others.
fn ligne_a_ligne(nom: &str, args: &str) -> bool {
    match nom {
        "search" | "where" | "eval" | "regex" | "rex" | "spath" | "extract" | "kv" | "xmlkv"
        | "strcat" | "makemv" | "mvexpand" | "rangemap" | "highlight" | "iconify" | "abstract"
        | "lookup" | "tags" | "iplocation" => true,
        // `allfeatures` adds rows once all of them are known.
        "geom" => !args.to_ascii_lowercase().contains("allfeatures"),
        // A wildcard expands according to the fields of all the rows.
        "fields" | "table" | "rename" | "convert" | "replace" => !args.contains('*'),
        "fillnull" => !Options::lire(args, &["value"]).reste.is_empty(),
        "bin" | "bucket" | "discretize" => mots(args).iter().any(|m| m.starts_with("span=")),
        _ => false,
    }
}

impl Moteur<'_> {
    /// Prepares the leading search, and sets the time range it imposes.
    pub(super) fn tete(&mut self, args: &str) -> Result<Recherche> {
        let mut r = recherche::analyser(&self.substituer(args)?)
            .map_err(|e| anyhow::anyhow!("Error in 'search' command: {e}"))?;
        r.r = r.r.avec_index(&self.backend.index_defaut());
        if let Some(c) = self.backend.context() {
            // Another Splunk judges tags with its own.
            if !self.chez_un_splunk(&r.r) {
                r.r = r.r.avec_tags(&c.connaissances().tags);
            }
        }
        // Bounds written in the search take precedence over the time range.
        self.periode.earliest = r.earliest.or(self.periode.earliest);
        self.periode.latest = r.latest.or(self.periode.latest);
        Ok(r)
    }

    /// Runs the leading search and the commands that can follow it as it is read.
    /// Returns the result and the number of commands done.
    pub(super) fn au_fil(&mut self, commandes: &[(String, String)]) -> Result<(Tab, usize)> {
        let r = self.tete(&commandes[0].1)?;
        if self.chez_un_splunk(&r.r) {
            return self.au_loin(&r, commandes);
        }

        let mut suite: Vec<(&str, String)> = Vec::new();
        for (nom, args) in &commandes[1..] {
            if !ligne_a_ligne(nom, args) {
                break;
            }
            let args = match nom.as_str() {
                "search" | "where" | "eval" if !crochets(args).is_empty() => {
                    self.substituer(args).map_err(sur_erreur(nom))?
                }
                _ => args.clone(),
            };
            suite.push((nom, args));
        }
        let faites = 1 + suite.len();
        let appliquer = |m: &mut Moteur, lignes: Vec<Ligne>| -> Result<Tab> {
            let mut tab = Tab::de(Vec::new(), lignes);
            for (nom, args) in &suite {
                tab = m.commande(nom, args, tab, false)?;
            }
            Ok(tab)
        };

        let suivante = commandes.get(faites);
        if let Some((nom, args)) = suivante {
            if est_reductible(nom) {
                let mut lus = 0;
                let tab = reduire_avec(
                    |connu| {
                        Ok((
                            self.preparer(nom, args, connu).map_err(sur_erreur(nom))?,
                            None,
                        ))
                    },
                    |plan, _| {
                        let lecture = Lecture::default();
                        if suite.is_empty() && est_federee(&r.r) {
                            let r = self.avec_filtre(&r)?;
                            let fait = match self.lieu(&r.r)? {
                                Lieu::Table(mut d) => {
                                    let champs = self.utiles_au_plan(&[], plan);
                                    self.calculer_dans_la_table(&mut d, plan, champs)?
                                }
                                Lieu::Documents(d) => {
                                    self.calculer_dans_les_documents(&*d, plan)?
                                }
                                Lieu::Collection(d) => {
                                    self.calculer_dans_les_documents(&*d, plan)?
                                }
                                _ => None,
                            };
                            if let Some(total) = fait {
                                lus = total.lignes;
                                return Ok(total);
                            }
                        } else if suite.is_empty() {
                            if let Some(total) = self.compter(&r, lecture, plan, None, None)? {
                                lus = total.lignes;
                                return Ok(total);
                            }
                        }
                        let utiles = self.utiles_au_plan(&suite, plan);
                        let mut total = Reduit::default();
                        lus = self.parcourir(
                            &r,
                            lecture,
                            utiles,
                            |m, lignes| Ok(plan.reduire(&appliquer(m, lignes)?.lignes)),
                            |x| {
                                total.fusionner(x);
                                Ok(true)
                            },
                        )?;
                        Ok(total)
                    },
                )
                .map_err(sur_erreur(nom))?;
                self.bilan.lus.fetch_add(lus, Ordering::Relaxed);
                return Ok((tab, faites + 1));
            }
        }

        // Rows stay in memory: the following command limits their number if it can, and
        // will make a last pass on the whole.
        let tri = Tri::de(suivante);
        let page = match tri {
            Tri::Debut(n) => n.clamp(100.min(PAGE), PAGE),
            _ => PAGE,
        };
        let lecture = Lecture {
            page,
            ..Default::default()
        };
        let apres = commandes[faites..].iter().map(|(n, a)| (n.as_str(), a));
        let utiles = self.utiles(
            suite
                .iter()
                .map(|(n, a)| (*n, a))
                .chain(apres)
                .map(|(n, a)| (n, a.as_str())),
        );
        let tab = self.garder(&r, lecture, utiles, &tri, appliquer)?;
        Ok((tab, faites))
    }

    /// Rows of a search, within the memory limit.
    pub(super) fn lire(&self, r: &Recherche, lecture: Lecture) -> Result<Vec<Ligne>> {
        let traiter = |_: &mut Moteur, l| Ok(Tab::de(Vec::new(), l));
        Ok(self.garder(r, lecture, None, &Tri::Rien, traiter)?.lignes)
    }

    fn garder(
        &self,
        r: &Recherche,
        lecture: Lecture,
        utiles: Option<Noms>,
        tri: &Tri,
        traiter: impl Fn(&mut Moteur, Vec<Ligne>) -> Result<Tab> + Sync,
    ) -> Result<Tab> {
        let mut total: Option<Tab> = None;
        let mut a_reduire = 0;
        let mut m = Moteur { ..*self };
        let lus = self.parcourir(
            r,
            lecture,
            utiles,
            |m, lignes| {
                let mut tab = traiter(m, lignes)?;
                tri.appliquer(m, &mut tab)?;
                Ok(tab)
            },
            |tab| {
                let Some(t) = &mut total else {
                    total = Some(tab);
                    return Ok(true);
                };
                t.lignes.extend(tab.lignes);
                if matches!(tri, Tri::Debut(n) if t.lignes.len() >= *n) {
                    return Ok(false);
                }
                if t.lignes.len() > a_reduire {
                    tri.appliquer(&mut m, t)?;
                    a_reduire = (2 * t.lignes.len() + 10_000).min(self.limite);
                }
                Ok(t.lignes.len() <= self.limite)
            },
        )?;
        self.bilan.lus.fetch_add(lus, Ordering::Relaxed);
        let mut tab = total.unwrap_or_default();
        if tab.lignes.len() > self.limite {
            tab.lignes.truncate(self.limite);
            self.bilan.tronque.store(true, Ordering::Relaxed);
        }
        Ok(tab)
    }

    /// Prepares a command that is computed in pieces.
    pub(super) fn preparer<'a>(
        &'a self,
        nom: &str,
        args: &str,
        connu: &Connu,
    ) -> Result<Prepare<'a>> {
        match nom {
            "stats" => {
                let (aggs, by) = commandes::arguments_de_stats(args)?;
                self.preparer_stats(aggs, by, connu)
            }
            "chart" => graphes::chart(args, connu, self.periode.bornes()),
            "timechart" => self.timechart(args, connu),
            "geostats" => self.geostats(args, connu),
            "top" | "rare" => commandes::frequences(nom, args),
            _ => bail!("Unknown search command '{nom}'."),
        }
    }

    /// The same command, on rows already in memory.
    pub(super) fn reduire(&self, nom: &str, args: &str, tab: &Tab) -> Result<Tab> {
        reduire_avec(
            |connu| Ok((self.preparer(nom, args, connu)?, None)),
            |plan, _| {
                let mut r = plan.reduire(&tab.lignes);
                if plan.colonnes {
                    r.colonnes.extend(tab.cols.iter().cloned());
                }
                Ok(r)
            },
        )
    }

    /// Computes a grouping over a whole search. `ajuster` touches up the rows before
    /// the computation, and only reads their metadata.
    pub(super) fn reduire_la_lecture<'a>(
        &self,
        r: &Recherche,
        lecture: Lecture,
        preparer: impl Fn(&Connu) -> Result<(Prepare<'a>, Option<Intervalle>)>,
        ajuster: impl Fn(&mut Vec<Ligne>, Option<&Intervalle>) + Sync,
    ) -> Result<Tab> {
        let mut lus = 0;
        let tab = reduire_avec(preparer, |plan, i| {
            let mut total = Reduit::default();
            lus = self.parcourir(
                r,
                lecture,
                self.utiles_au_plan(&[], plan),
                |_, mut lignes| {
                    ajuster(&mut lignes, i);
                    Ok(plan.reduire(&lignes))
                },
                |x| {
                    total.fusionner(x);
                    Ok(true)
                },
            )?;
            Ok(total)
        })?;
        self.bilan.lus.fetch_add(lus, Ordering::Relaxed);
        Ok(tab)
    }

    fn produits(&self) -> Produits {
        let c = self.backend.context();
        c.map_or_else(Default::default, |c| produits(&c.connaissances()))
    }

    /// Adds to the search the filter of the account's roles.
    pub(super) fn avec_filtre(&self, r: &Recherche) -> Result<Recherche> {
        let Some(filtre) = self.backend.filtre() else {
            return Ok(r.clone());
        };
        let f = recherche::analyser(&filtre)
            .map_err(|e| anyhow::anyhow!("Error in 'search' command: srchFilter: {e}"))?;
        if f.earliest.is_some() || f.latest.is_some() {
            bail!("Error in 'search' command: srchFilter cannot contain time operators.");
        }
        let f = match self.backend.context() {
            Some(c) => f.r.avec_tags(&c.connaissances().tags),
            None => f.r,
        };
        Ok(Recherche {
            r: R::Et(vec![r.r.clone(), f]),
            ..*r
        })
    }

    /// Reads a search page by page. `traiter` receives the accepted rows of a batch, in
    /// parallel; `recevoir` its results, in order, and returns false to stop there.
    /// Returns the number of accepted events.
    pub(super) fn parcourir<T: Send>(
        &self,
        r: &Recherche,
        lecture: Lecture,
        utiles: Option<Noms>,
        traiter: impl Fn(&mut Moteur, Vec<Ligne>) -> Result<T> + Sync,
        mut recevoir: impl FnMut(T) -> Result<bool>,
    ) -> Result<usize> {
        let r = if lecture.sans_filtre {
            r.clone()
        } else {
            self.avec_filtre(r)?
        };
        // A metric point is neither enriched, nor read by its metadata alone.
        let mesures = lecture.genre == Genre::Metriques;
        let utiles = utiles.filter(|_| !mesures).map(|mut l| {
            r.r.lus(&mut l);
            l
        });
        let leger = utiles
            .as_ref()
            .is_some_and(|l| l.iter().all(|c| de_l_index(c)));
        let contexte = self.backend.context();
        let c = contexte.map_or_else(Default::default, |c| c.connaissances());
        let prets = Prets::new(&c, utiles);
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let mut req = SearchRequest {
            indexes: r.r.valeurs_imposees("index").unwrap_or_default(),
            earliest: self.periode.earliest.map(ms),
            latest: self.periode.latest.map(|t| ms(t) - 1),
            limit: lecture.page,
            leger,
            genre: lecture.genre,
            part: self.part.clone(),
            ..Default::default()
        };
        let produits = self.produits();
        // A metric point has no text: only the index and the time bound it.
        let indexables = if mesures { &R::Tout } else { &r.r };
        req.mots = indexables.mots(&|c| {
            const AJOUTES: &[&str] = &["linecount", "splunk_server", "eventtype", "tag"];
            let ajoute = de_l_index(c)
                || AJOUTES.contains(&c)
                || c.starts_with('_')
                || c.starts_with("tag::");
            // Where a rule produces this field, its value may not be a word of the text: these
            // events are all read.
            let ici = produits.par_champ.get(c).into_iter().flatten();
            (!ajoute).then(|| produits.partout.iter().chain(ici).cloned().collect())
        });
        for champ in ["host", "source", "sourcetype"] {
            if let Some(v) = r.r.valeurs_imposees(champ) {
                req.metadata_any.push((champ.to_string(), v));
            }
        }
        let mut distant: Option<Box<dyn Distante>> = None;
        match self.lieu(&r.r)? {
            Lieu::Local => {}
            Lieu::Rien => return Ok(0),
            Lieu::Table(d) => distant = Some(d),
            Lieu::Documents(d) => distant = Some(d),
            Lieu::Collection(d) => distant = Some(d),
            Lieu::Splunk(_) if mesures => return Ok(0),
            Lieu::Splunk(s) => {
                let lignes = self.lire_ailleurs(&s, &r.r, prets.utiles())?;
                let mut lus = 0;
                for lot in sur_les_lots(&lignes, LOT, |lot| -> Result<(usize, T)> {
                    Ok((lot.len(), traiter(&mut Moteur { ..*self }, lot.to_vec())?))
                }) {
                    let (n, x) = lot?;
                    lus += n;
                    if !recevoir(x)? {
                        break;
                    }
                }
                return Ok(lus);
            }
        }
        let mut lus = 0;
        loop {
            // The number of events of the page and the date of its oldest one.
            let (mut recus, mut plus_ancien) = (0, None);
            let mut arret = false;
            // Processes a slice of the page; false once enough was received.
            let mut tranche =
                |events: Vec<Event>, table: Option<(&HashSet<String>, bool)>| -> Result<bool> {
                    recus += events.len();
                    plus_ancien = events.last().map(|e| e.time).or(plus_ancien);
                    let lots = sur_les_lots(&events, LOT, |lot| -> Result<(usize, T)> {
                        let mut m = Moteur { ..*self };
                        let mut lignes = if mesures {
                            lot.iter().flat_map(metriques::points).collect()
                        } else {
                            m.enrichir(&prets, lot)?
                        };
                        if let Some((colonnes, datee)) = table {
                            for (l, e) in lignes.iter_mut().zip(lot) {
                                faire_foi(colonnes, e, l);
                                if !datee {
                                    l.remove("_time");
                                }
                            }
                        }
                        lignes.retain(|l| r.accepte(l));
                        Ok((lignes.len(), traiter(&mut m, lignes)?))
                    });
                    for lot in lots {
                        let (n, x) = lot?;
                        lus += n;
                        if !recevoir(x)? {
                            arret = true;
                            return Ok(false);
                        }
                    }
                    Ok(true)
                };
            match &mut distant {
                Some(d) => {
                    let events = self.lire_la_source(&mut **d, req.earliest, req.latest)?;
                    // The database itself does not pass from one thread to another.
                    tranche(events, Some((d.colonnes(), d.datee())))?;
                }
                None => {
                    // Events read without their text are small: the page is taken whole,
                    // to see whether a rule draws the useful fields from the text.
                    let mut legers = None;
                    if req.leger {
                        let events = self.backend.search(&req)?;
                        if prets.sans_texte(&events) {
                            legers = Some(events);
                        } else {
                            req.leger = false;
                        }
                    }
                    match legers {
                        Some(events) => {
                            tranche(events, None)?;
                        }
                        None => {
                            self.backend
                                .search_par_tranches(&req, TRANCHE_LUE, &mut |events| {
                                    tranche(events, None)
                                })?
                        }
                    }
                }
            }
            if arret {
                return Ok(lus);
            }
            // A table is read in one go.
            let Some(dernier) = plus_ancien.filter(|_| distant.is_none() && recus >= req.limit)
            else {
                return Ok(lus);
            };
            req.latest = Some(dernier - 1);
            if req.earliest.is_some_and(|e| e >= dernier) {
                return Ok(lus);
            }
            req.limit = (req.limit * 8).min(PAGE);
        }
    }
}

pub(super) fn est_reductible(nom: &str) -> bool {
    matches!(
        nom,
        "stats" | "chart" | "timechart" | "top" | "rare" | "geostats"
    )
}

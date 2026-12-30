//! Lecture au fil de l'eau : les evenements arrivent par pages, du plus recent au
//! plus ancien, et chaque page est traitee en parallele. Les commandes qui
//! suivent la recherche sont appliquees a mesure tant qu'elles le permettent ;
//! seul leur resultat reste en memoire.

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
use crate::parallele::sur_les_lots;
use anyhow::{bail, Result};
use std::sync::atomic::Ordering;

/// Taille d'une page : de quoi occuper tous les coeurs, sans tout charger.
/// Les tests la reduisent pour en traverser plusieurs.
const PAGE: usize = if cfg!(test) { 7 } else { 200_000 };

/// En dessous, un lot ne vaut pas un fil d'execution.
const LOT: usize = if cfg!(test) { 3 } else { 500 };

/// Ce qu'une premiere lecture a appris des donnees.
#[derive(Default)]
pub struct Connu {
    /// Etendue du champ demande ; `Some(None)` s'il n'a aucun nombre.
    pub etendue: Option<Option<(f64, f64)>>,
    pub colonnes: Option<Vec<String>>,
}

type Finir<'a> = Box<dyn FnOnce(Reduit) -> Result<Tab> + 'a>;

/// Commande prete a se calculer par morceaux, ou ce qu'il lui faut d'abord
/// savoir des donnees.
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

/// Prepare une commande, relit les donnees autant de fois qu'il le faut, puis
/// construit son resultat. `passe` calcule un plan sur toutes les lignes.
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
    /// Ignore le filtre du role.
    pub sans_filtre: bool,
    pub genre: Genre,
    /// Taille de la premiere page ; les suivantes grandissent.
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

/// Comment reduire les lignes gardees, quand la commande suivante le permet.
enum Tri<'a> {
    /// La commande, appliquee a des morceaux puis au tout, donne le meme
    /// resultat qu'une seule fois sur le tout.
    Commande(&'a str, &'a str),
    /// Les `n` premieres lignes suffisent.
    Debut(usize),
    /// Les `n` dernieres.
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

/// Vrai si la commande traite chaque ligne sans regarder les autres.
fn ligne_a_ligne(nom: &str, args: &str) -> bool {
    match nom {
        "search" | "where" | "eval" | "regex" | "rex" | "spath" | "extract" | "kv" | "xmlkv"
        | "strcat" | "makemv" | "mvexpand" | "rangemap" | "highlight" | "iconify" | "abstract"
        | "lookup" | "tags" | "iplocation" => true,
        // Un joker se developpe d'apres les champs de toutes les lignes.
        "fields" | "table" | "rename" | "convert" | "replace" => !args.contains('*'),
        "fillnull" => !Options::lire(args, &["value"]).reste.is_empty(),
        "bin" | "bucket" | "discretize" => mots(args).iter().any(|m| m.starts_with("span=")),
        _ => false,
    }
}

impl Moteur<'_> {
    /// Prepare la recherche de tete, et regle la periode qu'elle impose.
    pub(super) fn tete(&mut self, args: &str) -> Result<Recherche> {
        let mut r = recherche::analyser(&self.substituer(args)?)
            .map_err(|e| anyhow::anyhow!("Error in 'search' command: {e}"))?;
        r.r = r.r.avec_index(&self.backend.index_defaut());
        if let Some(c) = self.backend.context() {
            // Un autre Splunk juge les tags avec les siens.
            if !self.chez_un_splunk(&r.r) {
                r.r = r.r.avec_tags(&c.connaissances().tags);
            }
        }
        // Les bornes ecrites dans la recherche priment sur la periode.
        self.periode.earliest = r.earliest.or(self.periode.earliest);
        self.periode.latest = r.latest.or(self.periode.latest);
        Ok(r)
    }

    /// Execute la recherche de tete et les commandes qui peuvent la suivre au
    /// fil de la lecture. Rend le resultat et le nombre de commandes faites.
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

        // Les lignes restent en memoire : la commande suivante en limite le
        // nombre si elle le peut, et passera une derniere fois sur le tout.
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

    /// Lignes d'une recherche, dans la limite de la memoire.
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

    /// Prepare une commande qui se calcule par morceaux.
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

    /// La meme commande, sur des lignes deja en memoire.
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

    /// Calcule un regroupement sur toute une recherche. `ajuster` retouche
    /// les lignes avant le calcul, et ne lit que leurs metadonnees.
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

    /// Joint a la recherche le filtre des roles du compte.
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

    /// Lit une recherche page par page. `traiter` recoit les lignes acceptees
    /// d'un lot, en parallele ; `recevoir` ses resultats, dans l'ordre, et
    /// rend faux pour s'arreter la. Rend le nombre d'evenements acceptes.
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
        // Une mesure n'est ni enrichie, ni lue par ses seules metadonnees.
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
        // Une mesure n'a pas de texte : seuls l'index et l'heure la bornent.
        let indexables = if mesures { &R::Tout } else { &r.r };
        req.mots = indexables.mots(&|c| {
            const AJOUTES: &[&str] = &["linecount", "splunk_server", "eventtype", "tag"];
            let ajoute = de_l_index(c)
                || AJOUTES.contains(&c)
                || c.starts_with('_')
                || c.starts_with("tag::");
            // La ou une regle produit ce champ, sa valeur peut ne pas etre un
            // mot du texte : ces evenements sont tous lus.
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
            let mut events = match &mut distant {
                Some(d) => self.lire_la_source(&mut **d, req.earliest, req.latest)?,
                None => self.backend.search(&req)?,
            };
            // Une regle peut tirer ces champs du texte.
            if distant.is_none() && req.leger && !prets.sans_texte(&events) {
                req.leger = false;
                events = self.backend.search(&req)?;
            }
            // La base elle-meme ne passe pas d'un fil a l'autre.
            let table = distant.as_ref().map(|d| (d.colonnes(), d.datee()));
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
                    return Ok(lus);
                }
            }
            // Une table se lit en une fois.
            let dernier = events
                .last()
                .filter(|_| distant.is_none() && events.len() >= req.limit);
            let Some(dernier) = dernier else {
                return Ok(lus);
            };
            req.latest = Some(dernier.time - 1);
            if req.earliest.is_some_and(|e| e >= dernier.time) {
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

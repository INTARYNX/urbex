//! Data model acceleration: `tstats` reads column summaries, and the events
//! themselves where there are none yet.
//!
//! A summary only changes speed. It carries the fingerprint of the model and of the
//! extractions: as soon as they change it is no longer read, then it is rebuilt.
//! Every computation it cannot give identically reads the events.

mod colonnes;
mod distants;

pub use distants::{DemandeDeResumes, GroupesDeResumes};

use super::agregats::{Plan, Reduit};
use super::commandes::{affectations, dater};
use super::comptes::tranche;
use super::flux::Lecture;
use super::graphes::Intervalle;
use super::metriques::TRANCHE;
use super::recherche::{self, Recherche};
use super::utiles::{de_l_index, lus_par, Noms, METADONNEES};
use super::valeur::{Ligne, Val};
use super::{bases, crochets, heure, macros, Bilan, Moteur, Periode};
use crate::backend::{Backend, Part, ResumeDeBucket, SearchRequest, TOUT};
use crate::cluster::hash64;
use crate::context::Contexte;
use crate::datamodel::{Modele, Objet};
use crate::event::Event;
use crate::index::{AResumer, EtendueDesResumes, IndexStore};
use crate::parallele::{sur_les_lots, sur_peu_de_fils};
use crate::time::{au_fuseau, fuseau_courant, Fuseau};
use anyhow::Result;
use colonnes::{Colonnes, Fichier};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};

/// To be increased when a summary is no longer computed the same way.
const VERSION: u32 = 1;

/// Events of a bucket a file covers, at most.
const BLOC: u64 = if cfg!(test) { 10 } else { 500_000 };

/// A hot bucket waits to have this many new events: reading them directly costs
/// almost nothing.
const NOUVEAUX: u64 = if cfg!(test) { 4 } else { 20_000 };

/// Cells beyond which groups go through a table.
const CASES: u64 = 1 << 22;

/// A root object `tstats` reads.
pub(super) struct SurLeModele {
    modele: Modele,
    racine: Objet,
    /// Its search and its time range; `None` if a macro puts commands in it.
    tete: Option<(Recherche, Periode)>,
    /// Fields the model needs; `None`: maybe all.
    utiles: Option<Noms>,
    /// That of its summaries, or why it cannot have any.
    empreinte: Result<String, &'static str>,
    /// True if the account's default index only applies as a whole.
    index_entier: bool,
    /// `summariesonly=t`
    seuls: bool,
}

/// The object and its descendants.
fn famille<'a>(m: &'a Modele, o: &'a Objet) -> Vec<&'a Objet> {
    let mut l = vec![o];
    for fils in m.enfants(o) {
        l.extend(famille(m, fils));
    }
    l
}

/// Fields the objects read; `None` if one may read everything.
fn lus_par_les_objets(objets: &[&Objet]) -> Option<Noms> {
    let mut lus: Noms = METADONNEES.iter().map(|c| c.to_string()).collect();
    for o in objets {
        lus.extend(o.champs.iter().map(|c| c.nom.clone()));
        for c in &o.calculs {
            let connus = if c.commande == "eval" {
                let l = affectations(&c.arguments).ok()?;
                l.iter()
                    .all(|(nom, e)| !nom.contains('{') && e.lus(&mut lus))
            } else {
                lus_par(c.commande, &c.arguments, &mut lus)
            };
            if !connus {
                return None;
            }
        }
        if !lus_par("search", &o.filtre(), &mut lus) {
            return None;
        }
    }
    Some(lus)
}

/// True if the expression changes from one instant to another.
fn volatile(expression: &str) -> bool {
    static R: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?i)\b(now|time|random)\s*\(").unwrap());
    R.is_match(expression)
}

/// True if the expression depends on the account's time zone.
fn locale(expression: &str) -> bool {
    static R: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)\b(strftime|strptime|relative_time)\s*\(").unwrap()
    });
    R.is_match(expression)
}

impl Moteur<'_> {
    pub(super) fn sur_le_modele(&self, source: &str, seuls: bool) -> Result<SurLeModele> {
        let (modele, racine) = self.racine_de_tstats(source)?;
        let requete = format!("search {}", racine.filtre());
        let (commandes, _) = macros::resoudre(self.backend, &requete, true)?;
        let objets = famille(&modele, &racine);
        let utiles = lus_par_les_objets(&objets);
        let [(_, args)] = &commandes[..] else {
            return Ok(SurLeModele {
                tete: None,
                utiles,
                empreinte: Err("its constraint contains commands"),
                index_entier: false,
                seuls,
                modele,
                racine,
            });
        };
        let mut m = Moteur { ..*self };
        let r = m.tete(args)?;
        let calculs = || objets.iter().flat_map(|o| &o.calculs);
        let connaissances = self.backend.context().map(|c| c.connaissances());
        // The `EVAL-` of `props.conf` that give a useful field.
        let des_props = || {
            let l = connaissances.iter().flat_map(|c| &c.props.0);
            l.flat_map(|(_, r)| &r.calculs)
                .filter(|(champ, _)| utiles.as_ref().is_none_or(|u| u.contains(champ)))
                .map(|(_, e)| e.as_str())
        };
        let expressions = || {
            let evals = calculs().filter(|c| c.commande == "eval");
            evals.map(|c| c.arguments.as_str()).chain(des_props())
        };
        let empreinte = if !crochets(args).is_empty()
            || objets.iter().any(|o| !crochets(&o.filtre()).is_empty())
            || calculs().any(|c| c.commande == "eval" && !crochets(&c.arguments).is_empty())
        {
            Err("it uses a subsearch")
        } else if r.earliest.is_some() || r.latest.is_some() {
            Err("its constraint sets a time range")
        } else if bases::est_federee(&r.r) {
            Err("its events are in a federated index")
        } else if expressions().any(volatile) {
            Err("a calculated field depends on the current time or on chance")
        } else {
            let regles = connaissances.as_ref().map(|c| c.empreinte);
            let mut texte = format!("{VERSION} {regles:?} {args}");
            if expressions().any(locale) {
                texte += &format!("\n{:?}", fuseau_courant());
            }
            for o in &objets {
                texte += &format!(
                    "\n{:?}",
                    (&o.parent, &o.lignee, &o.champs, &o.calculs, &o.contraintes)
                );
            }
            Ok(format!("{:016x}", hash64(texte.as_bytes())))
        };
        // A default index added to a single branch of the constraint cannot be found again
        // bucket by bucket.
        let index_entier = recherche::analyser(args).is_ok_and(|brut| {
            let defaut = self.backend.index_defaut();
            let avant = format!("{:?}", brut.r);
            !brut.r.nomme("index") || format!("{:?}", brut.r.avec_index(&defaut)) == avant
        });
        Ok(SurLeModele {
            tete: Some((r, m.periode)),
            utiles,
            empreinte,
            index_entier,
            seuls,
            modele,
            racine,
        })
    }
}

impl SurLeModele {
    fn demande(&self) -> Option<SearchRequest> {
        let (r, periode) = self.tete.as_ref()?;
        let ms = |t: f64| (t * 1000.0).round() as i64;
        Some(SearchRequest {
            indexes: r.r.valeurs_imposees("index").unwrap_or_default(),
            earliest: periode.earliest.map(ms),
            latest: periode.latest.map(|t| ms(t) - 1),
            ..Default::default()
        })
    }

    /// The plan computes on the events of the model that `ou` accepts.
    pub fn reduire(
        &self,
        m: &Moteur,
        ou: &Recherche,
        plan: &Plan,
        i: Option<&Intervalle>,
    ) -> Result<Reduit> {
        let peser = |l: Vec<(Ligne, u64)>| plan.reduire_pesees(l.iter().map(|(l, n)| (l, *n)));
        let mut total = Reduit::default();
        let (resumes, part) = self
            .dans_les_resumes(m, ou, plan, i, peser)?
            .unwrap_or_default();
        if !self.seulement_les_resumes(m, plan) {
            let traiter = |mut lignes: Vec<Ligne>| {
                lignes.retain(|l| ou.accepte(l));
                dater(&mut lignes, i);
                plan.reduire(&lignes)
            };
            self.en_direct(m, &part, plan, traiter, |x| {
                total.fusionner(x);
                true
            })?;
        }
        resumes.into_iter().for_each(|x| total.fusionner(x));
        m.bilan.lus.fetch_add(total.lignes, Ordering::Relaxed);
        Ok(total)
    }

    /// The events themselves, with the fields the plan reads.
    pub fn lignes(&self, m: &Moteur, ou: &Recherche, plan: &Plan) -> Result<Vec<Ligne>> {
        let (resumes, part) = self
            .dans_les_resumes(m, ou, plan, None, |l| l)?
            .unwrap_or_default();
        let mut out: Vec<Ligne> = Vec::new();
        if !self.seulement_les_resumes(m, plan) {
            let traiter = |mut lignes: Vec<Ligne>| {
                lignes.retain(|l| ou.accepte(l));
                lignes
            };
            self.en_direct(m, &part, plan, traiter, |l| {
                out.extend(l);
                out.len() <= m.limite
            })?;
        }
        for (l, n) in resumes.into_iter().flatten() {
            let place = (m.limite + 1).saturating_sub(out.len());
            out.extend(std::iter::repeat_n(l, place.min(n as usize)));
        }
        if out.len() > m.limite {
            out.truncate(m.limite);
            m.bilan.tronque.store(true, Ordering::Relaxed);
        }
        m.bilan.lus.fetch_add(out.len(), Ordering::Relaxed);
        Ok(out)
    }

    /// `summariesonly=t` only sets the other events aside if the summaries can answer.
    /// Without acceleration, there are none.
    fn seulement_les_resumes(&self, m: &Moteur, plan: &Plan) -> bool {
        self.seuls && (!self.modele.acceleration || self.lisibles(m, plan).is_some())
    }

    /// The fingerprint of the summaries, if they give the same result as reading.
    fn lisibles(&self, m: &Moteur, plan: &Plan) -> Option<&str> {
        let mut lus = Noms::new();
        let connus = plan.lus(&mut lus) && !lus.contains("_raw") && !plan.suit_l_ordre();
        if !self.modele.acceleration || !self.index_entier || !connus {
            return None;
        }
        // A summary only keeps the metadata and the fields of the model: the filter of a
        // role is only judged there on the metadata.
        if let Some(f) = m.backend.filtre() {
            let mut lus = Noms::new();
            recherche::analyser(&f).ok()?.r.lus(&mut lus);
            if !lus.iter().all(|c| de_l_index(c)) {
                return None;
            }
        }
        self.empreinte.as_deref().ok()
    }

    /// Applies `traiter` to the events summaries cover, joined when nothing useful
    /// tells them apart; and says what remains to be read.
    fn dans_les_resumes<T: Send>(
        &self,
        m: &Moteur,
        ou: &Recherche,
        plan: &Plan,
        i: Option<&Intervalle>,
        traiter: impl Fn(Vec<(Ligne, u64)>) -> T + Sync,
    ) -> Result<Option<(Vec<T>, Part)>> {
        let (Some(empreinte), Some(req)) = (self.lisibles(m, plan), self.demande()) else {
            return Ok(None);
        };
        let ou = m.avec_filtre(ou)?;
        let mut lus = Noms::new();
        ou.r.lus(&mut lus);
        if lus.contains("_raw") {
            return Ok(None);
        }
        let a_la_ms = lus.contains("_time");
        // The filter is judged where the summary is: its fields do not come out of it.
        let mut du_plan = Noms::new();
        plan.lus(&mut du_plan);
        lus.extend(du_plan.iter().cloned());
        let a_la_seconde = du_plan.remove("_time") || plan.lit_l_heure();
        let par_tranche = du_plan.remove(TRANCHE);
        lus.retain(|c| c != "_time" && c != TRANCHE);
        let grain_rendu = match i {
            Some(Intervalle::Temps(p)) if par_tranche && !a_la_seconde => tranche(p),
            _ if a_la_seconde || par_tranche => 1000,
            _ => 0,
        };
        let grain = if a_la_ms { 1 } else { grain_rendu };
        let demande = Demande {
            champs: lus.into_iter().collect(),
            grain,
            earliest: req.earliest.unwrap_or(i64::MIN),
            latest: req.latest.unwrap_or(i64::MAX),
        };
        let peser = |l: Vec<Pesee>| {
            let (mut lignes, poids): (Vec<_>, Vec<_>) =
                l.into_iter().map(|p| (p.ligne, p.n)).unzip();
            dater(&mut lignes, i);
            traiter(lignes.into_iter().zip(poids).collect())
        };
        let distante = DemandeDeResumes::new(
            req.clone(),
            empreinte,
            &demande,
            &ou,
            (du_plan.into_iter().collect(), grain_rendu),
        );
        let mut distants = m.backend.resumes_distants(&distante);
        let a_cheval = |p: &Pesee| i.is_some_and(|i| p.a_cheval(i));
        if grain_rendu > 1000 && distants.iter().any(|(_, g)| g.contient(a_cheval)) {
            distants = m.backend.resumes_distants(&distante.a_la_seconde());
        }
        let resumes = m.backend.resumes(&req, empreinte)?;
        let (mut out, couverts) = lire_les_resumes(&resumes, |chemin| {
            let mut l = demande.lire(chemin, i)?;
            l.retain(|p| ou.accepte(&p.ligne));
            Ok(peser(l))
        });
        let mut part = Part {
            couverts,
            ..Default::default()
        };
        for (adresse, g) in distants {
            let (rendus, mut l) = g.separer();
            part.ailleurs.push((adresse, rendus));
            for p in &mut l {
                p.dater(grain_rendu);
            }
            // The groups of an indexer are shared between threads.
            let lots = sur_les_lots(&l, 5_000, |lot| peser(lot.to_vec()));
            out.extend(lots);
        }
        Ok(Some((out, part)))
    }

    /// Reads the events of `part` and gives them the fields of the model.
    fn en_direct<T: Send>(
        &self,
        m: &Moteur,
        part: &Part,
        plan: &Plan,
        traiter: impl Fn(Vec<Ligne>) -> T + Sync,
        mut recevoir: impl FnMut(T) -> bool,
    ) -> Result<()> {
        let Some((r, periode)) = &self.tete else {
            let requete = format!("search {}", self.racine.filtre());
            let mut m = Moteur { ..*m };
            let lignes = m.sous(&requete)?.lignes;
            recevoir(traiter(m.deployer(&self.modele, &self.racine, lignes)?));
            return Ok(());
        };
        let mut lus = Noms::new();
        let connus = plan.lus(&mut lus);
        let utiles = self.utiles.clone().filter(|_| connus).map(|mut u| {
            if lus.contains("_raw") {
                u.insert("_raw".into());
            }
            u
        });
        let m = Moteur {
            part,
            periode: *periode,
            ..*m
        };
        m.parcourir(
            r,
            Lecture::default(),
            utiles,
            |m, lignes| Ok(traiter(m.deployer(&self.modele, &self.racine, lignes)?)),
            |x| Ok(recevoir(x)),
        )?;
        Ok(())
    }
}

/// Applies `lire` to each file. Returns what it draws from them, and the first
/// events of each bucket this covers.
fn lire_les_resumes<T: Send>(
    resumes: &[ResumeDeBucket],
    lire: impl Fn(&Path) -> Result<T> + Sync,
) -> (Vec<T>, Vec<(u64, u64)>) {
    let fichiers: Vec<_> = resumes
        .iter()
        .flat_map(|r| r.fichiers.iter().map(|(chemin, a)| (r.cle, chemin, *a)))
        .collect();
    let lots = sur_les_lots(&fichiers, 1, |lot| {
        let lus = lot.iter().map(|(_, chemin, _)| lire(chemin));
        lus.collect::<Vec<_>>()
    });
    let mut couverts: Vec<(u64, u64)> = Vec::new();
    let mut out = Vec::new();
    let mut rompu = None;
    for ((cle, chemin, a), lu) in fichiers.into_iter().zip(lots.into_iter().flatten()) {
        // What follows an unreadable file is read directly.
        if rompu == Some(cle) {
            continue;
        }
        match lu {
            Ok(x) => {
                couverts.retain(|c| c.0 != cle);
                couverts.push((cle, a));
                out.push(x);
            }
            Err(e) => {
                tracing::debug!("resume {} : {e:#}", chemin.display());
                rompu = Some(cle);
            }
        }
    }
    (out, couverts)
}

fn seconde(t: i64) -> Val {
    Val::nb(t.div_euclid(1000) as f64)
}

/// A row that counts for `n` events, and their extreme dates in milliseconds.
#[derive(Debug, Clone)]
struct Pesee {
    ligne: Ligne,
    n: u64,
    min: i64,
    max: i64,
}

impl Pesee {
    /// True if its events fall into two intervals.
    fn a_cheval(&self, i: &Intervalle) -> bool {
        i.placer(&seconde(self.min)) != i.placer(&seconde(self.max))
    }

    /// Gives the row its date, with the precision asked.
    fn dater(&mut self, grain: i64) {
        let t = match grain {
            0 => return,
            1 => heure(self.min),
            _ => seconde(self.min),
        };
        self.ligne.insert("_time".into(), t);
    }
}

/// What a search reads in a summary.
struct Demande {
    champs: Vec<String>,
    /// Useful precision of dates, in milliseconds; 0: no date.
    grain: i64,
    earliest: i64,
    latest: i64,
}

/// Events of a summary that nothing useful tells apart.
struct Groupe {
    premier: usize,
    n: u64,
    min: i64,
    max: i64,
}

/// Separates the groups according to one more criterion, of `cases` values.
fn separer(groupes: &mut [u32], n: &mut u32, cases: u64, code: impl Fn(usize) -> u64) {
    const VIDE: u32 = u32::MAX;
    let total = u64::from(*n).checked_mul(cases);
    let mut suivant = 0;
    let mut nouveau = || {
        suivant += 1;
        suivant - 1
    };
    if let Some(total) = total.filter(|t| *t <= CASES) {
        let mut table = vec![VIDE; total as usize];
        for (i, g) in groupes.iter_mut().enumerate() {
            let case = &mut table[(u64::from(*g) * cases + code(i)) as usize];
            if *case == VIDE {
                *case = nouveau();
            }
            *g = *case;
        }
    } else {
        let mut table: HashMap<(u32, u64), u32> = HashMap::new();
        for (i, g) in groupes.iter_mut().enumerate() {
            *g = *table.entry((*g, code(i))).or_insert_with(&mut nouveau);
        }
    }
    *n = suivant;
}

impl Demande {
    /// Distinct rows of a summary and their counts, from the most recent to the oldest.
    fn lire(&self, chemin: &Path, i: Option<&Intervalle>) -> Result<Vec<Pesee>> {
        let mut f = Fichier::ouvrir(chemin)?;
        let Some((min, max)) = f.dates() else {
            return Ok(Vec::new());
        };
        if min > self.latest || max < self.earliest {
            return Ok(Vec::new());
        }
        let entier = min >= self.earliest && max <= self.latest;
        if entier && self.grain == 0 && self.champs.is_empty() {
            return Ok(vec![Pesee {
                ligne: Ligne::new(),
                n: f.lignes() as u64,
                min,
                max,
            }]);
        }
        let temps = f.temps()?;
        let retenus: Vec<usize> = (0..temps.len())
            .filter(|i| entier || (self.earliest..=self.latest).contains(&temps[*i]))
            .collect();
        let mut colonnes = Vec::new();
        for nom in &self.champs {
            if let Some((valeurs, codes)) = f.colonne(nom)? {
                colonnes.push((nom, valeurs, codes));
            }
        }
        let mut communs = vec![0u32; retenus.len()];
        let mut n = 1;
        for (_, valeurs, codes) in &colonnes {
            let cases = valeurs.len() as u64 + 1;
            separer(&mut communs, &mut n, cases, |i| {
                u64::from(codes[retenus[i]])
            });
        }
        let grouper = |grain: i64| {
            let (mut ids, mut n) = (communs.clone(), n);
            if grain > 0 {
                let premiere = min.div_euclid(grain);
                let cases = (max.div_euclid(grain) - premiere) as u64 + 1;
                separer(&mut ids, &mut n, cases, |i| {
                    (temps[retenus[i]].div_euclid(grain) - premiere) as u64
                });
            }
            let mut groupes: Vec<Groupe> = Vec::with_capacity(n as usize);
            for (g, i) in ids.iter().zip(&retenus) {
                let t = temps[*i];
                // Numbers follow each other in the order they appear.
                if *g as usize == groupes.len() {
                    groupes.push(Groupe {
                        premier: *i,
                        n: 0,
                        min: t,
                        max: t,
                    });
                }
                let x = &mut groupes[*g as usize];
                x.n += 1;
                (x.min, x.max) = (x.min.min(t), x.max.max(t));
            }
            groupes
        };
        let mut groupes = grouper(self.grain);
        // A slice straddling two intervals: to the second, none any more.
        let a_cheval =
            |g: &Groupe| i.is_some_and(|i| i.placer(&seconde(g.min)) != i.placer(&seconde(g.max)));
        if self.grain > 1000 && groupes.iter().any(a_cheval) {
            groupes = grouper(1000);
        }
        groupes.sort_by_key(|g| std::cmp::Reverse(g.max));
        let ligne = |g: &Groupe| {
            let mut l = Ligne::new();
            for (nom, valeurs, codes) in &colonnes {
                if let Some(k) = (codes[g.premier] as usize).checked_sub(1) {
                    l.insert(nom.to_string(), valeurs[k].clone());
                }
            }
            let mut p = Pesee {
                ligne: l,
                n: g.n,
                min: g.min,
                max: g.max,
            };
            p.dater(self.grain);
            p
        };
        Ok(groupes.iter().map(ligne).collect())
    }
}

// --------------------------------------------------------- construction

/// State of the summaries of a root object.
#[derive(Debug, Clone)]
pub struct Etat {
    pub modele: String,
    pub racine: String,
    /// Why it cannot be summarized.
    pub refus: Option<String>,
    pub etendue: EtendueDesResumes,
    /// What has to be asked of the indexers to know theirs.
    pub cible: Option<(SearchRequest, String)>,
}

/// A store read with the knowledge objects of a search head.
struct Pour<'a> {
    store: &'a IndexStore,
    contexte: Option<Arc<Contexte>>,
}

impl Backend for Pour<'_> {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        self.store.search(req)
    }

    fn search_par_tranches(
        &self,
        req: &SearchRequest,
        tranche: usize,
        recevoir: &mut dyn FnMut(Vec<Event>) -> Result<bool>,
    ) -> Result<()> {
        self.store.search_par_tranches(req, tranche, recevoir)
    }

    fn context(&self) -> Option<Arc<Contexte>> {
        self.contexte.clone()
    }
}

/// An engine on the store itself, without account or indexer.
fn moteur<'a>(backend: &'a dyn Backend, bilan: &'a Bilan) -> Moteur<'a> {
    Moteur {
        backend,
        bilan,
        periode: Periode {
            earliest: None,
            latest: None,
        },
        limite: usize::MAX,
        niveau: 0,
        part: &TOUT,
    }
}

/// The roots of the accelerated models.
fn a_accelerer(m: &Moteur) -> Vec<(Modele, String, Result<SurLeModele>)> {
    let mut l = Vec::new();
    for modele in m.modeles().0.into_values().filter(|m| m.acceleration) {
        for racine in modele.racines() {
            let source = format!("{}.{}", modele.nom, racine.nom);
            let m = Moteur {
                periode: Periode::lire(&modele.depuis, ""),
                ..*m
            };
            l.push((
                modele.clone(),
                racine.nom.clone(),
                m.sur_le_modele(&source, false),
            ));
        }
    }
    l
}

/// Updates the summaries of all the accelerated models, and erases those no longer
/// used. `arreter` interrupts it.
///
/// `autres`: the search heads this store serves, with their models and their time
/// zone.
pub fn entretenir(
    store: &IndexStore,
    autres: &[(Arc<Contexte>, Fuseau)],
    arreter: &dyn Fn() -> bool,
) {
    let bilan = Bilan::default();
    let mut pour = vec![(store.context(), None)];
    pour.extend(autres.iter().map(|(c, f)| (Some(c.clone()), Some(*f))));
    let pour: Vec<_> = pour
        .into_iter()
        .map(|(contexte, fuseau)| (Pour { store, contexte }, fuseau))
        .collect();
    let mut utiles = HashSet::new();
    let mut a_faire = Vec::new();
    for (backend, fuseau) in &pour {
        let m = moteur(backend, &bilan);
        for (modele, racine, d) in au_fuseau(*fuseau, || a_accelerer(&m)) {
            match d.map(|d| (d.empreinte.clone(), d)) {
                Ok((Ok(empreinte), d)) => {
                    // The time range to summarize may differ from one search head to another.
                    utiles.insert(empreinte.clone());
                    a_faire.push((modele.nom, racine, empreinte, d, backend, *fuseau));
                }
                Ok((Err(raison), _)) => {
                    tracing::debug!("data model {}.{racine} non resume : {raison}", modele.nom);
                }
                Err(e) => tracing::warn!("data model {}.{racine} : {e:#}", modele.nom),
            }
        }
    }
    store.purger_les_resumes(&utiles);
    // Searches go first: a quarter of the cores is enough.
    let coeurs = std::thread::available_parallelism().map_or(1, |n| n.get());
    sur_peu_de_fils(coeurs.div_ceil(4), || {
        for (modele, racine, empreinte, d, backend, fuseau) in a_faire {
            let m = moteur(backend, &bilan);
            let fait = au_fuseau(fuseau, || resumer(store, &m, &d, &empreinte, arreter));
            if let Err(e) = fait {
                tracing::warn!("resume de {modele}.{racine} : {e:#}");
            }
        }
    });
}

fn resumer(
    store: &IndexStore,
    m: &Moteur,
    d: &SurLeModele,
    empreinte: &str,
    arreter: &dyn Fn() -> bool,
) -> Result<()> {
    let Some(req) = d.demande() else {
        return Ok(());
    };
    // The most recent first: they are the most read.
    for b in store.a_resumer(&req, empreinte)?.into_iter().rev() {
        let debut = |i: usize| i.checked_sub(1).map_or(0, |i| b.resume.fichiers[i].1);
        let faits = b.resume.fichiers.len();
        let mut rang = debut(faits);
        // The last file, if there is room left, is filled up.
        let mut dernier = faits.checked_sub(1).map(|i| (debut(i), rang));
        while rang < b.docs && (!b.hot || b.docs - rang >= NOUVEAUX) {
            if arreter() {
                return Ok(());
            }
            let fin = b.docs.min(rang + BLOC);
            let mut c = Colonnes::default();
            let mut de = rang;
            if let Some((x, y)) = dernier.filter(|(x, _)| fin - x <= BLOC) {
                let nom = format!("resume.{empreinte}.{x}-{y}");
                match Fichier::ouvrir(&b.chemin.join(nom)).and_then(|mut f| c.absorber(&mut f)) {
                    Ok(()) => de = x,
                    Err(e) => {
                        tracing::debug!("resume a refaire : {e:#}");
                        (c, de, rang) = (Colonnes::default(), x, x);
                    }
                }
            }
            if !lire_des_rangs(m, d, &b, (rang, fin), &mut c, arreter)? {
                return Ok(());
            }
            store.ecrire_un_resume(&b, empreinte, (de, fin), &c.octets()?)?;
            (rang, dernier) = (fin, Some((de, fin)));
        }
    }
    Ok(())
}

/// Adds to the columns the events of the model among these ranks of a bucket. False
/// if `arreter` interrupted it.
fn lire_des_rangs(
    m: &Moteur,
    d: &SurLeModele,
    b: &AResumer,
    (de, a): (u64, u64),
    c: &mut Colonnes,
    arreter: &dyn Fn() -> bool,
) -> Result<bool> {
    let part = Part {
        seul: Some((b.cle, de, a)),
        ..Default::default()
    };
    // The whole bucket, even what precedes the time range to summarize.
    let toujours = Periode {
        earliest: None,
        latest: None,
    };
    let (r, _) = d
        .tete
        .as_ref()
        .expect("un modele resumable a une recherche");
    let m = Moteur {
        part: &part,
        periode: toujours,
        ..*m
    };
    let mut entier = true;
    m.parcourir(
        r,
        Lecture::default(),
        d.utiles.clone(),
        |m, lignes| m.deployer(&d.modele, &d.racine, lignes),
        |lignes| {
            lignes.iter().for_each(|l| c.ajouter(l));
            entier = !arreter();
            Ok(entier)
        },
    )?;
    Ok(entier)
}

/// State of the summaries of each accelerated model.
pub fn etats(store: &IndexStore) -> Result<Vec<Etat>> {
    let bilan = Bilan::default();
    let m = moteur(store, &bilan);
    let mut out = Vec::new();
    for (modele, racine, d) in a_accelerer(&m) {
        let mut cible = None;
        let (refus, etendue) = match d {
            Err(e) => (Some(format!("{e:#}")), Default::default()),
            Ok(d) => match (&d.empreinte, d.demande()) {
                (Ok(e), Some(req)) => {
                    let etendue = store.etendue_des_resumes(&req, e)?;
                    cible = Some((req, e.clone()));
                    (None, etendue)
                }
                (Err(raison), _) => (Some(raison.to_string()), Default::default()),
                _ => (None, Default::default()),
            },
        };
        out.push(Etat {
            modele: modele.nom,
            racine,
            refus,
            etendue,
            cible,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;

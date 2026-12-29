//! Acceleration des data models : `tstats` lit des resumes en colonnes, et les
//! evenements eux-memes la ou il n'y en a pas encore.
//!
//! Un resume ne change que la vitesse. Il porte l'empreinte du modele et des
//! extractions : des qu'ils changent il n'est plus lu, puis il est refait. Tout
//! calcul qu'il ne sait pas rendre a l'identique lit les evenements.

mod colonnes;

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
use crate::backend::{Part, SearchRequest, TOUT};
use crate::cluster::hash64;
use crate::datamodel::{Modele, Objet};
use crate::index::{AResumer, EtendueDesResumes, IndexStore};
use crate::parallele::{sur_les_lots, sur_peu_de_fils};
use anyhow::Result;
use colonnes::{Colonnes, Fichier};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering;

/// A augmenter quand un resume ne se calcule plus pareil.
const VERSION: u32 = 1;

/// Evenements d'un bucket que couvre un fichier, au plus.
const BLOC: u64 = if cfg!(test) { 10 } else { 500_000 };

/// Un bucket hot attend d'avoir autant de nouveaux evenements : les lire
/// directement ne coute presque rien.
const NOUVEAUX: u64 = if cfg!(test) { 4 } else { 20_000 };

/// Cases au-dela desquelles les groupes passent par une table.
const CASES: u64 = 1 << 22;

/// Un objet racine que `tstats` lit.
pub(super) struct SurLeModele {
    modele: Modele,
    racine: Objet,
    /// Sa recherche et sa periode ; `None` si une macro y met des commandes.
    tete: Option<(Recherche, Periode)>,
    /// Champs dont le modele a besoin ; `None` : peut-etre tous.
    utiles: Option<Noms>,
    /// Celle de ses resumes, ou pourquoi il ne peut pas en avoir.
    empreinte: Result<String, &'static str>,
    /// Vrai si l'index par defaut du compte ne joue qu'en bloc.
    index_entier: bool,
    /// `summariesonly=t`
    seuls: bool,
}

/// L'objet et ses descendants.
fn famille<'a>(m: &'a Modele, o: &'a Objet) -> Vec<&'a Objet> {
    let mut l = vec![o];
    for fils in m.enfants(o) {
        l.extend(famille(m, fils));
    }
    l
}

/// Champs que lisent les objets ; `None` si l'un peut tout lire.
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

/// Vrai si l'expression change d'un instant a l'autre.
fn volatile(expression: &str) -> bool {
    let r = regex::Regex::new(r"\b(now|time|random)\s*\(").unwrap();
    r.is_match(&expression.to_lowercase())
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
        let empreinte = if !crochets(args).is_empty()
            || objets.iter().any(|o| !crochets(&o.filtre()).is_empty())
            || calculs().any(|c| c.commande == "eval" && !crochets(&c.arguments).is_empty())
        {
            Err("it uses a subsearch")
        } else if r.earliest.is_some() || r.latest.is_some() {
            Err("its constraint sets a time range")
        } else if bases::est_federee(&r.r) {
            Err("its events are in a federated index")
        } else if calculs().any(|c| c.commande == "eval" && volatile(&c.arguments)) {
            Err("a calculated field depends on the current time or on chance")
        } else {
            let regles = self.backend.context().map(|c| c.connaissances().empreinte);
            let mut texte = format!("{VERSION} {regles:?} {args}");
            for o in &objets {
                texte += &format!(
                    "\n{:?}",
                    (&o.parent, &o.lignee, &o.champs, &o.calculs, &o.contraintes)
                );
            }
            Ok(format!("{:016x}", hash64(texte.as_bytes())))
        };
        // Un index par defaut ajoute a une seule branche de la contrainte ne
        // se retrouve pas bucket par bucket.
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

    /// Le plan calcule sur les evenements du modele que `ou` accepte.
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

    /// Les evenements eux-memes, avec les champs que lit le plan.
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

    /// `summariesonly=t` n'ecarte les autres evenements que si les resumes
    /// peuvent repondre. Sans acceleration, il n'en existe aucun ; avec des
    /// indexeurs distants, tout se lit.
    fn seulement_les_resumes(&self, m: &Moteur, plan: &Plan) -> bool {
        self.seuls
            && (!self.modele.acceleration || m.backend.seul() && self.lisibles(m, plan).is_some())
    }

    /// L'empreinte des resumes, s'ils donnent le meme resultat que la lecture.
    fn lisibles(&self, m: &Moteur, plan: &Plan) -> Option<&str> {
        let mut lus = Noms::new();
        let connus = plan.lus(&mut lus) && !lus.contains("_raw") && !plan.suit_l_ordre();
        if !self.modele.acceleration || !self.index_entier || !connus {
            return None;
        }
        // Un resume ne garde que les metadonnees et les champs du modele : le
        // filtre d'un role ne s'y juge que sur les metadonnees.
        if let Some(f) = m.backend.filtre() {
            let mut lus = Noms::new();
            recherche::analyser(&f).ok()?.r.lus(&mut lus);
            if !lus.iter().all(|c| de_l_index(c)) {
                return None;
            }
        }
        self.empreinte.as_deref().ok()
    }

    /// Applique `traiter` aux evenements que des resumes couvrent, reunis quand
    /// rien d'utile ne les distingue ; et dit ce qu'il reste a lire.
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
        plan.lus(&mut lus);
        let a_la_seconde = lus.remove("_time") || plan.lit_l_heure();
        let par_tranche = lus.remove(TRANCHE);
        let grain = match i {
            _ if a_la_ms => 1,
            Some(Intervalle::Temps(p)) if par_tranche && !a_la_seconde => tranche(p),
            _ if a_la_seconde || par_tranche => 1000,
            _ => 0,
        };
        let demande = Demande {
            champs: lus.into_iter().collect(),
            grain,
            earliest: req.earliest.unwrap_or(i64::MIN),
            latest: req.latest.unwrap_or(i64::MAX),
        };
        let resumes = m.backend.resumes(&req, empreinte)?;
        let fichiers: Vec<(usize, &(std::path::PathBuf, u64))> = resumes
            .iter()
            .enumerate()
            .flat_map(|(b, r)| r.fichiers.iter().map(move |f| (b, f)))
            .collect();
        let lots = sur_les_lots(&fichiers, 1, |lot| {
            let un = |(b, (chemin, a)): &(usize, &(std::path::PathBuf, u64))| {
                let lu = demande.lire(chemin, i).map(|mut l| {
                    l.retain(|(l, _)| ou.accepte(l));
                    let (mut lignes, poids): (Vec<_>, Vec<_>) = l.into_iter().unzip();
                    dater(&mut lignes, i);
                    traiter(lignes.into_iter().zip(poids).collect())
                });
                (*b, *a, chemin.clone(), lu)
            };
            lot.iter().map(un).collect::<Vec<_>>()
        });
        let mut part = Part::default();
        let mut out = Vec::new();
        let mut rompu = None;
        for (b, a, chemin, lu) in lots.into_iter().flatten() {
            // Ce qui suit un fichier illisible se lit directement.
            if rompu == Some(b) {
                continue;
            }
            match lu {
                Ok(x) => {
                    let cle = resumes[b].cle;
                    part.couverts.retain(|c| c.0 != cle);
                    part.couverts.push((cle, a));
                    out.push(x);
                }
                Err(e) => {
                    tracing::debug!("resume {} : {e:#}", chemin.display());
                    rompu = Some(b);
                }
            }
        }
        Ok(Some((out, part)))
    }

    /// Lit les evenements de `part` et leur donne les champs du modele.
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

/// Ce qu'une recherche lit dans un resume.
struct Demande {
    champs: Vec<String>,
    /// Precision utile des dates, en millisecondes ; 0 : aucune date.
    grain: i64,
    earliest: i64,
    latest: i64,
}

/// Evenements d'un resume que rien d'utile ne distingue.
struct Groupe {
    premier: usize,
    n: u64,
    min: i64,
    max: i64,
}

/// Separe les groupes selon un critere de plus, de `cases` valeurs.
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
    /// Lignes distinctes d'un resume et leurs nombres, des plus recentes aux
    /// plus anciennes.
    fn lire(&self, chemin: &Path, i: Option<&Intervalle>) -> Result<Vec<(Ligne, u64)>> {
        let mut f = Fichier::ouvrir(chemin)?;
        let Some((min, max)) = f.dates() else {
            return Ok(Vec::new());
        };
        if min > self.latest || max < self.earliest {
            return Ok(Vec::new());
        }
        let entier = min >= self.earliest && max <= self.latest;
        if entier && self.grain == 0 && self.champs.is_empty() {
            return Ok(vec![(Ligne::new(), f.lignes() as u64)]);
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
                // Les numeros se suivent dans l'ordre ou ils apparaissent.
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
        let seconde = |t: i64| Val::nb(t.div_euclid(1000) as f64);
        let mut groupes = grouper(self.grain);
        // Une tranche a cheval sur deux intervalles : a la seconde, plus aucune.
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
            match self.grain {
                0 => {}
                1 => drop(l.insert("_time".into(), heure(g.min))),
                _ => drop(l.insert("_time".into(), seconde(g.min))),
            }
            (l, g.n)
        };
        Ok(groupes.iter().map(ligne).collect())
    }
}

// --------------------------------------------------------- construction

/// Etat des resumes d'un objet racine.
#[derive(Debug, Clone)]
pub struct Etat {
    pub modele: String,
    pub racine: String,
    /// Pourquoi il ne peut pas etre resume.
    pub refus: Option<String>,
    pub etendue: EtendueDesResumes,
}

/// Un moteur sur le magasin lui-meme, sans compte ni indexeur.
fn moteur<'a>(store: &'a IndexStore, bilan: &'a Bilan) -> Moteur<'a> {
    Moteur {
        backend: store,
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

/// Les racines des modeles acceleres.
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

/// Met a jour les resumes de tous les modeles acceleres, et efface ceux qui ne
/// servent plus. `arreter` l'interrompt.
pub fn entretenir(store: &IndexStore, arreter: &dyn Fn() -> bool) {
    let bilan = Bilan::default();
    let m = moteur(store, &bilan);
    let mut utiles = HashSet::new();
    let mut a_faire = Vec::new();
    for (modele, racine, d) in a_accelerer(&m) {
        match d.map(|d| (d.empreinte.clone(), d)) {
            Ok((Ok(empreinte), d)) => {
                utiles.insert(empreinte.clone());
                a_faire.push((modele.nom, racine, empreinte, d));
            }
            Ok((Err(raison), _)) => {
                tracing::debug!("data model {}.{racine} non resume : {raison}", modele.nom);
            }
            Err(e) => tracing::warn!("data model {}.{racine} : {e:#}", modele.nom),
        }
    }
    store.purger_les_resumes(&utiles);
    // Les recherches passent d'abord : un quart des coeurs suffit.
    let coeurs = std::thread::available_parallelism().map_or(1, |n| n.get());
    sur_peu_de_fils(coeurs.div_ceil(4), || {
        for (modele, racine, empreinte, d) in a_faire {
            if let Err(e) = resumer(store, &m, &d, &empreinte, arreter) {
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
    // Les plus recents d'abord : ce sont les plus lus.
    for b in store.a_resumer(&req, empreinte)?.into_iter().rev() {
        let debut = |i: usize| i.checked_sub(1).map_or(0, |i| b.resume.fichiers[i].1);
        let faits = b.resume.fichiers.len();
        let mut rang = debut(faits);
        // Le dernier fichier, s'il reste de la place, se complete.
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

/// Ajoute aux colonnes les evenements du modele parmi ces rangs d'un bucket.
/// Faux si `arreter` l'a interrompu.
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
    // Tout le bucket, meme ce qui precede la periode a resumer.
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

/// Etat des resumes de chaque modele accelere.
pub fn etats(store: &IndexStore) -> Result<Vec<Etat>> {
    let bilan = Bilan::default();
    let m = moteur(store, &bilan);
    let mut out = Vec::new();
    for (modele, racine, d) in a_accelerer(&m) {
        let (refus, etendue) = match d {
            Err(e) => (Some(format!("{e:#}")), Default::default()),
            Ok(d) => match (&d.empreinte, d.demande()) {
                (Ok(e), Some(req)) => (None, store.etendue_des_resumes(&req, e)?),
                (Err(raison), _) => (Some(raison.to_string()), Default::default()),
                _ => (None, Default::default()),
            },
        };
        out.push(Etat {
            modele: modele.nom,
            racine,
            refus,
            etendue,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;

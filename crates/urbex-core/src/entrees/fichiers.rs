//! Surveillance de fichiers : `[monitor://]` et `[batch://]`.
//!
//! La position lue dans chaque fichier est gardee sur disque, et n'avance
//! qu'une fois l'envoi accepte : un arret ne perd rien. Un fichier se
//! reconnait a l'empreinte de ses premiers octets, donc aussi renomme ou
//! compresse par une rotation.

use super::{sourcetype_du_nom, Arret, Commun, Donnees, Sortie, Stanza};
use crate::connaissances::chemin as suit_motif;
use crate::ingest::{Analyse, EventMeta, Regles};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Octets de tete qui identifient un fichier, valeur par defaut
/// d'`initCrcLength`.
const TETE: u64 = 256;
/// Octets relus avant la position, pour voir qu'un fichier a ete reecrit.
const FIN: u64 = 256;
/// Un evenement plus long part sans attendre sa fin.
const MAX: u64 = 8 * 1024 * 1024;
/// Pause entre deux tours de surveillance.
const TOUR: Duration = Duration::from_secs(1);
/// Lignes du journal des positions avant de le condenser.
const JOURNAL: usize = 10_000;

/// Une entree `[monitor://<chemin>]` ou `[batch://<chemin>]`.
#[derive(Debug, Clone)]
pub struct Moniteur {
    pub commun: Commun,
    /// Fichier, repertoire, ou motif avec `*` et `...`.
    pub chemin: String,
    whitelist: Option<fancy_regex::Regex>,
    blacklist: Option<fancy_regex::Regex>,
    ignore_older_than: Option<Duration>,
    crc_salt: String,
    init_crc_length: u64,
    follow_tail: bool,
    host_regex: Option<fancy_regex::Regex>,
    host_segment: Option<usize>,
    recursive: bool,
    follow_symlink: bool,
    /// `time_before_close` : duree sans ecriture avant de prendre une
    /// derniere ligne sans fin.
    repos: Duration,
    /// `[batch://]` : un fichier lu et livre est supprime.
    detruire: bool,
}

impl Moniteur {
    pub(super) fn lire(s: &Stanza, commun: Commun, chemin: &str) -> Result<Moniteur> {
        s.verifier(&[
            "whitelist",
            "blacklist",
            "_whitelist",
            "_blacklist",
            "ignoreOlderThan",
            "crcSalt",
            "initCrcLength",
            "followTail",
            "host_regex",
            "host_segment",
            "recursive",
            "followSymlink",
            "time_before_close",
            "move_policy",
        ]);
        let detruire = s.nom.starts_with("batch://");
        if detruire && s.v("move_policy") != Some("sinkhole") {
            bail!(
                "inputs.conf [{}] : move_policy = sinkhole est obligatoire, car les fichiers \
                 lus sont supprimes",
                s.nom
            );
        }
        if chemin.is_empty() {
            bail!("inputs.conf [{}] : chemin vide", s.nom);
        }
        let expression = |cle: &str, ancienne: &str| match s.regex(cle)? {
            Some(r) => Ok::<_, anyhow::Error>(Some(r)),
            None => s.regex(ancienne),
        };
        let commun = Commun {
            // Un lot de fichiers garde le nom de chacun.
            source: commun.source.filter(|_| !detruire),
            ..commun
        };
        Ok(Moniteur {
            commun,
            chemin: chemin.to_string(),
            whitelist: expression("whitelist", "_whitelist")?,
            blacklist: expression("blacklist", "_blacklist")?,
            ignore_older_than: s
                .lire("ignoreOlderThan", super::secondes)?
                .filter(|d| !d.is_zero()),
            crc_salt: s.v("crcSalt").unwrap_or_default().to_string(),
            init_crc_length: s
                .lire("initCrcLength", |v| {
                    v.parse().ok().filter(|n| (TETE..=1_048_576).contains(n))
                })?
                .unwrap_or(TETE),
            follow_tail: s.vrai("followTail", false) && !detruire,
            host_regex: s.regex("host_regex")?,
            host_segment: s
                .v("host_segment")
                .and_then(|v| v.parse().ok())
                .filter(|n| *n > 0),
            recursive: s.vrai("recursive", true),
            follow_symlink: s.vrai("followSymlink", true),
            repos: s
                .lire("time_before_close", super::secondes)?
                .unwrap_or(Duration::from_secs(3)),
            detruire,
        })
    }

    /// Partie du chemin avant le premier joker, a la limite d'un repertoire.
    pub(super) fn base(&self) -> &str {
        let joker = [self.chemin.find('*'), self.chemin.find("...")];
        match joker.into_iter().flatten().min() {
            Some(i) => self.chemin[..i]
                .rfind(['/', '\\'])
                .map_or("", |j| &self.chemin[..=j]),
            None => &self.chemin,
        }
    }

    /// Metadonnees d'un fichier.
    fn meta(&self, fichier: &Path, analyse: &Analyse) -> EventMeta {
        let mut m = self.commun.meta(&fichier.to_string_lossy(), "");
        if m.sourcetype.is_empty() {
            m.sourcetype = analyse
                .sourcetype(&m.source)
                .unwrap_or_else(|| sourcetype_du_nom(fichier));
        }
        let trouve = match (self.host_segment, &self.host_regex) {
            (Some(n), _) => segment(&m.source, n),
            (None, Some(r)) => match r.captures(&m.source) {
                Ok(Some(c)) => c.get(1).map(|g| g.as_str().to_string()),
                _ => None,
            },
            _ => None,
        };
        if let Some(h) = trouve.filter(|h| !h.is_empty()) {
            m.host = h;
        }
        m
    }
}

/// Le n-ieme segment d'un chemin ; la lettre d'un lecteur ne compte pas.
fn segment(chemin: &str, n: usize) -> Option<String> {
    chemin
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && !(s.len() == 2 && s.ends_with(':')))
        .nth(n - 1)
        .map(str::to_string)
}

/// Ce qui a ete lu et livre d'un fichier.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Position {
    /// Octets lus, decompresses pour une archive.
    octets: u64,
    /// Longueur et empreinte de la tete, pour suivre un fichier renomme.
    tete: u64,
    empreinte: u64,
    /// Empreinte des derniers octets lus ; 0 si elle est inconnue.
    #[serde(default)]
    fin: u64,
}

/// Une ligne du journal des positions ; sans position, elle est oubliee.
#[derive(Serialize, Deserialize)]
struct Ecrit {
    fichier: PathBuf,
    position: Option<Position>,
}

/// Un morceau de fichier, en evenements entiers.
#[derive(Debug)]
pub struct Morceau {
    pub fichier: PathBuf,
    pub octets: Vec<u8>,
    /// Debut d'`octets` a envoyer : le reste separe deux evenements.
    texte: usize,
    pub modifie: Option<SystemTime>,
    /// Vrai si le morceau commence le fichier.
    debut: bool,
    position: Position,
}

/// Ce qui regle la lecture d'un fichier.
struct Lecture<'a> {
    max: u64,
    sel: String,
    tete: u64,
    repos: Duration,
    follow_tail: bool,
    regles: &'a Regles,
}

/// Une archive en cours de lecture.
struct Archive {
    flux: flate2::read::MultiGzDecoder<std::fs::File>,
    tampon: Vec<u8>,
    /// Position du tampon dans le texte decompresse.
    debut: u64,
    finie: bool,
}

pub struct Guetteur {
    instantane: PathBuf,
    journal: PathBuf,
    lignes: usize,
    /// Lignes du journal qui attendent que leurs evenements soient a l'abri.
    a_graver: Vec<u8>,
    positions: BTreeMap<PathBuf, Position>,
    /// Fichiers lus en entier, avec leur taille et leur date d'alors : rien
    /// n'est relu tant qu'elles ne changent pas.
    finis: HashMap<PathBuf, (u64, SystemTime)>,
    archives: HashMap<PathBuf, Archive>,
}

/// FNV-1a : stable d'une version a l'autre.
fn empreinte(sel: &str, octets: &[u8]) -> u64 {
    let octets = octets.iter().chain(sel.as_bytes());
    octets.fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Lit `n` octets a partir de `de`, ou moins si le fichier est plus court.
fn lire(fichier: &Path, de: u64, n: u64) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(fichier)?;
    f.seek(SeekFrom::Start(de))?;
    let mut octets = Vec::new();
    f.take(n).read_to_end(&mut octets)?;
    Ok(octets)
}

fn est_archive(fichier: &Path) -> bool {
    fichier
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
}

/// Premiers octets d'un fichier, decompresses.
fn tete(fichier: &Path, n: u64) -> std::io::Result<Vec<u8>> {
    if !est_archive(fichier) {
        return lire(fichier, 0, n);
    }
    let mut octets = Vec::new();
    flate2::read::MultiGzDecoder::new(std::fs::File::open(fichier)?)
        .take(n)
        .read_to_end(&mut octets)?;
    Ok(octets)
}

impl Archive {
    fn ouvrir(fichier: &Path, a_passer: u64) -> std::io::Result<Archive> {
        let mut flux = flate2::read::MultiGzDecoder::new(std::fs::File::open(fichier)?);
        let passes = std::io::copy(&mut (&mut flux).take(a_passer), &mut std::io::sink())?;
        Ok(Archive {
            flux,
            tampon: Vec::new(),
            debut: a_passer,
            finie: passes < a_passer,
        })
    }

    fn remplir(&mut self, n: u64) -> std::io::Result<()> {
        let manque = n.saturating_sub(self.tampon.len() as u64);
        if !self.finie && manque > 0 {
            let lus = (&mut self.flux)
                .take(manque)
                .read_to_end(&mut self.tampon)?;
            self.finie = (lus as u64) < manque;
        }
        Ok(())
    }
}

impl Guetteur {
    pub fn ouvrir(data: &Path) -> Result<Guetteur> {
        let instantane = data.join("fishbucket").join("positions.json");
        let journal = instantane.with_extension("jsonl");
        let lu = |p: &Path| match std::fs::read(p) {
            Ok(t) => Ok(t),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e).with_context(|| format!("{}", p.display())),
        };
        let t = lu(&instantane)?;
        let mut positions: BTreeMap<PathBuf, Position> = if t.is_empty() {
            BTreeMap::new()
        } else {
            serde_json::from_slice(&t)
                .with_context(|| format!("{} est illisible", instantane.display()))?
        };
        for l in lu(&journal)?.split(|b| *b == b'\n') {
            // Un arret brutal peut couper la derniere ligne.
            if let Ok(e) = serde_json::from_slice::<Ecrit>(l) {
                match e.position {
                    Some(p) => positions.insert(e.fichier, p),
                    None => positions.remove(&e.fichier),
                };
            }
        }
        let mut g = Guetteur {
            instantane,
            journal,
            lignes: 0,
            a_graver: Vec::new(),
            positions,
            finis: HashMap::new(),
            archives: HashMap::new(),
        };
        g.condenser()?;
        Ok(g)
    }

    /// Reecrit l'instantane et vide le journal.
    fn condenser(&mut self) -> Result<()> {
        if let Some(dir) = self.instantane.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temporaire = self.instantane.with_extension("tmp");
        std::fs::write(&temporaire, serde_json::to_vec(&self.positions)?)?;
        std::fs::rename(&temporaire, &self.instantane)?;
        std::fs::write(&self.journal, "")?;
        self.lignes = 0;
        Ok(())
    }

    fn noter(&mut self, fichier: PathBuf, position: Option<Position>) -> Result<()> {
        match &position {
            Some(p) => self.positions.insert(fichier.clone(), p.clone()),
            None => self.positions.remove(&fichier),
        };
        let mut l = serde_json::to_vec(&Ecrit { fichier, position })?;
        l.push(b'\n');
        self.a_graver.extend(l);
        self.lignes += 1;
        Ok(())
    }

    /// Ecrit ces lignes du journal. `toutes` : aucune autre n'attend, l'etat en
    /// memoire peut donc les remplacer.
    fn graver(&mut self, lignes: &[u8], toutes: bool) -> Result<()> {
        if toutes && self.lignes >= JOURNAL {
            self.condenser()?;
        } else {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.journal)?;
            f.write_all(lignes)
                .context("enregistrement des positions")?;
        }
        Ok(())
    }

    /// Position d'un fichier : la sienne, ou celle du fichier qu'il etait
    /// avant une rotation. `None` : fichier inconnu, ou reecrit.
    fn position(&self, fichier: &Path, debut: &[u8], l: &Lecture) -> Option<Position> {
        let mut calculees: HashMap<u64, u64> = HashMap::new();
        let mut meme = |p: &Position| {
            let n = p.tete as usize;
            (1..=debut.len()).contains(&n)
                && *calculees
                    .entry(p.tete)
                    .or_insert_with(|| empreinte(&l.sel, &debut[..n]))
                    == p.empreinte
        };
        // Les derniers octets lus sont-ils toujours la ?
        let suite = |p: &Position| {
            if est_archive(fichier) {
                return true;
            }
            let n = FIN.min(p.octets);
            lire(fichier, p.octets - n, n)
                .is_ok_and(|t| t.len() as u64 == n && (p.fin == 0 || empreinte("", &t) == p.fin))
        };
        if let Some(p) = self.positions.get(fichier) {
            if meme(p) {
                return suite(p).then(|| p.clone());
            }
        }
        // Une tete courte ne suffit pas a reconnaitre une copie : il faut que
        // l'original ait quitte son nom.
        let parti = |autre: &Path, p: &Position| {
            !tete(autre, p.tete).is_ok_and(|t| empreinte(&l.sel, &t) == p.empreinte)
        };
        self.positions
            .iter()
            .filter(|(autre, p)| autre.as_path() != fichier && meme(p))
            .filter(|(autre, p)| p.tete >= l.tete || parti(autre, p))
            .map(|(_, p)| p)
            .filter(|p| suite(p))
            .max_by_key(|p| p.octets)
            .cloned()
    }

    /// Lignes nouvelles d'un fichier, `max` octets environ.
    fn nouveau(&mut self, fichier: &Path, l: &Lecture) -> std::io::Result<Option<Morceau>> {
        let meta = std::fs::metadata(fichier)?;
        let modifie = meta.modified()?;
        let etat = (meta.len(), modifie);
        if meta.len() == 0 || self.finis.get(fichier) == Some(&etat) {
            return Ok(None);
        }
        let calme = modifie.elapsed().unwrap_or_default() >= l.repos;
        let archive = est_archive(fichier);
        // Une archive ne se lit qu'une fois ecrite.
        if archive && !calme {
            return Ok(None);
        }
        let debut = tete(fichier, l.tete)?;
        if l.regles.binaire(&debut) {
            tracing::warn!("{} ignore : fichier binaire", fichier.display());
            self.finis.insert(fichier.to_path_buf(), etat);
            return Ok(None);
        }
        let connue = self.position(fichier, &debut, l);
        if connue.is_none() && l.follow_tail && !archive {
            let p = self.position_a(fichier, meta.len(), l)?;
            self.noter(fichier.to_path_buf(), Some(p))
                .map_err(std::io::Error::other)?;
            return Ok(None);
        }
        let p = connue.unwrap_or_default();
        let mut n = l.max;
        let (mut octets, (texte, coupe)) = loop {
            let (octets, reste) = if archive {
                let a = match self.archives.remove(fichier) {
                    Some(a) if a.debut == p.octets => a,
                    _ => Archive::ouvrir(fichier, p.octets)?,
                };
                let a = self
                    .archives
                    .entry(fichier.to_path_buf())
                    .insert_entry(a)
                    .into_mut();
                a.remplir(n)?;
                (a.tampon.clone(), !a.finie)
            } else {
                let o = lire(fichier, p.octets, n)?;
                let reste = o.len() as u64 == n;
                (o, reste)
            };
            if octets.is_empty() {
                self.archives.remove(fichier);
                self.finis.insert(fichier.to_path_buf(), etat);
                return Ok(None);
            }
            if !reste && calme || octets.len() as u64 >= MAX {
                let n = octets.len();
                break (octets, (n, n));
            }
            match l.regles.coupe(&octets, reste) {
                Some(i) => break (octets, i),
                // Un evenement plus long que le lot part entier.
                None if reste => n *= 2,
                None => return Ok(None),
            }
        };
        octets.truncate(coupe);
        let lus = p.octets + octets.len() as u64;
        let position = if archive {
            let t = tete(fichier, l.tete.min(lus))?;
            Position {
                octets: lus,
                tete: t.len() as u64,
                empreinte: empreinte(&l.sel, &t),
                fin: 0,
            }
        } else {
            self.position_a(fichier, lus, l)?
        };
        Ok(Some(Morceau {
            fichier: fichier.to_path_buf(),
            octets,
            texte,
            modifie: Some(modifie),
            debut: p.octets == 0,
            position,
        }))
    }

    fn position_a(&self, fichier: &Path, octets: u64, l: &Lecture) -> std::io::Result<Position> {
        let t = lire(fichier, 0, l.tete.min(octets))?;
        let n = FIN.min(octets);
        Ok(Position {
            octets,
            tete: t.len() as u64,
            empreinte: empreinte(&l.sel, &t),
            fin: empreinte("", &lire(fichier, octets - n, n)?),
        })
    }

    /// Enregistre qu'un morceau a ete livre.
    fn livre(&mut self, m: Morceau) -> Result<()> {
        // Le nom a change de fichier (rotation) : la position de l'ancien
        // reste connue, pour le retrouver sous son nouveau nom.
        let avant = m.position.octets - m.octets.len() as u64;
        if let Some(p) = self.positions.get(&m.fichier).filter(|p| p.octets != avant) {
            let ancien = format!("{}#{:016x}", m.fichier.display(), p.empreinte);
            let p = p.clone();
            self.noter(ancien.into(), Some(p))?;
        }
        if let Some(a) = self.archives.get_mut(&m.fichier) {
            a.tampon.drain(..m.octets.len());
            a.debut = m.position.octets;
        }
        self.noter(m.fichier, Some(m.position))
    }

    /// Le fichier est-il lu et livre en entier ?
    fn fini(&self, fichier: &Path, repos: Duration) -> bool {
        let Some(fini) = self.finis.get(fichier) else {
            return false;
        };
        self.positions.contains_key(fichier)
            && fini.1.elapsed().is_ok_and(|d| d >= repos)
            && std::fs::metadata(fichier)
                .and_then(|m| Ok((m.len(), m.modified()?)))
                .is_ok_and(|etat| etat == *fini)
    }
}

fn parcourir(
    dir: &Path,
    m: &Moniteur,
    recursif: bool,
    vus: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) {
    let Ok(entrees) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entrees.flatten() {
        let Ok(t) = e.file_type() else { continue };
        let chemin = e.path();
        // `[batch://]` supprime : il ne sort jamais du repertoire designe.
        if t.is_symlink() && (m.detruire || !m.follow_symlink) {
            continue;
        }
        if t.is_dir() || t.is_symlink() && chemin.is_dir() {
            // Un lien vers un repertoire parent bouclerait sans fin.
            let neuf = !t.is_symlink() || chemin.canonicalize().is_ok_and(|c| vus.insert(c));
            if recursif && neuf {
                parcourir(&chemin, m, recursif, vus, out);
            }
        } else if chemin.is_file() {
            out.push(chemin);
        }
    }
}

/// Fichiers designes par un moniteur.
fn designes(m: &Moniteur) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut vus = HashSet::new();
    let base = match m.base() {
        "" => Path::new("."),
        b => Path::new(b),
    };
    vus.extend(base.canonicalize());
    if m.base() != m.chemin {
        parcourir(base, m, true, &mut vus, &mut out);
        // Un motif designe un fichier, ou un repertoire entier.
        let motif = m.chemin.replace('\\', "/");
        let motif = motif.trim_end_matches('/');
        let dessous = format!("{motif}/{}", if m.recursive { "..." } else { "*" });
        out.retain(|f| {
            let f = f.to_string_lossy().replace('\\', "/");
            suit_motif(motif, &f) || suit_motif(&dessous, &f)
        });
    } else if base.is_dir() {
        parcourir(base, m, m.recursive, &mut vus, &mut out);
    } else if !(m.detruire && base.is_symlink()) {
        out.push(base.to_path_buf());
    }
    let suit = |r: &fancy_regex::Regex, f: &str| r.is_match(f).unwrap_or(false);
    out.retain(|f| {
        let f = f.to_string_lossy();
        m.whitelist.as_ref().is_none_or(|r| suit(r, &f))
            && !m.blacklist.as_ref().is_some_and(|r| suit(r, &f))
    });
    out.sort();
    out
}

/// Refus propre a ces donnees : les autres fichiers continuent.
#[derive(Debug)]
pub struct Refus(pub String);

impl std::fmt::Display for Refus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Refus {}

/// Nombre de fichiers que designe chaque chemin surveille, au dernier tour.
pub(super) type Comptes = Arc<Mutex<HashMap<String, usize>>>;

/// La boucle de lecture de tous les moniteurs.
pub struct Surveillance {
    moniteurs: Vec<Moniteur>,
    guetteur: Guetteur,
    analyse: Analyse,
    regles: HashMap<EventMeta, Arc<Regles>>,
    /// Debut de l'attente d'un lot incomplet.
    attentes: HashMap<PathBuf, Instant>,
    /// Lignes du journal des positions, chacune avec le jalon qu'elle attend.
    livrees: VecDeque<(Vec<u64>, Vec<u8>)>,
    /// Fichiers finis, supprimes une fois ce jalon acquis.
    a_supprimer: HashMap<PathBuf, Vec<u64>>,
    /// `ignoreOlderThan` : ecartes jusqu'au prochain demarrage.
    ignores: HashSet<PathBuf>,
    /// Erreurs deja signalees, une fois par fichier.
    signales: HashSet<PathBuf>,
    pub(super) comptes: Comptes,
}

/// Ce qu'un tour a trouve.
#[derive(Debug, PartialEq)]
enum Tour {
    Calme,
    /// Il reste sans doute a lire.
    Plein,
    /// La sortie ne repond pas.
    Panne,
}

impl Surveillance {
    pub fn new(moniteurs: Vec<Moniteur>, guetteur: Guetteur, analyse: Analyse) -> Surveillance {
        Surveillance {
            moniteurs,
            guetteur,
            analyse,
            regles: HashMap::new(),
            attentes: HashMap::new(),
            livrees: VecDeque::new(),
            a_supprimer: HashMap::new(),
            ignores: HashSet::new(),
            signales: HashSet::new(),
            comptes: Comptes::default(),
        }
    }

    pub(super) fn suivre(mut self, sortie: &dyn Sortie, arret: &Arret) {
        let mut panne = TOUR;
        while !arret.demande() {
            let pause = match self.tour(sortie, arret) {
                Tour::Plein => Duration::ZERO,
                Tour::Calme => TOUR,
                Tour::Panne => {
                    let p = panne;
                    panne = (panne * 2).min(Duration::from_secs(30));
                    arret.dormir(p);
                    continue;
                }
            };
            panne = TOUR;
            arret.dormir(pause);
        }
    }

    /// Un tour : un lot par fichier. Les positions ne sont ecrites qu'une fois
    /// les evenements a l'abri : un arret brutal les fait relire, sans perte.
    fn tour(&mut self, sortie: &dyn Sortie, arret: &Arret) -> Tour {
        let tour = self.lire_les_lots(sortie, arret);
        if !self.guetteur.a_graver.is_empty() {
            let lignes = std::mem::take(&mut self.guetteur.a_graver);
            self.livrees.push_back((sortie.jalon(), lignes));
        }
        match self.graver_l_acquis(sortie) {
            Ok(()) => tour,
            Err(e) => {
                tracing::warn!("positions non enregistrees : {e:#}");
                Tour::Panne
            }
        }
    }

    /// Grave les positions dont le contenu est a l'abri.
    fn graver_l_acquis(&mut self, sortie: &dyn Sortie) -> Result<()> {
        // Une fois le dernier jalon acquis, les autres le sont.
        let mut n = match self.livrees.back() {
            None => return Ok(()),
            Some((j, _)) if sortie.acquis(j)? => self.livrees.len(),
            Some(_) => 0,
        };
        if n == 0 {
            while n + 1 < self.livrees.len() && sortie.acquis(&self.livrees[n].0)? {
                n += 1;
            }
        }
        if n == 0 {
            return Ok(());
        }
        let lignes: Vec<u8> = self
            .livrees
            .iter()
            .take(n)
            .flat_map(|l| l.1.clone())
            .collect();
        self.guetteur.graver(&lignes, n == self.livrees.len())?;
        self.livrees.drain(..n);
        Ok(())
    }

    fn lire_les_lots(&mut self, sortie: &dyn Sortie, arret: &Arret) -> Tour {
        let mut plein = false;
        let mut vus = HashSet::new();
        for m in self.moniteurs.clone() {
            let fichiers = designes(&m);
            let n = fichiers.iter().filter(|f| f.is_file()).count();
            self.comptes.lock().unwrap().insert(m.chemin.clone(), n);
            for fichier in fichiers {
                if arret.demande() {
                    return Tour::Calme;
                }
                if self.ignores.contains(&fichier) || !vus.insert(fichier.clone()) {
                    continue;
                }
                match self.fichier(&m, &fichier, sortie) {
                    Ok(complet) => {
                        self.signales.remove(&fichier);
                        plein |= complet;
                    }
                    Err(e) => {
                        let io = e.downcast_ref::<std::io::Error>();
                        if io.is_some_and(|e| e.kind() == ErrorKind::NotFound) {
                            continue;
                        }
                        let texte = format!("{} : {e:#}", fichier.display());
                        if self.signales.insert(fichier) {
                            tracing::warn!("{texte}");
                        }
                        if io.is_none() && !e.is::<Refus>() {
                            return Tour::Panne;
                        }
                    }
                }
            }
        }
        self.attentes.retain(|f, _| vus.contains(f));
        if plein {
            Tour::Plein
        } else {
            Tour::Calme
        }
    }

    /// Lit et livre un lot d'un fichier. Vrai s'il en reste sans doute.
    fn fichier(&mut self, m: &Moniteur, fichier: &Path, sortie: &dyn Sortie) -> Result<bool> {
        if let Some(max) = m.ignore_older_than {
            let age = std::fs::metadata(fichier)?.modified()?.elapsed();
            if age.unwrap_or_default() > max {
                self.ignores.insert(fichier.to_path_buf());
                return Ok(false);
            }
        }
        let meta = m.meta(fichier, &self.analyse);
        if self.regles.len() > 10_000 {
            self.regles.clear();
        }
        let regles = match self.regles.get(&meta) {
            Some(r) => r.clone(),
            None => {
                let r = Arc::new(self.analyse.pour(&meta));
                self.regles.insert(meta.clone(), r.clone());
                r
            }
        };
        let lecture = Lecture {
            max: sortie.taille_lot() as u64,
            sel: match m.crc_salt.as_str() {
                "<SOURCE>" => fichier.to_string_lossy().into_owned(),
                s => s.to_string(),
            },
            tete: m.init_crc_length,
            repos: m.repos,
            follow_tail: m.follow_tail,
            regles: &regles,
        };
        let Some(morceau) = self.guetteur.nouveau(fichier, &lecture)? else {
            if m.detruire && self.guetteur.fini(fichier, m.repos) {
                let jalon = self.a_supprimer.entry(fichier.to_path_buf());
                if !sortie.acquis(jalon.or_insert_with(|| sortie.jalon()))? {
                    return Ok(false);
                }
                self.a_supprimer.remove(fichier);
                std::fs::remove_file(fichier)?;
                tracing::info!("{} lu et supprime", fichier.display());
                self.guetteur.noter(fichier.to_path_buf(), None)?;
                self.guetteur.finis.remove(fichier);
            }
            return Ok(false);
        };
        self.a_supprimer.remove(fichier);
        // Un lot incomplet attend la suite, au plus `batchTimeout`.
        let complet = morceau.octets.len() * 2 >= sortie.taille_lot();
        let depuis = *self
            .attentes
            .entry(fichier.to_path_buf())
            .or_insert_with(Instant::now);
        if !complet && depuis.elapsed() < sortie.attente() {
            return Ok(false);
        }
        let mut texte = regles.decoder(&morceau.octets[..morceau.texte], morceau.debut);
        if !morceau.debut {
            // L'indexeur a besoin des noms de colonnes dans chaque envoi.
            let debut = tete(fichier, 65_536)?;
            if let Some(noms) = regles.entete(&regles.decoder(&debut, true)) {
                texte = noms + &texte;
            }
        }
        let d = Donnees {
            meta,
            texte,
            modifie: morceau
                .modifie
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64),
            ..Default::default()
        };
        if !d.texte.trim().is_empty() {
            sortie.envoyer(&d)?;
        }
        self.attentes.remove(fichier);
        if let Err(e) = self.guetteur.livre(morceau) {
            tracing::error!("{e:#} : ces donnees seront renvoyees");
        }
        Ok(complet)
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, lire as lire_conf, Recus};
    use super::*;
    use crate::config::parse_conf;

    fn ajouter(f: &Path, t: &[u8]) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(f)
            .unwrap();
        f.write_all(t).unwrap();
    }

    fn vieillir(f: &Path, secondes: u64) {
        let f = std::fs::File::options().write(true).open(f).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(secondes))
            .unwrap();
    }

    fn compresser(f: &Path, t: &[u8]) {
        let f = std::fs::File::create(f).unwrap();
        let mut e = flate2::write::GzEncoder::new(f, Default::default());
        e.write_all(t).unwrap();
        e.finish().unwrap();
    }

    /// Un repertoire surveille et ce qui en a ete livre.
    struct Essai {
        dir: PathBuf,
        stanza: String,
        props: String,
        s: Surveillance,
        sortie: Recus,
        arret: Arret,
    }

    impl Essai {
        /// `stanza` : `DIR` y est remplace par le repertoire `log`.
        fn new(nom: &str, stanza: &str, props: &str) -> Essai {
            let dir = dossier(nom);
            std::fs::create_dir_all(dir.join("log")).unwrap();
            let log = dir.join("log").to_string_lossy().into_owned();
            let stanza = stanza.replace("DIR", &log);
            Essai {
                s: Essai::ouvrir(&dir, &stanza, props),
                dir,
                stanza,
                props: props.into(),
                sortie: Recus::default(),
                arret: Arret::default(),
            }
        }

        fn ouvrir(dir: &Path, stanza: &str, props: &str) -> Surveillance {
            let e = lire_conf(&dir.join("etc"), stanza);
            assert_eq!(e.moniteurs.len(), 1, "{stanza}");
            Surveillance::new(
                e.moniteurs,
                Guetteur::ouvrir(dir).unwrap(),
                Analyse::new(parse_conf(props), Default::default()),
            )
        }

        fn redemarrer(&mut self) {
            self.s = Essai::ouvrir(&self.dir, &self.stanza, &self.props);
        }

        fn log(&self, nom: &str) -> PathBuf {
            self.dir.join("log").join(nom)
        }

        fn ajouter(&self, nom: &str, t: &str) {
            ajouter(&self.log(nom), t.as_bytes());
        }

        /// Lit tout, et rend les textes livres.
        fn lus(&mut self) -> Vec<String> {
            for _ in 0..4 {
                while self.s.tour(&self.sortie, &self.arret) == Tour::Plein {}
            }
            let l = std::mem::take(&mut *self.sortie.recus.lock().unwrap());
            l.into_iter().map(|d| d.texte).collect()
        }

        fn metas(&mut self) -> Vec<EventMeta> {
            self.s.tour(&self.sortie, &self.arret);
            let l = std::mem::take(&mut *self.sortie.recus.lock().unwrap());
            l.into_iter().map(|d| d.meta).collect()
        }
    }

    #[test]
    fn seules_les_lignes_entieres_et_nouvelles_partent() {
        let mut e = Essai::new("lignes", "[monitor://DIR]\n", "");
        ajouter(&e.log("a.log"), b"un\n\xE9\ntr");
        assert_eq!(e.lus(), ["un\n\\xE9\n"]);
        assert!(e.lus().is_empty());
        e.ajouter("a.log", "ois\n");
        // La position survit a un redemarrage.
        e.redemarrer();
        assert_eq!(e.lus(), ["trois\n"]);
        e.redemarrer();
        assert!(e.lus().is_empty());
        // Une derniere ligne sans fin part quand le fichier ne bouge plus.
        e.ajouter("a.log", "fin");
        assert!(e.lus().is_empty());
        vieillir(&e.log("a.log"), 10);
        assert_eq!(e.lus(), ["fin"]);
    }

    #[test]
    fn une_panne_ne_perd_ni_ne_repete_rien() {
        let mut e = Essai::new("panne", "[monitor://DIR]\n", "");
        e.ajouter("a.log", "un\n");
        e.sortie.refus = 3.into();
        for _ in 0..3 {
            assert_eq!(e.s.tour(&e.sortie, &e.arret), Tour::Panne);
        }
        e.ajouter("a.log", "deux\n");
        e.redemarrer();
        assert_eq!(e.lus(), ["un\ndeux\n"]);
    }

    #[test]
    fn un_journal_coupe_garde_les_positions_precedentes() {
        let mut e = Essai::new("journal", "[monitor://DIR]\n", "");
        e.ajouter("a.log", "un\n");
        e.ajouter("b.log", "deux\n");
        assert_eq!(e.lus().len(), 2);
        ajouter(
            &e.dir.join("fishbucket/positions.jsonl"),
            b"{\"fichier\":\"x",
        );
        e.redemarrer();
        assert!(e.lus().is_empty());
        e.ajouter("b.log", "trois\n");
        assert_eq!(e.lus(), ["trois\n"]);
        e.redemarrer();
        assert!(e.lus().is_empty());
    }

    #[test]
    fn une_rotation_ne_relit_pas_l_ancien_fichier() {
        let mut e = Essai::new("rotation", "[monitor://DIR/a.log*]\n", "");
        e.ajouter("a.log", "un\ndeux\n");
        assert_eq!(e.lus(), ["un\ndeux\n"]);
        // Des lignes ecrites juste avant la rotation ne sont pas perdues.
        e.ajouter("a.log", "trois\n");
        std::fs::rename(e.log("a.log"), e.log("a.log.1")).unwrap();
        e.ajouter("a.log", "neuf\n");
        let mut lus = e.lus();
        lus.sort();
        assert_eq!(lus, ["neuf\n", "trois\n"]);
        // Une seconde rotation, l'ancien fichier compresse.
        compresser(&e.log("a.log.2.gz"), b"un\ndeux\ntrois\n");
        vieillir(&e.log("a.log.2.gz"), 10);
        std::fs::remove_file(e.log("a.log.1")).unwrap();
        std::fs::rename(e.log("a.log"), e.log("a.log.1")).unwrap();
        e.ajouter("a.log", "encore\n");
        assert_eq!(e.lus(), ["encore\n"]);
    }

    #[test]
    fn un_fichier_tronque_ou_reecrit_est_relu() {
        let mut e = Essai::new("tronque", "[monitor://DIR]\n", "");
        e.ajouter("a.log", "un\ndeux\n");
        assert_eq!(e.lus(), ["un\ndeux\n"]);
        // Comme `copytruncate`.
        std::fs::write(e.log("a.log"), "").unwrap();
        assert!(e.lus().is_empty());
        e.ajouter("a.log", "x\n");
        assert_eq!(e.lus(), ["x\n"]);
        std::fs::write(e.log("a.log"), "autre contenu\nplus long\n").unwrap();
        assert_eq!(e.lus(), ["autre contenu\nplus long\n"]);
    }

    #[test]
    fn deux_fichiers_de_meme_debut_se_distinguent() {
        let entete = format!("{}\n", "#".repeat(300));
        let lire = |nom: &str, reglage: &str| {
            let mut e = Essai::new(nom, &format!("[monitor://DIR]\n{reglage}\n"), "");
            e.ajouter("a.log", &format!("{entete}aaa\n"));
            e.ajouter("b.log", &format!("{entete}bbb\n"));
            e.lus().len()
        };
        // La tete seule les confond, mais pas la fin deja lue.
        assert_eq!(lire("crc", ""), 2);
        assert_eq!(lire("crc-sel", "crcSalt = <SOURCE>"), 2);
        assert_eq!(lire("crc-long", "initCrcLength = 1024"), 2);
        // Une copie exacte n'est lue qu'une fois, sauf avec `crcSalt`.
        let copie = |nom: &str, reglage: &str| {
            let mut e = Essai::new(nom, &format!("[monitor://DIR]\n{reglage}\n"), "");
            e.ajouter("a.log", &entete);
            e.ajouter("b.log", &entete);
            e.lus().len()
        };
        assert_eq!(copie("copie", ""), 1);
        assert_eq!(copie("copie-sel", "crcSalt = <SOURCE>"), 2);
    }

    #[test]
    fn un_lot_est_borne_sans_couper_d_evenement() {
        let props = "[default]\nSHOULD_LINEMERGE = false\n";
        let mut e = Essai::new("borne", "[monitor://DIR]\n", props);
        e.sortie.lot = 11;
        e.ajouter("a.log", "aaaa\nbbbb\ncccccccccccc\n");
        assert_eq!(e.lus(), ["aaaa\nbbbb\n", "cccccccccccc\n"]);
        let mut e = Essai::new("borne-date", "[monitor://DIR]\n", "");
        e.sortie.lot = 60;
        let (un, deux) = (
            "2026-12-26 10:00:00 un\n  at x\n  at y\n  at z\n  at a\n  at b\n",
            "2026-12-26 10:00:01 deux\n",
        );
        e.ajouter("a.log", &format!("{un}{deux}"));
        // Le separateur n'est pas envoye.
        assert_eq!(e.lus(), [un.trim_end(), deux]);
        // La derniere pile d'appels attend sa suite.
        let props = "[default]\nLINE_BREAKER = (;)\nSHOULD_LINEMERGE = 0\n";
        let mut e = Essai::new("borne-separateur", "[monitor://DIR]\n", props);
        e.ajouter("a.log", "a;b;c");
        assert_eq!(e.lus(), ["a;b"]);
        vieillir(&e.log("a.log"), 10);
        assert_eq!(e.lus(), ["c"]);
    }

    #[test]
    fn les_colonnes_accompagnent_chaque_morceau() {
        let props = "[default]\nINDEXED_EXTRACTIONS = csv\n";
        let mut e = Essai::new("colonnes", "[monitor://DIR]\n", props);
        e.ajouter("a.csv", "nom,n\na,1\n\"b\nc\",");
        assert_eq!(e.lus(), ["nom,n\na,1\n"]);
        e.ajouter("a.csv", "2\n");
        assert_eq!(e.lus(), ["nom,n\n\"b\nc\",2\n"]);
    }

    #[test]
    fn un_chemin_designe_des_fichiers() {
        let d = dossier("motif");
        std::fs::create_dir_all(d.join("log/x/y")).unwrap();
        for f in ["a.log", "a.gz", "x/b.log", "x/y/c.log", "x/y/d.txt"] {
            ajouter(&d.join("log").join(f), b"l\n");
        }
        let noms = |suite: &str, reglages: &str| -> Vec<String> {
            let c = format!(
                "[monitor://{}{suite}]\n{reglages}\n",
                d.join("log").display()
            );
            let e = lire_conf(&d.join("etc"), &c);
            designes(&e.moniteurs[0])
                .iter()
                .map(|f| f.file_name().unwrap().to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(noms("/*.log", ""), ["a.log"]);
        assert_eq!(noms("/.../*.log", ""), ["b.log", "c.log"]);
        assert_eq!(noms("/x*", ""), ["b.log", "c.log", "d.txt"]);
        assert_eq!(noms("/a.gz", ""), ["a.gz"]);
        assert_eq!(noms("", "recursive = false"), ["a.gz", "a.log"]);
        assert_eq!(noms("", "blacklist = gz$|\\by\\b"), ["a.log", "b.log"]);
        assert_eq!(noms("", "whitelist = \\.log$"), ["a.log", "b.log", "c.log"]);
        // La liste noire l'emporte.
        assert_eq!(
            noms("", "whitelist = \\.log$\nblacklist = b\\.log"),
            ["a.log", "c.log"]
        );
    }

    #[test]
    fn ignore_older_than_et_follow_tail_ecartent_l_ancien() {
        let mut e = Essai::new("ages", "[monitor://DIR]\nignoreOlderThan = 1d\n", "");
        e.ajouter("vieux.log", "vieux\n");
        vieillir(&e.log("vieux.log"), 100_000);
        e.ajouter("neuf.log", "neuf\n");
        assert_eq!(e.lus(), ["neuf\n"]);
        // Il reste ecarte jusqu'au redemarrage, meme modifie.
        e.ajouter("vieux.log", "suite\n");
        assert!(e.lus().is_empty());
        e.redemarrer();
        assert_eq!(e.lus(), ["vieux\nsuite\n"]);

        let mut e = Essai::new("queue", "[monitor://DIR]\nfollowTail = 1\n", "");
        e.ajouter("a.log", "ancien\n");
        assert!(e.lus().is_empty());
        e.ajouter("a.log", "nouveau\n");
        assert_eq!(e.lus(), ["nouveau\n"]);
    }

    #[test]
    fn host_et_sourcetype_viennent_du_chemin() {
        let un = |nom: &str, reglages: &str, props: &str| {
            let mut e = Essai::new(nom, &format!("[monitor://DIR]\n{reglages}\n"), props);
            e.ajouter("web01-acces.log", "x\n");
            let m = e.metas().remove(0);
            (m.host, m.sourcetype)
        };
        let paire = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(un("host", "", ""), paire("srv", "web01-acces"));
        assert_eq!(
            un("host-regex", "host_regex = (web\\d+)", ""),
            paire("web01", "web01-acces")
        );
        // Le segment l'emporte sur l'expression.
        let segments = dossier("host-segment").join("log");
        let n = segments
            .to_string_lossy()
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && !s.ends_with(':'))
            .count();
        assert_eq!(
            un(
                "host-segment",
                &format!("host_segment = {n}\nhost_regex = (web)"),
                ""
            )
            .0,
            "log"
        );
        let props = "[source::...acces.log]\nsourcetype = acces\n";
        assert_eq!(un("type", "", props).1, "acces");
        assert_eq!(un("type-fixe", "sourcetype = s", props).1, "s");
        assert_eq!(segment("C:\\a\\b.log", 1).as_deref(), Some("a"));
        assert_eq!(segment("/a/b.log", 3), None);
    }

    #[test]
    fn une_archive_est_lue_decompressee() {
        let mut e = Essai::new(
            "archive",
            "[monitor://DIR]\n",
            "[default]\nSHOULD_LINEMERGE=0\n",
        );
        e.sortie.lot = 10;
        compresser(&e.log("a.log.gz"), b"aaaa\nbbbb\ncccc\nfin");
        // Une archive ne se lit qu'une fois ecrite.
        assert!(e.lus().is_empty());
        vieillir(&e.log("a.log.gz"), 10);
        assert_eq!(e.lus().concat(), "aaaa\nbbbb\ncccc\nfin");
        e.redemarrer();
        assert!(e.lus().is_empty());
        // Un contenu casse est signale, sans bloquer les autres fichiers.
        std::fs::write(e.log("0.gz"), "pas une archive").unwrap();
        vieillir(&e.log("0.gz"), 10);
        e.ajouter("b.log", "suite\n");
        assert_eq!(e.lus(), ["suite\n"]);
    }

    #[test]
    fn un_fichier_binaire_est_ignore() {
        let mut e = Essai::new("binaire", "[monitor://DIR]\n", "");
        ajouter(&e.log("a.log"), b"MZ\0\0\x01\n");
        assert!(e.lus().is_empty());
        let props = "[default]\nNO_BINARY_CHECK = 1\n";
        let mut e = Essai::new("binaire-permis", "[monitor://DIR]\n", props);
        ajouter(&e.log("a.log"), b"a\0b\n");
        assert_eq!(e.lus(), ["a\\x00b\n"]);
        let mut e = Essai::new(
            "utf16",
            "[monitor://DIR]\n",
            "[default]\nCHARSET = UTF-16LE\n",
        );
        let octets = |t: &str| {
            t.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        ajouter(&e.log("a.log"), &octets("\u{feff}é1\nde"));
        assert_eq!(e.lus(), ["é1\n"]);
        ajouter(&e.log("a.log"), &octets("ux\n"));
        assert_eq!(e.lus(), ["deux\n"]);
    }

    #[test]
    fn un_arret_brutal_fait_relire_ce_qui_n_etait_pas_a_l_abri() {
        let mut e = Essai::new("arret-brutal", "[monitor://DIR]\n", "");
        e.ajouter("a.log", "un\n");
        assert_eq!(e.lus(), ["un\n"]);
        e.sortie.fragile = true;
        e.ajouter("a.log", "deux\n");
        assert_eq!(e.lus(), ["deux\n"]);
        e.redemarrer();
        e.sortie.fragile = false;
        assert_eq!(e.lus(), ["deux\n"]);
        e.redemarrer();
        assert!(e.lus().is_empty());
    }

    #[test]
    fn batch_ne_supprime_que_ce_qui_est_livre() {
        let stanza = "[batch://DIR]\nmove_policy = sinkhole\nwhitelist = \\.log$\n";
        let mut e = Essai::new("batch", stanza, "");
        e.ajouter("a.log", "un\n");
        e.ajouter("garde.txt", "x\n");
        // Un fichier encore ecrit reste la, meme lu.
        assert_eq!(e.lus(), ["un\n"]);
        assert!(e.log("a.log").exists());
        e.ajouter("a.log", "deux");
        vieillir(&e.log("a.log"), 10);
        // Une sortie en panne ne perd rien.
        e.sortie.refus = 1.into();
        assert_eq!(e.s.tour(&e.sortie, &e.arret), Tour::Panne);
        assert!(e.log("a.log").exists());
        // Ni un index qui n'a rien enregistre.
        e.sortie.fragile = true;
        assert_eq!(e.s.tour(&e.sortie, &e.arret), Tour::Panne);
        assert_eq!(e.s.tour(&e.sortie, &e.arret), Tour::Panne);
        assert!(e.log("a.log").exists());
        e.sortie.fragile = false;
        assert_eq!(e.lus(), ["deux"]);
        assert!(!e.log("a.log").exists());
        assert!(e.log("garde.txt").exists());
        // Un nouveau fichier de meme contenu est lu a son tour.
        e.ajouter("a.log", "un\n");
        vieillir(&e.log("a.log"), 10);
        assert_eq!(e.lus(), ["un\n"]);
        assert!(!e.log("a.log").exists());
        // Sans `move_policy`, l'entree est refusee : rien n'est supprime.
        let c = lire_conf(&e.dir.join("etc"), "[batch:///x]\n");
        assert!(c.moniteurs.is_empty());
        // Et `[monitor://]` ne supprime jamais.
        let mut e = Essai::new("pas-batch", "[monitor://DIR]\nmove_policy = sinkhole\n", "");
        e.ajouter("a.log", "un\n");
        vieillir(&e.log("a.log"), 10);
        assert_eq!(e.lus(), ["un\n"]);
        assert!(e.log("a.log").exists());
    }
}

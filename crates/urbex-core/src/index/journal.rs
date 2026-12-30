//! Journal of a hot bucket: the events handed to tantivy but not committed yet. A
//! writer that goes down, or a brutal stop, is caught up by reading it again.
//!
//! Each commit opens a new journal and notes its number in the index metadata:
//! what precedes that number is already in the index.
//!
//! It also notes the number of documents. If `meta.json` resists writing, the
//! commit fails, but tantivy keeps its segments in memory: a merge that ends then
//! records them under the old number. Extra documents say that the start of the
//! journal is already in the index.

use crate::event::Event;
use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

/// Bytes kept in memory before a write.
const TAMPON: usize = 256 * 1024;

const PREFIXE: &str = "journal.";

pub(super) struct Journal {
    dossier: PathBuf,
    pub numero: u64,
    fichier: Option<File>,
    /// Valid bytes of the file; what follows is a missed write.
    longueur: u64,
    tampon: Vec<u8>,
    synchronise: bool,
    /// Write to disk in progress, in its thread.
    en_cours: Option<JoinHandle<std::io::Result<()>>>,
}

/// What a commit notes: the journal that follows it and the documents of the index.
pub(super) fn marque(numero: u64, docs: u64) -> String {
    format!("journal {numero} docs {docs}")
}

/// Number of the journal to read again, and number of events to skip in it because
/// the index, which has `docs` documents, already holds them.
pub(super) fn reprise(marque: Option<&str>, dossier: &Path, docs: u64) -> (u64, u64) {
    let note = marque.and_then(|m| m.strip_prefix("journal "));
    let mut mots = note.unwrap_or_default().split(' ');
    if let Some(numero) = mots.next().and_then(|m| m.parse().ok()) {
        // An older index does not note its documents.
        let notes = mots.nth(1).and_then(|m| m.parse().ok()).unwrap_or(docs);
        return (numero, docs.saturating_sub(notes));
    }
    // No commit noted. A new bucket starts at journal 1: a journal 0 comes from a
    // version that noted nothing, as does an index without journal.
    match presents(dossier).first() {
        None if docs == 0 => (1, 0),
        None | Some(0) => (0, 0),
        Some(n) => (*n, docs),
    }
}

/// Journals of a directory, in order.
pub(super) fn presents(dossier: &Path) -> Vec<u64> {
    let entrees = std::fs::read_dir(dossier).into_iter().flatten().flatten();
    let mut l: Vec<u64> = entrees
        .filter_map(|e| {
            let nom = e.file_name();
            nom.to_str()?.strip_prefix(PREFIXE)?.parse().ok()
        })
        .collect();
    l.sort_unstable();
    l
}

fn controle(octets: &[u8]) -> u32 {
    crate::cluster::hash64(octets) as u32
}

/// Bit of the size of a compressed block; without it, a single event as JSON.
const COMPRESSE: u32 = 1 << 31;

/// Events as the journal writes them: size, checksum, then their JSON objects one
/// after the other. A block reads entirely or not at all.
pub(super) fn bloc(events: &[Event]) -> Result<Vec<u8>> {
    let mut corps = Vec::with_capacity(events.iter().map(|e| e.raw.len() + 200).sum());
    for e in events {
        serde_json::to_writer(&mut corps, e)?;
    }
    let mut marque = 0;
    if events.len() > 1 {
        corps = lz4_flex::compress_prepend_size(&corps);
        marque = COMPRESSE;
    }
    let taille = u32::try_from(corps.len())?;
    anyhow::ensure!(taille < COMPRESSE, "evenements trop gros pour le journal");
    let mut l = Vec::with_capacity(corps.len() + 8);
    l.extend_from_slice(&(taille | marque).to_le_bytes());
    l.extend_from_slice(&controle(&corps).to_le_bytes());
    l.extend_from_slice(&corps);
    Ok(l)
}

/// Events of a block whose checksum is good.
fn ouvrir(corps: Vec<u8>, compresse: bool) -> Option<Vec<Event>> {
    let corps = if compresse {
        lz4_flex::decompress_size_prepended(&corps).ok()?
    } else {
        corps
    };
    let lus = serde_json::Deserializer::from_slice(&corps).into_iter();
    lus.collect::<Result<_, _>>().ok()
}

impl Journal {
    pub fn new(dossier: &Path) -> Journal {
        Journal {
            dossier: dossier.to_path_buf(),
            numero: 0,
            fichier: None,
            longueur: 0,
            tampon: Vec::new(),
            synchronise: true,
            en_cours: None,
        }
    }

    fn chemin(&self, numero: u64) -> PathBuf {
        self.dossier.join(format!("{PREFIXE}{numero}"))
    }

    /// Adds a block. On error, it is not there.
    pub fn ajouter(&mut self, bloc: &[u8]) -> Result<()> {
        let debut = self.tampon.len();
        self.tampon.extend_from_slice(bloc);
        if self.tampon.len() >= TAMPON {
            if let Err(e) = self.vider() {
                self.tampon.truncate(debut);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Hands the buffer to the system: a stop of the process no longer loses it.
    pub fn vider(&mut self) -> Result<()> {
        if self.tampon.is_empty() {
            return Ok(());
        }
        let chemin = self.chemin(self.numero);
        let f = match &mut self.fichier {
            Some(f) => f,
            vide => {
                let f = File::options()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&chemin)
                    .with_context(|| format!("ouverture de {}", chemin.display()))?;
                // Its name must survive a power cut as much as its content.
                #[cfg(unix)]
                File::open(&self.dossier)?.sync_all()?;
                vide.insert(f)
            }
        };
        self.synchronise = false;
        f.seek(SeekFrom::Start(self.longueur))?;
        f.write_all(&self.tampon)
            .with_context(|| format!("ecriture de {}", chemin.display()))?;
        self.longueur += self.tampon.len() as u64;
        self.tampon.clear();
        Ok(())
    }

    /// Waits until everything is on disk: a power cut no longer loses it.
    pub fn synchroniser(&mut self) -> Result<()> {
        // En cas d'echec, `synchronise` redevient faux : on recommence.
        let _ = self.attendre();
        self.vider()?;
        if let Some(f) = self.fichier.as_ref().filter(|_| !self.synchronise) {
            f.sync_data()?;
        }
        self.synchronise = true;
        Ok(())
    }

    /// Like `synchroniser`, without waiting for the end; the next time waits for it.
    pub fn lancer_la_synchronisation(&mut self) -> Result<()> {
        if let Err(e) = self.attendre() {
            // What was not guaranteed is here, or the error goes up.
            tracing::debug!("{} : {e:#}", self.dossier.display());
            return self.synchroniser();
        }
        self.vider()?;
        if let Some(f) = self.fichier.as_ref().filter(|_| !self.synchronise) {
            let f = f.try_clone()?;
            self.en_cours = Some(std::thread::spawn(move || f.sync_data()));
            self.synchronise = true;
        }
        Ok(())
    }

    fn attendre(&mut self) -> Result<()> {
        let issue = self.en_cours.take().map(JoinHandle::join);
        let reussie = matches!(issue, None | Some(Ok(Ok(()))));
        // A disk error forces starting everything again.
        self.synchronise &= reussie;
        anyhow::ensure!(reussie, "mise sur le disque du journal en echec");
        Ok(())
    }

    /// Goes to journal `numero`: the previous ones are in the index.
    pub fn passer_a(&mut self, numero: u64) {
        // The file must be closed to be erased.
        let _ = self.attendre();
        self.fichier = None;
        self.tampon.clear();
        self.longueur = 0;
        self.synchronise = true;
        self.numero = numero;
        for n in presents(&self.dossier) {
            // A file that resists will be ignored, then erased later.
            if n < numero {
                let _ = std::fs::remove_file(self.chemin(n));
            }
        }
    }

    /// Reads again the events of the journals present, from the current one, and places
    /// itself after them. A damaged end of file is set aside.
    pub fn rejouer(&mut self, mut recevoir: impl FnMut(Event) -> Result<()>) -> Result<()> {
        for n in presents(&self.dossier) {
            if n < self.numero {
                continue;
            }
            let chemin = self.chemin(n);
            let mut f = BufReader::new(File::open(&chemin)?);
            let total = f.get_ref().metadata()?.len();
            let mut lus = 0u64;
            let mut entete = [0u8; 8];
            while total - lus >= 8 {
                f.read_exact(&mut entete)?;
                let [a, b, c, d, reste @ ..] = entete;
                let marquee = u32::from_le_bytes([a, b, c, d]);
                let taille = u64::from(marquee & !COMPRESSE);
                if taille > total - lus - 8 {
                    break;
                }
                let mut corps = vec![0; taille as usize];
                f.read_exact(&mut corps)?;
                if controle(&corps) != u32::from_le_bytes(reste) {
                    break;
                }
                let Some(events) = ouvrir(corps, marquee & COMPRESSE != 0) else {
                    break;
                };
                events.into_iter().try_for_each(&mut recevoir)?;
                lus += 8 + taille;
            }
            if lus < total {
                tracing::warn!(
                    "{} : {} octets illisibles ecartes",
                    chemin.display(),
                    total - lus
                );
            }
            self.numero = n;
            self.longueur = lus;
            self.fichier = None;
        }
        Ok(())
    }
}

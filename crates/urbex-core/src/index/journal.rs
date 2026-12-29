//! Journal d'un bucket hot : les evenements confies a tantivy mais pas encore
//! commites. Un writer qui tombe, ou un arret brutal, se rattrape en le relisant.
//!
//! Chaque commit ouvre un journal neuf et note son numero dans les metadonnees
//! de l'index : ce qui precede ce numero est deja dans l'index.
//!
//! Il note aussi le nombre de documents. Si `meta.json` resiste a l'ecriture, le
//! commit echoue, mais tantivy garde ses segments en memoire : une fusion qui se
//! termine alors les enregistre sous l'ancien numero. Des documents en trop
//! disent que le debut du journal est deja dans l'index.

use crate::event::Event;
use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

/// Octets gardes en memoire avant une ecriture.
const TAMPON: usize = 256 * 1024;

const PREFIXE: &str = "journal.";

pub(super) struct Journal {
    dossier: PathBuf,
    pub numero: u64,
    fichier: Option<File>,
    /// Octets valides du fichier ; ce qui suit est une ecriture manquee.
    longueur: u64,
    tampon: Vec<u8>,
    synchronise: bool,
    /// Mise sur le disque en cours, dans son fil.
    en_cours: Option<JoinHandle<std::io::Result<()>>>,
}

/// Ce que note un commit : le journal qui le suit et les documents de l'index.
pub(super) fn marque(numero: u64, docs: u64) -> String {
    format!("journal {numero} docs {docs}")
}

/// Numero du journal a relire, et nombre d'evenements a y passer parce que
/// l'index, qui a `docs` documents, les contient deja.
pub(super) fn reprise(marque: Option<&str>, dossier: &Path, docs: u64) -> (u64, u64) {
    let note = marque.and_then(|m| m.strip_prefix("journal "));
    let mut mots = note.unwrap_or_default().split(' ');
    if let Some(numero) = mots.next().and_then(|m| m.parse().ok()) {
        // Un index d'avant ne note pas ses documents.
        let notes = mots.nth(1).and_then(|m| m.parse().ok()).unwrap_or(docs);
        return (numero, docs.saturating_sub(notes));
    }
    // Aucun commit note. Un bucket neuf commence au journal 1 : un journal 0
    // vient d'une version qui ne notait rien, comme un index sans journal.
    match presents(dossier).first() {
        None if docs == 0 => (1, 0),
        None | Some(0) => (0, 0),
        Some(n) => (*n, docs),
    }
}

/// Journaux d'un repertoire, dans l'ordre.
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

/// Bit de la taille d'un bloc compresse ; sans lui, un seul evenement en JSON.
const COMPRESSE: u32 = 1 << 31;

/// Des evenements tels que le journal les ecrit : taille, controle, puis leurs
/// objets JSON a la suite. Un bloc se relit en entier ou pas du tout.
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

/// Evenements d'un bloc dont le controle est bon.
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

    /// Ajoute un bloc. En cas d'erreur, il n'y est pas.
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

    /// Confie le tampon au systeme : un arret du processus ne le perd plus.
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
                // Son nom doit survivre a une panne autant que son contenu.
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

    /// Attend que tout soit sur le disque : une panne de courant ne le perd plus.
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

    /// Comme `synchroniser`, sans attendre la fin ; la fois suivante l'attend.
    pub fn lancer_la_synchronisation(&mut self) -> Result<()> {
        if let Err(e) = self.attendre() {
            // Ce qui n'a pas ete garanti l'est ici, ou l'erreur remonte.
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
        // Une erreur du disque impose de tout recommencer.
        self.synchronise &= reussie;
        anyhow::ensure!(reussie, "mise sur le disque du journal en echec");
        Ok(())
    }

    /// Passe au journal `numero` : les precedents sont dans l'index.
    pub fn passer_a(&mut self, numero: u64) {
        // Le fichier doit etre ferme pour s'effacer.
        let _ = self.attendre();
        self.fichier = None;
        self.tampon.clear();
        self.longueur = 0;
        self.synchronise = true;
        self.numero = numero;
        for n in presents(&self.dossier) {
            // Un fichier qui resiste sera ignore, puis efface plus tard.
            if n < numero {
                let _ = std::fs::remove_file(self.chemin(n));
            }
        }
    }

    /// Relit les evenements des journaux presents, a partir du journal courant,
    /// et se place a leur suite. Une fin de fichier abimee est ecartee.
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

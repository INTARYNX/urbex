//! Journal d'un bucket hot : les evenements confies a tantivy mais pas encore
//! commites. Un writer qui tombe, ou un arret brutal, se rattrape en le relisant.
//!
//! Chaque commit ouvre un journal neuf et note son numero dans les metadonnees
//! de l'index : ce qui precede ce numero est deja dans l'index.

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

/// Numero a noter dans un commit, et sa lecture ; 0 pour un index d'avant.
pub(super) fn marque(numero: u64) -> String {
    format!("journal {numero}")
}

pub(super) fn numero_de(marque: Option<&str>) -> u64 {
    marque
        .and_then(|m| m.strip_prefix("journal ")?.parse().ok())
        .unwrap_or(0)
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

    /// Ajoute un evenement : taille, controle, puis JSON. En cas d'erreur, il
    /// n'y est pas.
    pub fn ajouter(&mut self, e: &Event) -> Result<()> {
        let debut = self.tampon.len();
        self.tampon.extend_from_slice(&[0; 8]);
        let ecrit = serde_json::to_writer(&mut self.tampon, e)
            .map_err(anyhow::Error::from)
            .and_then(|_| {
                let corps = &self.tampon[debut + 8..];
                let (taille, c) = (u32::try_from(corps.len())?, controle(corps));
                self.tampon[debut..debut + 4].copy_from_slice(&taille.to_le_bytes());
                self.tampon[debut + 4..debut + 8].copy_from_slice(&c.to_le_bytes());
                if self.tampon.len() >= TAMPON {
                    self.vider()?;
                }
                Ok(())
            });
        if ecrit.is_err() {
            self.tampon.truncate(debut);
        }
        ecrit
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
                let taille = u64::from(u32::from_le_bytes([a, b, c, d]));
                if taille > total - lus - 8 {
                    break;
                }
                let mut corps = vec![0; taille as usize];
                f.read_exact(&mut corps)?;
                if controle(&corps) != u32::from_le_bytes(reste) {
                    break;
                }
                let Ok(e) = serde_json::from_slice(&corps) else {
                    break;
                };
                recevoir(e)?;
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

//! Surveillance de fichiers, comme `[monitor://]` de Splunk.
//!
//! La position lue dans chaque fichier est gardee sur disque, et n'avance
//! qu'une fois l'envoi accepte : un arret ne perd rien.

use crate::config::Moniteur;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use urbex_core::connaissances::chemin as suit_motif;

/// Octets de tete qui identifient un fichier, comme `initCrcLength`.
const TETE: u64 = 256;
/// Duree sans ecriture avant de prendre une derniere ligne sans fin.
const REPOS: Duration = Duration::from_secs(3);

/// Ce qui a ete lu et livre d'un fichier.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Position {
    octets: u64,
    /// Longueur et empreinte de la tete, pour suivre un fichier renomme.
    tete: u64,
    empreinte: u64,
}

/// Un morceau de fichier, en lignes entieres.
#[derive(Debug)]
pub struct Morceau {
    pub fichier: PathBuf,
    pub octets: Vec<u8>,
    position: Position,
}

pub struct Guetteur {
    registre: PathBuf,
    positions: BTreeMap<PathBuf, Position>,
}

/// FNV-1a : stable d'une version a l'autre.
fn empreinte(octets: &[u8]) -> u64 {
    octets.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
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

impl Position {
    /// Le fichier commence-t-il comme celui de cette position ?
    fn est_celle_de(&self, fichier: &Path) -> bool {
        self.tete > 0
            && lire(fichier, 0, self.tete)
                .is_ok_and(|t| t.len() as u64 == self.tete && empreinte(&t) == self.empreinte)
    }
}

impl Guetteur {
    pub fn ouvrir(data: &Path) -> Result<Guetteur> {
        let registre = data.join("fishbucket").join("positions.json");
        let positions = match std::fs::read(&registre) {
            Ok(t) => serde_json::from_slice(&t)
                .with_context(|| format!("{} est illisible", registre.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e).with_context(|| format!("{}", registre.display())),
        };
        Ok(Guetteur {
            registre,
            positions,
        })
    }

    /// Position d'un fichier : la sienne, ou celle du fichier qu'il etait
    /// avant une rotation.
    fn position(&self, fichier: &Path) -> Position {
        if let Some(p) = self.positions.get(fichier) {
            if p.est_celle_de(fichier) {
                return p.clone();
            }
        }
        self.positions
            .iter()
            .find(|(autre, p)| {
                autre.as_path() != fichier && p.est_celle_de(fichier) && !p.est_celle_de(autre)
            })
            .map(|(_, p)| p.clone())
            .unwrap_or_default()
    }

    /// Lignes nouvelles d'un fichier, `max` octets environ.
    pub fn nouveau(&self, fichier: &Path, max: usize) -> std::io::Result<Option<Morceau>> {
        let meta = std::fs::metadata(fichier)?;
        let mut p = self.position(fichier);
        if meta.len() < p.octets {
            p = Position::default();
        }
        if meta.len() == p.octets {
            return Ok(None);
        }
        let mut n = max as u64;
        let (mut octets, fin) = loop {
            let octets = lire(fichier, p.octets, n)?;
            match octets.iter().rposition(|b| *b == b'\n') {
                Some(i) => break (octets, i + 1),
                // Une ligne plus longue que le lot part entiere.
                None if octets.len() as u64 == n => n *= 2,
                None => {
                    let calme = meta.modified()?.elapsed().unwrap_or_default() >= REPOS;
                    let fin = if calme { octets.len() } else { 0 };
                    break (octets, fin);
                }
            }
        };
        octets.truncate(fin);
        if octets.is_empty() {
            return Ok(None);
        }
        let octets_lus = p.octets + octets.len() as u64;
        let tete = lire(fichier, 0, TETE.min(octets_lus))?;
        Ok(Some(Morceau {
            fichier: fichier.to_path_buf(),
            octets,
            position: Position {
                octets: octets_lus,
                tete: tete.len() as u64,
                empreinte: empreinte(&tete),
            },
        }))
    }

    /// Enregistre qu'un morceau a ete livre.
    pub fn livre(&mut self, m: Morceau) -> Result<()> {
        // Le nom a change de fichier (rotation) : la position de l'ancien
        // reste connue, pour le retrouver sous son nouveau nom.
        if let Some(p) = self.positions.get(&m.fichier) {
            if !p.est_celle_de(&m.fichier) {
                let ancien = format!("{}#{:016x}", m.fichier.display(), p.empreinte);
                self.positions.insert(ancien.into(), p.clone());
            }
        }
        self.positions.insert(m.fichier, m.position);
        if let Some(dir) = self.registre.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temporaire = self.registre.with_extension("tmp");
        std::fs::write(&temporaire, serde_json::to_vec(&self.positions)?)?;
        std::fs::rename(&temporaire, &self.registre).context("enregistrement des positions")
    }
}

fn parcourir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entrees) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entrees.flatten() {
        // Un lien vers un repertoire n'est pas suivi : il pourrait boucler.
        match e.file_type() {
            Ok(t) if t.is_dir() => parcourir(&e.path(), out),
            Ok(_) if e.path().is_file() => out.push(e.path()),
            _ => {}
        }
    }
}

/// Fichiers designes par un moniteur.
pub fn designes(m: &Moniteur) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let joker = [m.chemin.find('*'), m.chemin.find("...")]
        .into_iter()
        .flatten()
        .min();
    match joker {
        Some(i) => {
            let base = m.chemin[..i]
                .rfind(['/', '\\'])
                .map_or(".", |j| &m.chemin[..=j]);
            parcourir(Path::new(base), &mut out);
            // Un motif designe un fichier, ou un repertoire entier.
            let motif = m.chemin.replace('\\', "/");
            out.retain(|f| {
                let f = f.to_string_lossy().replace('\\', "/");
                suit_motif(&motif, &f) || suit_motif(&format!("{motif}/..."), &f)
            });
        }
        None if Path::new(&m.chemin).is_dir() => parcourir(Path::new(&m.chemin), &mut out),
        None => out.push(PathBuf::from(&m.chemin)),
    }
    out.retain(|f| {
        let f = f.to_string_lossy();
        m.whitelist.as_ref().is_none_or(|r| r.is_match(&f))
            && !m.blacklist.as_ref().is_some_and(|r| r.is_match(&f))
    });
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn dossier(nom: &str) -> PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-forwarder")
            .join(nom);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ajouter(f: &Path, t: &[u8]) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(f)
            .unwrap();
        f.write_all(t).unwrap();
    }

    fn texte(m: &Morceau) -> String {
        String::from_utf8_lossy(&m.octets).into_owned()
    }

    #[test]
    fn seules_les_lignes_entieres_et_nouvelles_partent() {
        let d = dossier("lignes");
        let f = d.join("a.log");
        ajouter(&f, b"un\n\xff\ntr");
        let mut g = Guetteur::ouvrir(&d).unwrap();
        let m = g.nouveau(&f, 1024).unwrap().unwrap();
        assert_eq!(m.octets, b"un\n\xff\n");
        // Tant que l'envoi n'est pas accepte, le morceau revient.
        assert!(g.nouveau(&f, 1024).unwrap().is_some());
        g.livre(m).unwrap();
        assert!(g.nouveau(&f, 1024).unwrap().is_none());
        ajouter(&f, b"ois\n");
        // La position survit a un redemarrage.
        let g = Guetteur::ouvrir(&d).unwrap();
        assert_eq!(texte(&g.nouveau(&f, 1024).unwrap().unwrap()), "trois\n");
    }

    #[test]
    fn une_rotation_ne_relit_pas_l_ancien_fichier() {
        let d = dossier("rotation");
        let (f, vieux) = (d.join("a.log"), d.join("a.log.1"));
        ajouter(&f, b"un\ndeux\n");
        let mut g = Guetteur::ouvrir(&d).unwrap();
        let m = g.nouveau(&f, 1024).unwrap().unwrap();
        g.livre(m).unwrap();
        ajouter(&f, b"trois\n");
        std::fs::rename(&f, &vieux).unwrap();
        ajouter(&f, b"neuf\n");
        // Le nouveau fichier est livre avant que l'ancien ne soit relu.
        let m = g.nouveau(&f, 1024).unwrap().unwrap();
        assert_eq!(texte(&m), "neuf\n");
        g.livre(m).unwrap();
        let m = g.nouveau(&vieux, 1024).unwrap().unwrap();
        assert_eq!(texte(&m), "trois\n");
        g.livre(m).unwrap();
        for f in [&f, &vieux] {
            assert!(g.nouveau(f, 1024).unwrap().is_none());
        }
    }

    #[test]
    fn un_lot_est_borne_sans_couper_de_ligne() {
        let d = dossier("borne");
        let f = d.join("a.log");
        ajouter(&f, b"aaaa\nbbbb\ncccccccccccc\n");
        let mut g = Guetteur::ouvrir(&d).unwrap();
        let mut lus = Vec::new();
        while let Some(m) = g.nouveau(&f, 11).unwrap() {
            lus.push(texte(&m));
            g.livre(m).unwrap();
        }
        assert_eq!(lus, ["aaaa\nbbbb\n", "cccccccccccc\n"]);
    }

    #[test]
    fn un_motif_designe_des_fichiers() {
        let d = dossier("motif");
        std::fs::create_dir_all(d.join("x/y")).unwrap();
        for f in ["a.log", "a.gz", "x/b.log", "x/y/c.log"] {
            ajouter(&d.join(f), b"l\n");
        }
        let noms = |suite: &str, noire: Option<&str>| -> Vec<String> {
            let m = Moniteur {
                chemin: format!("{}{suite}", d.display()),
                index: None,
                sourcetype: None,
                source: None,
                host: String::new(),
                whitelist: None,
                blacklist: noire.map(|r| regex::Regex::new(r).unwrap()),
            };
            designes(&m)
                .iter()
                .map(|f| f.file_name().unwrap().to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(noms("/*.log", None), ["a.log"]);
        assert_eq!(noms("/.../*.log", None), ["b.log", "c.log"]);
        assert_eq!(noms("", Some("gz$")), ["a.log", "b.log", "c.log"]);
        assert_eq!(noms("/a.gz", None), ["a.gz"]);
    }
}

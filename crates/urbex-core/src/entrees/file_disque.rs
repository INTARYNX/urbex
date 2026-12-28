//! File d'attente sur disque d'une entree (`persistentQueueSize`).
//!
//! L'entree y ecrit ses donnees comme dans une sortie ; un fil les livre a la
//! vraie sortie. Tout passe par le disque, meme sans panne : un arret brutal
//! peut faire livrer deux fois la derniere seconde, jamais en perdre.
//!
//! Un repertoire par entree. Des segments numerotes, `00000001.q`, faits
//! d'enregistrements : taille, CRC, puis les donnees en JSON. `position.json`
//! dit jusqu'ou ils ont ete livres ; un segment livre est supprime.

use super::{livrer, Arret, Donnees, Sortie};
use crate::ingest::EventMeta;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const ENTETE: u64 = 8;
/// Pas des attentes, pour voir une demande d'arret.
const PAS: Duration = Duration::from_millis(200);
/// Ecart entre deux notes de la position.
const NOTE: Duration = Duration::from_secs(1);

/// Reglage d'une entree.
#[derive(Debug, Clone, PartialEq)]
pub struct Reglage {
    pub taille: u64,
    /// Repertoire, sous celui des donnees.
    pub dossier: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Enregistre {
    index: String,
    host: String,
    source: String,
    sourcetype: String,
    texte: String,
    #[serde(default)]
    modifie: Option<i64>,
    #[serde(default)]
    evenements: Vec<(i64, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
struct Position {
    segment: u64,
    octet: u64,
}

struct Etat {
    /// Taille de chaque segment encore present.
    segments: BTreeMap<u64, u64>,
    /// Segment en cours d'ecriture, le dernier.
    ecriture: File,
    lu: Position,
}

impl Etat {
    fn dernier(&self) -> (u64, u64) {
        self.segments
            .last_key_value()
            .map_or((0, 0), |(n, t)| (*n, *t))
    }

    /// Vrai si tout ce qui est ecrit a ete livre.
    fn vide(&self) -> bool {
        let (n, t) = self.dernier();
        self.lu.segment == n && self.lu.octet >= t
    }
}

struct FileDisque {
    dossier: PathBuf,
    max: u64,
    segment: u64,
    etat: Mutex<Etat>,
    change: Condvar,
}

fn chemin(dossier: &Path, n: u64) -> PathBuf {
    dossier.join(format!("{n:08}.q"))
}

fn crc(octets: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(octets);
    c.sum()
}

impl FileDisque {
    fn ouvrir(dossier: PathBuf, max: u64) -> Result<FileDisque> {
        std::fs::create_dir_all(&dossier)?;
        let mut segments = BTreeMap::new();
        for f in std::fs::read_dir(&dossier)? {
            let f = f?;
            let nom = f.file_name().to_string_lossy().into_owned();
            if let Some(n) = nom.strip_suffix(".q").and_then(|n| n.parse().ok()) {
                segments.insert(n, f.metadata()?.len());
            }
        }
        let note = std::fs::read(dossier.join("position.json")).ok();
        let note: Position = note
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default();
        // Livre avant l'arret, mais pas encore supprime.
        let restants = segments.split_off(&note.segment);
        for n in segments.keys() {
            std::fs::remove_file(chemin(&dossier, *n))?;
        }
        let mut segments: BTreeMap<u64, u64> = restants;
        // Toujours un nouveau segment : la fin du precedent peut etre coupee.
        let n = segments
            .last_key_value()
            .map_or(note.segment, |(n, _)| *n)
            .max(note.segment)
            + 1;
        let ecriture = File::create(chemin(&dossier, n))?;
        segments.insert(n, 0);
        let premier = *segments.keys().next().unwrap();
        let lu = match premier == note.segment {
            true => note,
            false => Position {
                segment: premier,
                octet: 0,
            },
        };
        Ok(FileDisque {
            dossier,
            max,
            segment: (max / 10).clamp(64 * 1024, 16 * 1024 * 1024),
            etat: Mutex::new(Etat {
                segments,
                ecriture,
                lu,
            }),
            change: Condvar::new(),
        })
    }

    /// Ajoute des donnees, en attendant la place. Echoue si l'arret vient avant.
    fn ajouter(&self, d: &Donnees, arret: &Arret) -> Result<()> {
        let corps = serde_json::to_vec(&Enregistre {
            index: d.meta.index.clone(),
            host: d.meta.host.clone(),
            source: d.meta.source.clone(),
            sourcetype: d.meta.sourcetype.clone(),
            texte: d.texte.clone(),
            modifie: d.modifie,
            evenements: d.evenements.clone(),
        })?;
        let mut octets = u32::try_from(corps.len())?.to_le_bytes().to_vec();
        octets.extend(crc(&corps).to_le_bytes());
        octets.extend(corps);
        let n = octets.len() as u64;
        let mut e = self.etat.lock().unwrap();
        let mut avis = false;
        // Plus gros que la file, un lot y entre seul.
        while !e.vide() && e.segments.values().sum::<u64>() + n > self.max {
            if arret.demande() {
                bail!("file d'attente pleine");
            }
            if !std::mem::replace(&mut avis, true) {
                tracing::warn!("{} : file d'attente pleine", self.dossier.display());
            }
            e = self.change.wait_timeout(e, PAS).unwrap().0;
        }
        let (mut segment, mut taille) = e.dernier();
        if taille > 0 && taille + n > self.segment {
            segment += 1;
            e.ecriture = File::create(chemin(&self.dossier, segment))?;
            e.segments.insert(segment, 0);
            taille = 0;
        }
        if let Err(x) = e.ecriture.write_all(&octets) {
            // Disque plein : rien ne reste d'un enregistrement coupe.
            e.ecriture.set_len(taille)?;
            e.ecriture.seek(SeekFrom::Start(taille))?;
            return Err(x).context("file d'attente");
        }
        e.segments.insert(segment, taille + n);
        self.change.notify_all();
        Ok(())
    }

    /// L'enregistrement a cette position et la suivante ; rien s'il n'y en a
    /// pas encore. Un segment abime est abandonne a l'endroit du defaut.
    fn lire(&self, ouvert: &mut Option<(u64, File)>, p: &mut Position) -> Option<(Donnees, u64)> {
        loop {
            let (taille, suivant) = {
                let e = self.etat.lock().unwrap();
                let suivant = e.segments.range(p.segment + 1..).next().map(|(n, _)| *n);
                (e.segments.get(&p.segment).copied().unwrap_or(0), suivant)
            };
            if p.octet < taille {
                match self.lire_un(ouvert, *p, taille) {
                    Ok(x) => return Some(x),
                    Err(e) => tracing::warn!(
                        "{} : fin du segment {} illisible, ignoree : {e:#}",
                        self.dossier.display(),
                        p.segment
                    ),
                }
                // Le segment en cours n'est jamais coupe : rien a attendre.
                p.octet = taille;
            }
            *p = Position {
                segment: suivant?,
                octet: 0,
            };
        }
    }

    fn lire_un(
        &self,
        ouvert: &mut Option<(u64, File)>,
        p: Position,
        taille: u64,
    ) -> Result<(Donnees, u64)> {
        if ouvert.as_ref().is_none_or(|(n, _)| *n != p.segment) {
            *ouvert = Some((p.segment, File::open(chemin(&self.dossier, p.segment))?));
        }
        let f = &mut ouvert.as_mut().unwrap().1;
        f.seek(SeekFrom::Start(p.octet))?;
        let mut entete = [0u8; ENTETE as usize];
        f.read_exact(&mut entete)?;
        let (long, somme) = entete.split_at(4);
        let long = u64::from(u32::from_le_bytes(long.try_into()?));
        ensure!(p.octet + ENTETE + long <= taille, "enregistrement coupe");
        let mut corps = vec![0; long as usize];
        f.read_exact(&mut corps)?;
        ensure!(crc(&corps).to_le_bytes() == somme, "somme fausse");
        let x: Enregistre = serde_json::from_slice(&corps)?;
        let d = Donnees {
            meta: EventMeta {
                index: x.index,
                host: x.host,
                source: x.source,
                sourcetype: x.sourcetype,
            },
            texte: x.texte,
            modifie: x.modifie,
            evenements: x.evenements,
        };
        Ok((d, p.octet + ENTETE + long))
    }

    /// Note la position livree et rend la place des segments finis.
    fn noter(&self, p: Position) -> Result<()> {
        let temporaire = self.dossier.join("position.tmp");
        std::fs::write(&temporaire, serde_json::to_vec(&p)?)?;
        std::fs::rename(&temporaire, self.dossier.join("position.json"))?;
        let mut e = self.etat.lock().unwrap();
        e.lu = p;
        let finis: Vec<u64> = e.segments.range(..p.segment).map(|(n, _)| *n).collect();
        for n in finis {
            std::fs::remove_file(chemin(&self.dossier, n))?;
            e.segments.remove(&n);
        }
        self.change.notify_all();
        Ok(())
    }

    /// Livre la file jusqu'a l'arret.
    fn vider(&self, sortie: &dyn Sortie, arret: &Arret) {
        let mut ouvert = None;
        let mut note = self.etat.lock().unwrap().lu;
        // `livre` suit `p`, mais seulement une fois la livraison reussie.
        let (mut p, mut livre) = (note, note);
        let (mut depuis, mut echec) = (Instant::now(), false);
        let noter = |livre: Position| {
            let r = sortie.enregistrer().and_then(|()| self.noter(livre));
            if let Err(e) = &r {
                tracing::warn!("{} : position non notee : {e:#}", self.dossier.display());
            }
            r.is_ok()
        };
        let mut avance: Option<(Donnees, u64)> = None;
        while !arret.demande() {
            let lu = avance.take().or_else(|| self.lire(&mut ouvert, &mut p));
            let rien = lu.is_none();
            if let Some((mut d, fin)) = lu {
                p.octet = fin;
                // Les petits lots d'un meme emetteur partent ensemble.
                while d.texte.len() < sortie.taille_lot() && d.evenements.is_empty() {
                    match self.lire(&mut ouvert, &mut p) {
                        Some((x, fin))
                            if x.meta == d.meta
                                && x.evenements.is_empty()
                                && x.modifie == d.modifie
                                && d.texte.ends_with('\n') =>
                        {
                            d.texte += &x.texte;
                            p.octet = fin;
                        }
                        Some(x) => {
                            avance = Some(x);
                            break;
                        }
                        None => break,
                    }
                }
                if !livrer(sortie, &d, arret) {
                    break;
                }
            }
            livre = p;
            if livre != note && ((rien && !echec) || depuis.elapsed() >= NOTE) {
                echec = !noter(livre);
                if !echec {
                    note = livre;
                }
                depuis = Instant::now();
            }
            if rien {
                let e = self.etat.lock().unwrap();
                let (n, t) = e.dernier();
                if (n, t) == (p.segment, p.octet) {
                    drop(self.change.wait_timeout(e, PAS).unwrap());
                }
            }
        }
        if livre != note {
            noter(livre);
        }
    }
}

/// La sortie que voit l'entree.
struct Attente {
    file: Arc<FileDisque>,
    arret: Arret,
    lot: usize,
}

impl Sortie for Attente {
    fn envoyer(&self, d: &Donnees) -> Result<()> {
        self.file.ajouter(d, &self.arret)
    }

    fn enregistrer(&self) -> Result<()> {
        Ok(self.file.etat.lock().unwrap().ecriture.sync_data()?)
    }

    fn taille_lot(&self) -> usize {
        self.lot
    }
}

/// Met une file sur disque devant une sortie, si l'entree en demande une.
pub(super) fn devant(
    reglage: Option<&Reglage>,
    sortie: &Arc<dyn Sortie>,
    data: &Path,
    arret: &Arret,
    fils: &mut Vec<std::thread::JoinHandle<()>>,
) -> Result<Arc<dyn Sortie>> {
    let Some(r) = reglage else {
        return Ok(sortie.clone());
    };
    let dossier = data.join(&r.dossier);
    let file = FileDisque::ouvrir(dossier.clone(), r.taille)
        .with_context(|| format!("file d'attente {}", dossier.display()))?;
    let file = Arc::new(file);
    let attente = Attente {
        file: file.clone(),
        arret: arret.clone(),
        lot: sortie.taille_lot().min(file.segment as usize),
    };
    let (sortie, arret) = (sortie.clone(), arret.clone());
    fils.push(std::thread::spawn(move || file.vider(&*sortie, &arret)));
    Ok(Arc::new(attente))
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, Recus};
    use super::*;
    use std::sync::atomic::Ordering;

    fn donnees(host: &str, texte: &str) -> Donnees {
        Donnees {
            meta: EventMeta {
                host: host.into(),
                ..Default::default()
            },
            texte: texte.into(),
            ..Default::default()
        }
    }

    /// Livre la file a `sortie` jusqu'a ce qu'elle ait recu `texte`.
    fn vider(f: &FileDisque, sortie: &Recus, texte: &str) {
        let arret = Arret::default();
        std::thread::scope(|s| {
            s.spawn(|| f.vider(sortie, &arret));
            sortie.attendre(texte);
            // La position se note des que la file est vide.
            while !f.etat.lock().unwrap().vide() {
                std::thread::sleep(Duration::from_millis(5));
            }
            arret.demander();
        });
    }

    fn segments(d: &Path) -> usize {
        let l = std::fs::read_dir(d).unwrap().flatten();
        l.filter(|f| f.path().extension().is_some_and(|e| e == "q"))
            .count()
    }

    #[test]
    fn la_file_survit_a_un_arret_et_se_livre_dans_l_ordre() {
        let d = dossier("file-disque");
        let arret = Arret::default();
        {
            let f = FileDisque::ouvrir(d.clone(), 1 << 20).unwrap();
            for (h, t) in [("a", "1\n"), ("a", "2\n"), ("b", "3\n")] {
                f.ajouter(&donnees(h, t), &arret).unwrap();
            }
        }
        let f = FileDisque::ouvrir(d.clone(), 1 << 20).unwrap();
        f.ajouter(&donnees("b", "4\n"), &arret).unwrap();
        let s = Recus::default();
        s.refus.store(1, Ordering::SeqCst);
        vider(&f, &s, "1\n2\n3\n4\n");
        // Les lots d'un meme emetteur sont reunis.
        let recus = s.recus.into_inner().unwrap();
        let hosts: Vec<_> = recus.iter().map(|d| d.meta.host.as_str()).collect();
        assert_eq!(hosts, ["a", "b"]);
        drop(f);
        // Rien n'est relivre apres un redemarrage.
        let f = FileDisque::ouvrir(d.clone(), 1 << 20).unwrap();
        f.ajouter(&donnees("a", "5\n"), &arret).unwrap();
        vider(&f, &Recus::default(), "5\n");
        assert_eq!(segments(&d), 1);
    }

    #[test]
    fn un_enregistrement_coupe_ne_bloque_pas_la_suite() {
        let d = dossier("file-coupee");
        let arret = Arret::default();
        let f = FileDisque::ouvrir(d.clone(), 1 << 20).unwrap();
        f.ajouter(&donnees("a", "1\n"), &arret).unwrap();
        f.ajouter(&donnees("a", "2\n"), &arret).unwrap();
        drop(f);
        let segment = chemin(&d, 1);
        let t = std::fs::read(&segment).unwrap();
        std::fs::write(&segment, &t[..t.len() - 3]).unwrap();
        let f = FileDisque::ouvrir(d.clone(), 1 << 20).unwrap();
        f.ajouter(&donnees("a", "3\n"), &arret).unwrap();
        vider(&f, &Recus::default(), "1\n3\n");
    }

    #[test]
    fn une_file_pleine_fait_attendre_puis_rend_la_place() {
        let d = dossier("file-pleine");
        let max = 300_000;
        let f = FileDisque::ouvrir(d.clone(), max).unwrap();
        let arret = Arret::default();
        let lot = |i: usize| donnees("a", &format!("{i:0>20000}\n"));
        let mut n = 0;
        // L'arret demande change l'attente en echec.
        arret.demander();
        while f.ajouter(&lot(n), &arret).is_ok() {
            n += 1;
        }
        assert!((10..15).contains(&n), "{n}");
        // Un ecrivain en attente repart quand la livraison avance.
        let arret = Arret::default();
        let tout: String = (0..n + 30).map(|i| lot(i).texte).collect();
        std::thread::scope(|s| {
            s.spawn(|| (n..n + 30).for_each(|i| f.ajouter(&lot(i), &arret).unwrap()));
            vider(&f, &Recus::default(), &tout);
        });
        assert_eq!(segments(&d), 1);
        // Plus gros que la file : il y entre seul.
        f.ajouter(&donnees("a", &"x".repeat(400_000)), &arret)
            .unwrap();
    }
}

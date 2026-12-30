//! Le paquet d'une application : un `.tar` de ses fichiers, sans dossier de
//! tete, tel que Splunk l'envoie a ses forwarders. Sa somme est celle que ces
//! derniers verifient : le debut du MD5 du `.tar`.

use anyhow::{bail, ensure, Context, Result};
use md5::{Digest, Md5};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Octets et fichiers acceptes d'un serveur.
const OCTETS: u64 = 1 << 30;
const FICHIERS: usize = 50_000;

/// Fichiers d'un dossier, tries, sans ceux qui sont caches (`.git`…).
fn fichiers(racine: &Path, sous: &str, out: &mut Vec<String>) -> Result<()> {
    let dossier = racine.join(sous);
    for e in std::fs::read_dir(&dossier).with_context(|| dossier.display().to_string())? {
        let e = e?;
        let nom = e.file_name().into_string();
        let nom = nom.map_err(|n| anyhow::anyhow!("{n:?}: this name is not UTF-8"))?;
        if nom.starts_with('.') {
            continue;
        }
        let rel = match sous {
            "" => nom,
            s => format!("{s}/{nom}"),
        };
        let genre = e.file_type()?;
        if genre.is_dir() {
            fichiers(racine, &rel, out)?;
        } else if genre.is_file() {
            out.push(rel);
        } else {
            tracing::warn!("{} : lien laisse de cote", racine.join(&rel).display());
        }
    }
    Ok(())
}

/// Droits d'un fichier. Windows n'en a pas : ce qui est dans `bin` s'execute.
fn droits(rel: &str, m: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    let execute = {
        use std::os::unix::fs::PermissionsExt;
        let _ = rel;
        m.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let execute = {
        let _ = m;
        rel.starts_with("bin/") || rel.contains("/bin/")
    };
    if execute {
        0o755
    } else {
        0o644
    }
}

/// Date de tous les fichiers d'un paquet : sa somme ne suit que leur contenu.
const DATE: u64 = 946_684_800;

/// Somme d'un paquet decompresse.
pub fn somme(tar: &[u8]) -> u64 {
    debut(Md5::digest(tar).as_slice())
}

fn debut(h: &[u8]) -> u64 {
    h[..8].iter().fold(0, |n, o| n << 8 | u64::from(*o))
}

/// Ecrit et resume a la fois.
struct Resume<W> {
    sortie: W,
    h: Md5,
}

impl<W: Write> Write for Resume<W> {
    fn write(&mut self, o: &[u8]) -> std::io::Result<usize> {
        let n = self.sortie.write(o)?;
        self.h.update(&o[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.sortie.flush()
    }
}

/// Un paquet pret a partir.
#[derive(Debug, Clone, PartialEq)]
pub struct Paquet {
    /// La meme sur tous les serveurs, meme apres une copie.
    pub somme: u64,
    pub taille: u64,
    /// Le `.bundle` ; sa forme compressee est a cote, en `.bundle.gz`.
    pub fichier: PathBuf,
}

impl Paquet {
    pub fn compresse(&self) -> PathBuf {
        self.fichier.with_extension("bundle.gz")
    }
}

/// Fait le paquet d'un dossier dans `vers`, ou retrouve celui qui y est deja.
pub fn faire(nom: &str, dossier: &Path, vers: &Path) -> Result<Paquet> {
    let mut l = Vec::new();
    fichiers(dossier, "", &mut l)?;
    l.sort();
    std::fs::create_dir_all(vers)?;
    let tmp = vers.join(format!("{nom}.tmp"));
    let mut tar = tar::Builder::new(Resume {
        sortie: std::io::BufWriter::new(std::fs::File::create(&tmp)?),
        h: Md5::new(),
    });
    for rel in &l {
        let f = dossier.join(rel);
        let lire = || -> Result<_> { Ok((std::fs::metadata(&f)?, std::fs::read(&f)?)) };
        let (meta, octets) = lire().with_context(|| f.display().to_string())?;
        let mut e = tar::Header::new_gnu();
        e.set_size(octets.len() as u64);
        e.set_mode(droits(rel, &meta));
        e.set_mtime(DATE);
        tar.append_data(&mut e, rel, octets.as_slice())?;
    }
    let mut ecrit = tar.into_inner()?;
    ecrit.flush()?;
    let somme = debut(ecrit.h.finalize().as_slice());
    let p = Paquet {
        somme,
        taille: std::fs::metadata(&tmp)?.len(),
        fichier: vers.join(format!("{nom}-{somme}.bundle")),
    };
    if p.fichier.is_file() && p.compresse().is_file() {
        std::fs::remove_file(&tmp)?;
        return Ok(p);
    }
    let gz = vers.join(format!("{nom}.gz.tmp"));
    let sortie = std::fs::File::create(&gz)?;
    let mut e = flate2::write::GzEncoder::new(sortie, flate2::Compression::default());
    std::io::copy(&mut std::fs::File::open(&tmp)?, &mut e)?;
    e.finish()?;
    std::fs::rename(&gz, p.compresse())?;
    std::fs::rename(&tmp, &p.fichier)?;
    Ok(p)
}

/// Un nom que Windows et Linux acceptent tous deux tel quel.
pub fn nom_permis(nom: &str) -> bool {
    let base = nom.split('.').next().unwrap_or(nom).to_ascii_uppercase();
    let numero = |p: &str| {
        base.strip_prefix(p)
            .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
    };
    let peripherique =
        matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numero("COM") || numero("LPT");
    !peripherique
        && !nom.ends_with(['.', ' '])
        && nom.len() <= 200
        && !nom.contains(|c: char| c.is_control() || "<>:\"|?*\\".contains(c))
}

/// Deballe un paquet recu, compresse ou non, dans un dossier neuf, si sa somme
/// est celle qui etait annoncee. Rien ne sort de ce dossier.
pub fn ouvrir(octets: &[u8], attendue: &str, vers: &Path) -> Result<()> {
    let mut clair = Vec::new();
    let tar = if octets.starts_with(&[0x1f, 0x8b]) {
        let lu = flate2::read::MultiGzDecoder::new(octets);
        lu.take(OCTETS)
            .read_to_end(&mut clair)
            .context("the bundle cannot be read")?;
        clair.as_slice()
    } else {
        octets
    };
    let recue = somme(tar).to_string();
    ensure!(
        recue == attendue,
        "the bundle is not the one announced: checksum {recue} instead of {attendue}"
    );
    std::fs::create_dir_all(vers)?;
    deballer(tar, vers)
}

fn deballer(lu: impl Read, vers: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(lu);
    let (mut reste, mut nombre) = (OCTETS, 0);
    for e in archive.entries().context("the bundle cannot be read")? {
        let mut e = e.context("the bundle cannot be read")?;
        let genre = e.header().entry_type();
        if genre.is_pax_global_extensions() {
            continue;
        }
        let chemin = String::from_utf8(e.path_bytes().into_owned())
            .context("the bundle holds a file name that is not UTF-8")?;
        if !genre.is_file() && !genre.is_dir() {
            bail!("the bundle holds a link or a special file: '{chemin}'");
        }
        nombre += 1;
        if nombre > FICHIERS {
            bail!("the bundle holds too many files");
        }
        let parts: Vec<&str> = chemin
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if chemin.starts_with('/') || parts.contains(&"..") {
            bail!("the bundle holds a path that leaves the app: '{chemin}'");
        }
        if let Some(p) = parts.iter().find(|p| !nom_permis(p)) {
            bail!("the bundle holds a file name that is not allowed: '{p}'");
        }
        let f = parts.iter().fold(vers.to_path_buf(), |d, p| d.join(p));
        if genre.is_dir() || parts.is_empty() {
            std::fs::create_dir_all(&f)?;
            continue;
        }
        if let Some(d) = f.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut sortie = std::fs::File::create(&f)?;
        let ecrits = std::io::copy(&mut (&mut e).take(reste + 1), &mut sortie)
            .with_context(|| format!("the bundle cannot be read: '{chemin}'"))?;
        reste = match reste.checked_sub(ecrits) {
            Some(r) => r,
            None => bail!("the app is too large once unpacked"),
        };
        #[cfg(unix)]
        if e.header().mode().unwrap_or(0) & 0o111 != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier(nom: &str) -> PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-deploiement")
            .join(nom);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn un_paquet_se_fait_et_s_ouvre() {
        let d = dossier("paquet");
        let app = d.join("a");
        let long = format!("lookups/{}/{}.csv", "x".repeat(90), "y".repeat(90));
        for (f, t) in [
            ("default/app.conf", "[ui]\n"),
            ("bin/x.sh", "#!/bin/sh\n"),
            (long.as_str(), "a,b\n"),
            (".git/config", "secret"),
        ] {
            let f = app.join(f);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, t).unwrap();
        }
        let p = faire("a", &app, &d.join("p")).unwrap();
        assert_eq!(faire("a", &app, &d.join("p")).unwrap(), p);
        for (n, f) in [p.fichier.clone(), p.compresse()].iter().enumerate() {
            let vers = d.join(format!("o{n}"));
            ouvrir(&std::fs::read(f).unwrap(), &p.somme.to_string(), &vers).unwrap();
            let lu = |f: &str| std::fs::read_to_string(vers.join(f)).unwrap_or_default();
            assert_eq!(
                (lu("default/app.conf"), lu(&long)),
                ("[ui]\n".into(), "a,b\n".into())
            );
            assert!(!vers.join(".git").exists());
        }
        // Le contenu fait la somme, pas la date.
        std::fs::write(app.join("default/app.conf"), "[ui]\n").unwrap();
        assert_eq!(faire("a", &app, &d.join("p")).unwrap().somme, p.somme);
        std::fs::write(app.join("default/app.conf"), "[ui]\nx = 1\n").unwrap();
        assert_ne!(faire("a", &app, &d.join("p")).unwrap().somme, p.somme);
    }

    #[test]
    fn un_paquet_piege_n_ecrit_rien_ailleurs() {
        let d = dossier("piege");
        let un = |nom: &str, genre: u8| {
            let mut h = tar::Header::new_ustar();
            h.as_mut_bytes()[..nom.len()].copy_from_slice(nom.as_bytes());
            h.set_entry_type(tar::EntryType::new(genre));
            h.set_size(0);
            h.set_cksum();
            let mut o = h.as_bytes().to_vec();
            o.extend([0; 1024]);
            o
        };
        for (n, genre) in [
            ("../x", b'0'),
            ("a/../../x", b'0'),
            ("/x", b'0'),
            ("C:/x", b'0'),
            ("a\\..\\x", b'0'),
            ("lien", b'2'),
            ("NUL", b'0'),
        ] {
            let o = un(n, genre);
            let e = ouvrir(&o, &somme(&o).to_string(), &d.join("ici")).unwrap_err();
            assert!(!format!("{e:#}").contains("checksum"), "{n} : {e:#}");
        }
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        assert!(ouvrir(b"\x1f\x8bpas du gzip", "1", &d.join("ici")).is_err());
        let e = ouvrir(&un("a", b'0'), "1", &d.join("ici")).unwrap_err();
        assert!(e.to_string().contains("checksum"), "{e}");
    }
}

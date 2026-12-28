//! Lecture d'une archive d'application : `.tgz`, `.spl`, `.tar` ou `.zip`.
//! Elle vient d'ailleurs : rien n'en sort du dossier d'accueil, et sa taille
//! est bornee.

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

/// Bornes d'une archive deballee.
pub struct Bornes {
    pub octets: u64,
    pub fichiers: usize,
}

pub const BORNES: Bornes = Bornes {
    octets: 512 << 20,
    fichiers: 20_000,
};

struct Deballage<'a> {
    vers: &'a Path,
    reste: Bornes,
    app: Option<String>,
}

/// Deballe une archive et rend le nom de son application : celui de son
/// unique dossier.
pub fn deballer(octets: &[u8], vers: &Path, bornes: Bornes) -> Result<String> {
    // Les en-tetes d'une archive comptent aussi, avec un peu de marge.
    let lisible = bornes.octets + bornes.fichiers as u64 * 2048;
    let mut d = Deballage {
        vers,
        reste: bornes,
        app: None,
    };
    if octets.starts_with(&[0x1f, 0x8b]) {
        let lu = flate2::read::MultiGzDecoder::new(octets);
        d.tar(lu.take(lisible))?;
    } else if octets.starts_with(b"PK\x03\x04") {
        d.zip(octets)?;
    } else if octets.get(257..262) == Some(b"ustar") {
        d.tar(octets)?;
    } else {
        bail!("This file is not an app archive (.tgz, .spl, .tar or .zip).");
    }
    d.app.context("The archive is empty.")
}

impl Deballage<'_> {
    fn tar(&mut self, lu: impl Read) -> Result<()> {
        const ILLISIBLE: &str = "The archive cannot be read";
        let mut archive = tar::Archive::new(lu);
        for e in archive.entries().context(ILLISIBLE)? {
            let mut e = e.context(ILLISIBLE)?;
            let genre = e.header().entry_type();
            if genre.is_pax_global_extensions() {
                continue;
            }
            let chemin = String::from_utf8(e.path_bytes().into_owned())
                .context("The archive holds a file name that is not UTF-8")?;
            if !genre.is_file() && !genre.is_dir() {
                bail!("The archive holds a link or a special file: '{chemin}'.");
            }
            self.ajouter(&chemin, genre.is_dir(), &mut e)?;
        }
        Ok(())
    }

    fn zip(&mut self, octets: &[u8]) -> Result<()> {
        let mut archive =
            zip::ZipArchive::new(Cursor::new(octets)).context("The archive cannot be read")?;
        for i in 0..archive.len() {
            let mut e = archive.by_index(i).context("The archive cannot be read")?;
            // Des outils de Windows separent par `\`.
            let chemin = e.name()?.replace('\\', "/");
            if e.is_symlink() {
                bail!("The archive holds a link or a special file: '{chemin}'.");
            }
            let dossier = chemin.ends_with('/');
            self.ajouter(&chemin, dossier, &mut e)?;
        }
        Ok(())
    }

    fn ajouter(&mut self, chemin: &str, dossier: bool, lu: &mut dyn Read) -> Result<()> {
        if self.reste.fichiers == 0 {
            bail!("The archive holds too many files.");
        }
        self.reste.fichiers -= 1;
        let parts: Vec<&str> = chemin.split('/').collect();
        if chemin.starts_with('/') || parts.contains(&"..") {
            bail!("The archive holds a path that leaves the app: '{chemin}'.");
        }
        let parts: Vec<&str> = parts
            .into_iter()
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        // Fichiers caches et restes de macOS : aucun ne sert a une app.
        let Some(app) = parts.first() else {
            return Ok(());
        };
        if *app == "__MACOSX" || parts.iter().any(|p| p.starts_with('.')) {
            return Ok(());
        }
        if let Some(p) = parts.iter().find(|p| !nom_permis(p)) {
            bail!("The archive holds a file name that is not allowed: '{p}'.");
        }
        let connue = self.app.get_or_insert_with(|| app.to_string());
        if connue != app || (parts.len() == 1 && !dossier) {
            bail!("The archive must hold a single folder, named after the app.");
        }
        let f = parts.iter().fold(self.vers.to_path_buf(), |d, p| d.join(p));
        if dossier {
            return Ok(std::fs::create_dir_all(&f)?);
        }
        if let Some(d) = f.parent() {
            std::fs::create_dir_all(d)?;
        }
        let max = self.reste.octets;
        let ecrits = std::io::copy(&mut lu.take(max + 1), &mut File::create(&f)?)
            .with_context(|| format!("The archive cannot be read: '{chemin}'"))?;
        if ecrits > max {
            bail!("The app is too large once unpacked.");
        }
        self.reste.octets -= ecrits;
        Ok(())
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn dossier(nom: &str) -> std::path::PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-archive")
            .join(nom);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Une entree tar au nom brut : la bibliotheque refuse d'ecrire `..`.
    fn tar(entrees: &[(&str, u8, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (nom, genre, texte) in entrees {
            let mut h = tar::Header::new_ustar();
            h.as_mut_bytes()[..nom.len()].copy_from_slice(nom.as_bytes());
            h.set_entry_type(tar::EntryType::new(*genre));
            h.set_size(texte.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            out.extend(h.as_bytes());
            out.extend(texte.as_bytes());
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend([0; 1024]);
        out
    }

    fn gz(octets: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        e.write_all(octets).unwrap();
        e.finish().unwrap()
    }

    fn zip(entrees: &[(&str, &str)]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (nom, texte) in entrees {
            let o = zip::write::SimpleFileOptions::default();
            z.start_file(*nom, o).unwrap();
            z.write_all(texte.as_bytes()).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    #[test]
    fn les_formats_courants_se_lisent() {
        let brut = tar(&[
            ("pax", b'g', "x"),
            ("./a/", b'5', ""),
            ("./a/default/app.conf", b'0', "[ui]\n"),
            ("./a/._default", b'0', "mac"),
            ("a/.git/config", b'0', "x"),
        ]);
        let z = zip(&[("a\\default\\app.conf", "[ui]\n"), ("__MACOSX/a/x", "x")]);
        for (nom, octets) in [("tar", brut.clone()), ("tgz", gz(&brut)), ("zip", z)] {
            let d = dossier(nom);
            assert_eq!(deballer(&octets, &d, BORNES).unwrap(), "a", "{nom}");
            let lu = std::fs::read_to_string(d.join("a/default/app.conf")).unwrap();
            assert_eq!(lu, "[ui]\n");
            assert_eq!(std::fs::read_dir(d.join("a")).unwrap().count(), 1);
            assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        }
    }

    #[test]
    fn une_archive_piegee_est_refusee() {
        let bornes = || Bornes {
            octets: 10,
            fichiers: 3,
        };
        let un = |nom: &str, genre: u8, texte: &str| tar(&[(nom, genre, texte)]);
        for (cas, octets, raison) in [
            ("pere", un("a/../../b", b'0', "x"), "leaves the app"),
            ("racine", un("/etc/x", b'0', "x"), "leaves the app"),
            ("cache", un("a/.b/../../../x", b'0', "x"), "leaves the app"),
            ("disque", un("C:/x", b'0', "x"), "not allowed"),
            ("flux", un("a/b:c", b'0', "x"), "not allowed"),
            ("nul", un("a/NUL.txt", b'0', "x"), "not allowed"),
            ("lien", un("a/x", b'2', ""), "a link"),
            ("dur", un("a/x", b'1', ""), "a link"),
            ("seul", un("app.conf", b'0', "x"), "single folder"),
            (
                "deux",
                tar(&[("a/x", b'0', ""), ("b/x", b'0', "")]),
                "single folder",
            ),
            ("gros", gz(&un("a/x", b'0', "12345678901")), "too large"),
            (
                "somme",
                tar(&[("a/x", b'0', "123456"), ("a/y", b'0', "123456")]),
                "too large",
            ),
            ("nombre", tar(&[("a/", b'5', ""); 4]), "too many"),
            ("zip", zip(&[("a\\..\\..\\x", "x")]), "leaves the app"),
            ("texte", b"bonjour".to_vec(), "not an app archive"),
            ("vide", tar(&[]), "not an app archive"),
            ("tronque", gz(b"x")[..12].to_vec(), "cannot be read"),
        ] {
            let d = dossier(&format!("piege-{cas}"));
            let e = deballer(&octets, &d.join("ici"), bornes()).unwrap_err();
            assert!(e.to_string().contains(raison), "{cas} : {e}");
            // Rien n'est ecrit a cote du dossier d'accueil.
            let l = std::fs::read_dir(&d).unwrap().flatten();
            assert!(l.into_iter().all(|e| e.file_name() == "ici"), "{cas}");
        }
    }
}

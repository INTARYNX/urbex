//! Loge dans le programme la configuration livree et, si `URBEX_FRONT` designe
//! un urbex-front construit (`web/dist`), ses pages.

use std::fmt::Write;
use std::path::{Path, PathBuf};

fn fichiers(dir: &Path, sous: &str, out: &mut Vec<(String, PathBuf)>) {
    let mut l: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{} : {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    l.sort();
    for p in l {
        let nom = p.file_name().unwrap().to_string_lossy();
        let nom = format!("{sous}{nom}");
        match p.is_dir() {
            true => fichiers(&p, &format!("{nom}/"), out),
            false => out.push((nom, p)),
        }
    }
}

fn liste(nom: &str, dir: Option<&Path>) -> String {
    let mut l = Vec::new();
    if let Some(d) = dir {
        println!("cargo:rerun-if-changed={}", d.display());
        fichiers(d, "", &mut l);
    }
    let mut out = format!("pub static {nom}: &[(&str, &[u8])] = &[\n");
    for (n, p) in l {
        let p = std::path::absolute(p).unwrap();
        writeln!(out, "    ({n:?}, include_bytes!({p:?})),").unwrap();
    }
    out + "];\n"
}

/// Ce que Windows montre du programme : icone, nom, version.
fn fiche_windows() {
    println!("cargo:rerun-if-changed=urbex.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|s| s == "windows") {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("urbex.ico")
            .set("ProductName", "urbex")
            .set("FileDescription", "urbex")
            .set("CompanyName", "INTARYNX")
            .set("LegalCopyright", "MIT licence")
            .set("OriginalFilename", "urbex.exe");
        r.compile().expect("ressources Windows");
    }
}

fn main() {
    fiche_windows();
    println!("cargo:rerun-if-env-changed=URBEX_FRONT");
    let front = std::env::var_os("URBEX_FRONT").filter(|v| !v.is_empty());
    let front = front.map(PathBuf::from);
    if let Some(f) = &front {
        assert!(
            f.join("index.html").is_file(),
            "URBEX_FRONT : pas d'index.html dans {}, donner un chemin absolu",
            f.display()
        );
    }
    let livre = Path::new("../../etc/system/default");
    let texte = liste("CONFIGURATION", Some(livre)) + &liste("FRONT", front.as_deref());
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("loges.rs"), texte).unwrap();
}

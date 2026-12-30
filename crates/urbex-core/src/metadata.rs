//! Rights on the objects of an application: `metadata/default.meta`, then
//! `metadata/local.meta` which takes precedence.

use crate::config::{load_conf, ConfFile};
use std::collections::BTreeSet;
use std::path::Path;

/// Roles of a line `access = read : [ a, b ], write : [ c ]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Acces {
    pub lire: BTreeSet<String>,
    pub ecrire: BTreeSet<String>,
}

/// Roles of one of the two rights; `None` if the line does not give it.
pub fn roles(acces: &str, droit: &str) -> Option<BTreeSet<String>> {
    let (_, r) = acces.split_once(droit)?;
    let r = r.trim_start().strip_prefix(':')?.trim_start();
    let r = r.strip_prefix('[')?.split(']').next()?;
    let roles = r.split(',').map(|x| x.trim().to_string());
    Some(roles.filter(|x| !x.is_empty()).collect())
}

/// True if one of these roles has this right.
pub fn permis(droit: &BTreeSet<String>, roles: &BTreeSet<String>) -> bool {
    droit.contains("*") || !droit.is_disjoint(roles)
}

impl Acces {
    /// An unreadable right opens nothing.
    fn lire_ligne(l: &str) -> Acces {
        Acces {
            lire: roles(l, "read").unwrap_or_default(),
            ecrire: roles(l, "write").unwrap_or_default(),
        }
    }

    pub fn texte(&self) -> String {
        let l = |r: &BTreeSet<String>| r.iter().cloned().collect::<Vec<_>>().join(", ");
        format!(
            "read : [ {} ], write : [ {} ]",
            l(&self.lire),
            l(&self.ecrire)
        )
    }
}

/// The two files of an application, `local` first.
pub struct Metadata {
    fichiers: [ConfFile; 2],
    /// Rights without any `access` line.
    defaut: Acces,
}

impl Metadata {
    /// `dossier`: that of the application.
    pub fn charger(dossier: &Path) -> Metadata {
        let lire = |nom: &str| {
            let f = dossier.join("metadata").join(nom);
            if !f.is_file() {
                return ConfFile::default();
            }
            load_conf(&f).unwrap_or_else(|e| {
                tracing::warn!("{} illisible : {e:#}", f.display());
                ConfFile::default()
            })
        };
        // As in Splunk, `power` also writes in the `search` application.
        let ecrivains: &[&str] = match dossier.file_name().is_some_and(|n| n == "search") {
            true => &["admin", "power"],
            false => &["admin"],
        };
        Metadata {
            fichiers: ["local.meta", "default.meta"].map(lire),
            defaut: Acces {
                lire: BTreeSet::from(["*".to_string()]),
                ecrire: ecrivains.iter().map(|r| r.to_string()).collect(),
            },
        }
    }

    /// Key of an object `kind/name`, otherwise that of its kind, otherwise that of the
    /// application. An empty name designates the application.
    fn valeur(&self, objet: &str, cle: &str) -> Option<&str> {
        let genre = objet.split('/').next().unwrap_or_default();
        let stanzas = [objet, genre, ""];
        let l = stanzas.iter().flat_map(|s| {
            let l = self.fichiers.iter();
            l.filter_map(move |f| f.stanzas.get(*s)?.get(cle))
        });
        l.map(String::as_str).next()
    }

    pub fn acces(&self, objet: &str) -> Acces {
        let l = self.valeur(objet, "access").map(Acces::lire_ligne);
        l.unwrap_or_else(|| self.defaut.clone())
    }

    /// Rights written for this very object.
    pub fn acces_propre(&self, objet: &str) -> Option<Acces> {
        self.propre(objet, "access").map(Acces::lire_ligne)
    }

    fn propre(&self, objet: &str, cle: &str) -> Option<&str> {
        let mut l = self.fichiers.iter();
        l.find_map(|f| f.stanzas.get(objet)?.get(cle))
            .map(String::as_str)
    }

    /// Seen from the other applications.
    pub fn exporte(&self, objet: &str) -> bool {
        self.valeur(objet, "export") == Some("system")
    }

    /// Owner written for this very object.
    pub fn proprietaire(&self, objet: &str) -> Option<&str> {
        self.propre(objet, "owner")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_objet_herite_les_droits_de_son_genre_puis_de_l_application() {
        let dir = std::env::temp_dir().join(format!("urbex_meta_{}", std::process::id()));
        let m = dir.join("vente/metadata");
        std::fs::create_dir_all(&m).unwrap();
        let ecrire = |nom, t| std::fs::write(m.join(nom), t).unwrap();
        ecrire(
            "default.meta",
            "[]\naccess = read : [ * ], write : [ admin ]\nexport = system\n\
             [views]\naccess = read : [ vente ], write : [ power ]\n[views/a]\nowner = zoe\n",
        );
        ecrire("local.meta", "[views/b]\naccess = cassee\nexport = none\n");
        let x = Metadata::charger(&dir.join("vente"));
        assert_eq!(
            x.acces("views/a").texte(),
            "read : [ vente ], write : [ power ]"
        );
        assert_eq!(x.acces("").texte(), "read : [ * ], write : [ admin ]");
        assert_eq!(x.acces("views/b"), Acces::default());
        assert_eq!((x.exporte("views/a"), x.exporte("views/b")), (true, false));
        assert_eq!(x.proprietaire("views/a"), Some("zoe"));
        assert_eq!(x.proprietaire("views/b"), None);
        assert_eq!(x.acces_propre("views/a"), None);
        assert_eq!(x.acces_propre("views/b"), Some(Acces::default()));
        std::fs::remove_dir_all(&dir).unwrap();
        let x = Metadata::charger(&dir.join("search"));
        assert_eq!(
            x.acces("views/a").texte(),
            "read : [ * ], write : [ admin, power ]"
        );
    }
}

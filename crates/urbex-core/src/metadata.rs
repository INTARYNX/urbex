//! Droits des objets d'une application : `metadata/default.meta`, puis
//! `metadata/local.meta` qui l'emporte.

use crate::config::{load_conf, ConfFile};
use std::collections::BTreeSet;
use std::path::Path;

/// Roles d'une ligne `access = read : [ a, b ], write : [ c ]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Acces {
    pub lire: BTreeSet<String>,
    pub ecrire: BTreeSet<String>,
}

/// Roles d'un des deux droits ; `None` si la ligne ne le donne pas.
pub fn roles(acces: &str, droit: &str) -> Option<BTreeSet<String>> {
    let (_, r) = acces.split_once(droit)?;
    let r = r.trim_start().strip_prefix(':')?.trim_start();
    let r = r.strip_prefix('[')?.split(']').next()?;
    let roles = r.split(',').map(|x| x.trim().to_string());
    Some(roles.filter(|x| !x.is_empty()).collect())
}

/// Vrai si l'un de ces roles a ce droit.
pub fn permis(droit: &BTreeSet<String>, roles: &BTreeSet<String>) -> bool {
    droit.contains("*") || !droit.is_disjoint(roles)
}

impl Acces {
    /// Un droit illisible n'ouvre rien.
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

/// Les deux fichiers d'une application, `local` d'abord.
pub struct Metadata {
    fichiers: [ConfFile; 2],
    /// Droits sans aucune ligne `access`.
    defaut: Acces,
}

impl Metadata {
    /// `dossier` : celui de l'application.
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
        // Comme dans Splunk, `power` ecrit aussi dans l'application `search`.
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

    /// Cle d'un objet `genre/nom`, sinon celle de son genre, sinon celle de
    /// l'application. Un nom vide designe l'application.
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

    /// Droits ecrits pour cet objet meme.
    pub fn acces_propre(&self, objet: &str) -> Option<Acces> {
        self.propre(objet, "access").map(Acces::lire_ligne)
    }

    fn propre(&self, objet: &str, cle: &str) -> Option<&str> {
        let mut l = self.fichiers.iter();
        l.find_map(|f| f.stanzas.get(objet)?.get(cle))
            .map(String::as_str)
    }

    /// Vu des autres applications.
    pub fn exporte(&self, objet: &str) -> bool {
        self.valeur(objet, "export") == Some("system")
    }

    /// Proprietaire ecrit pour cet objet meme.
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

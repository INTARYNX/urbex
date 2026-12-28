//! Ce qu'une application apporte, lu dans son dossier avant ou apres sa pose.

use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use urbex_core::config::{booleen, load_conf, ConfFile, ConfTree};

/// Fichiers `.conf` qu'urbex lit. Les autres sont gardes, sans effet.
const LUS: &[&str] = &[
    "alert_actions",
    "app",
    "authorize",
    "datamodels",
    "db_connections",
    "db_inputs",
    "db_lookups",
    "db_outputs",
    "distsearch",
    "eventtypes",
    "identities",
    "indexes",
    "inputs",
    "limits",
    "macros",
    "outputs",
    "props",
    "savedsearches",
    "server",
    "tags",
    "transforms",
    "user-prefs",
    "web",
];

/// Lus une seule fois, au demarrage du serveur.
const AU_DEMARRAGE: &[&str] = &["distsearch", "indexes", "limits", "server", "web"];

/// Debuts des cles de `props.conf` appliquees a chaque recherche ; les autres
/// decoupent et datent les evenements, et ne valent qu'au demarrage.
const DE_RECHERCHE: &[&str] = &[
    "auto_kv_json",
    "category",
    "description",
    "disabled",
    "eval-",
    "extract-",
    "fieldalias-",
    "kv_mode",
    "lookup-",
    "pulldown_type",
    "report-",
];

const VUES: &str = "data/ui/views";
const PUBLIES: &str = "appserver/static";
const EXTENSIONS: &str = "appserver/static/extensions";

/// L'identite d'une application, dans son `app.conf`.
pub struct Fiche {
    label: String,
    pub version: Option<String>,
    author: String,
    description: String,
    visible: bool,
    configured: bool,
    redemarrer: bool,
}

impl Fiche {
    pub fn lire(nom: &str, dossier: &Path) -> Fiche {
        let conf = |c: &str| load_conf(&dossier.join(c).join("app.conf")).unwrap_or_default();
        let confs = [conf("local"), conf("default")];
        let v = |stanza: &str, cle: &str| {
            let l = confs.iter().filter_map(|c| c.get(stanza, cle));
            l.map(str::trim).find(|v| !v.is_empty()).map(str::to_string)
        };
        Fiche {
            label: v("ui", "label").unwrap_or_else(|| nom.to_string()),
            version: v("launcher", "version").or_else(|| v("id", "version")),
            author: v("launcher", "author").unwrap_or_default(),
            description: v("launcher", "description").unwrap_or_default(),
            visible: v("ui", "is_visible").is_none_or(|v| booleen(&v)),
            configured: v("install", "is_configured").is_some_and(|v| booleen(&v)),
            redemarrer: super::demande_un_redemarrage(dossier),
        }
    }

    pub fn json(self) -> Value {
        json!({
            "label": self.label,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "visible": self.visible,
            "configured": self.configured,
            "check_for_updates": false,
            "managed_by_deployment_client": false,
            "show_in_nav": self.visible,
            "state_change_requires_restart": self.redemarrer,
        })
    }
}

/// Les `.conf` d'une seule application.
pub fn arbre_seul(dossier: &Path) -> Result<ConfTree> {
    let mut arbre = ConfTree::default();
    for couche in ["default", "local"] {
        for f in fichiers(&dossier.join(couche), false) {
            if f.extension().is_some_and(|e| e == "conf") {
                let conf = load_conf(&dossier.join(couche).join(&f))?;
                arbre.insert(Path::new("apps/x").join(couche).join(f), conf);
            }
        }
    }
    Ok(arbre)
}

/// Fichiers d'un dossier, par chemin relatif ; rien s'il manque.
fn fichiers(dossier: &Path, partout: bool) -> Vec<PathBuf> {
    let (mut out, mut restent) = (Vec::new(), vec![PathBuf::new()]);
    while let Some(d) = restent.pop() {
        let Ok(l) = std::fs::read_dir(dossier.join(&d)) else {
            continue;
        };
        for e in l.flatten() {
            let f = d.join(e.file_name());
            match e.file_type() {
                Ok(t) if t.is_dir() && partout => restent.push(f),
                Ok(t) if t.is_file() => out.push(f),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

/// Copie un dossier, s'il existe, sans toucher au-dela d'un lien.
pub fn copier(de: &Path, vers: &Path, ecraser: bool) -> Result<()> {
    for f in fichiers(de, true) {
        let cible = vers.join(&f);
        if ecraser || !cible.exists() {
            if let Some(d) = cible.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::copy(de.join(&f), cible)?;
        }
    }
    Ok(())
}

pub fn au_demarrage(arbre: &ConfTree) -> bool {
    let ecrit = |nom: &str| {
        let c = arbre.merged(&format!("{nom}.conf"));
        c.stanzas.values().any(|s| !s.is_empty())
    };
    let props = arbre.merged("props.conf");
    let indexe = |k: &String| {
        let k = k.to_lowercase();
        !DE_RECHERCHE.iter().any(|d| k.starts_with(d))
    };
    AU_DEMARRAGE.iter().any(|n| ecrit(n))
        || props.stanzas.values().flat_map(|s| s.keys()).any(indexe)
}

/// Tout ce qu'une personne doit savoir avant d'installer.
pub fn decrire(nom: &str, dossier: &Path) -> Result<Value> {
    let arbre = arbre_seul(dossier)?;
    let texte = |f: &Path| f.to_string_lossy().replace('\\', "/");
    let sans_fin = |f: &Path| texte(&f.with_extension(""));
    let de_genre = |sous: &str, fin: &str, partout: bool| -> Vec<PathBuf> {
        let l = fichiers(&dossier.join(sous), partout).into_iter();
        l.filter(|f| f.extension().is_some_and(|e| e.eq_ignore_ascii_case(fin)))
            .collect()
    };
    let actives = |c: &ConfFile| -> Vec<String> {
        let l = c.noms().filter(|n| *n != "default");
        l.filter(|n| !c.valeur(n, "disabled").is_some_and(booleen))
            .map(str::to_string)
            .collect()
    };
    let vues: BTreeSet<String> = ["default", "local"]
        .iter()
        .flat_map(|c| de_genre(&format!("{c}/{VUES}"), "xml", false))
        .map(|f| sans_fin(&f))
        .collect();
    let extensions: Vec<String> = de_genre(EXTENSIONS, "html", false)
        .iter()
        .map(|f| format!("{nom}.{}", sans_fin(f)))
        .collect();
    let scripts: Vec<String> = de_genre(PUBLIES, "js", true)
        .iter()
        .filter(|f| !f.starts_with("extensions"))
        .map(|f| texte(f))
        .collect();
    let programmes: Vec<String> = fichiers(&dossier.join("bin"), true)
        .iter()
        .map(|f| texte(f))
        .collect();
    let mut entrees = actives(&arbre.merged("inputs.conf"));
    entrees.retain(|n| n.contains("://") || n.contains(':'));
    entrees.extend(actives(&arbre.merged("db_inputs.conf")));
    let recherches = arbre.merged("savedsearches.conf");
    let mut planifiees = actives(&recherches);
    planifiees.retain(|n| recherches.valeur(n, "enableSched").is_some_and(booleen));
    let roles = arbre.merged("authorize.conf");
    let roles: Vec<&str> = roles
        .noms()
        .filter_map(|n| n.strip_prefix("role_"))
        .collect();
    let indexes = arbre.merged("indexes.conf");
    let confs: BTreeSet<String> = ["default", "local"]
        .iter()
        .flat_map(|c| de_genre(c, "conf", false))
        .map(|f| sans_fin(&f))
        .collect();
    let (lus, sans_effet): (Vec<_>, Vec<_>) =
        confs.into_iter().partition(|c| LUS.contains(&c.as_str()));
    let tous = fichiers(dossier, true);
    let taille = tous.iter().filter_map(|f| dossier.join(f).metadata().ok());
    let mut c = Fiche::lire(nom, dossier).json();
    let contenu = json!({
        "views": vues,
        "extensions": extensions,
        "dashboard_scripts": scripts,
        "programs": programmes,
        "inputs": entrees,
        "scheduled_searches": planifiees,
        "roles": roles,
        "indexes": indexes.noms().filter(|n| *n != "default").collect::<Vec<_>>(),
        "lookups": de_genre("lookups", "csv", false).iter().map(|f| texte(f)).collect::<Vec<_>>(),
        "configuration": lus,
        "ignored_configuration": sans_effet,
        "files": tous.len(),
        "size": taille.map(|m| m.len()).sum::<u64>(),
    });
    if let (Some(c), Value::Object(l)) = (c.as_object_mut(), contenu) {
        c.extend(l);
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use urbex_core::config::parse_conf;

    #[test]
    fn seul_ce_qui_se_lit_au_demarrage_demande_un_redemarrage() {
        for (fichier, texte, attendu) in [
            ("indexes.conf", "[a]\nhomePath = x\n", true),
            ("server.conf", "[general]\n", false),
            ("props.conf", "[a]\nEXTRACT-x = y\nKV_MODE = json\n", false),
            ("props.conf", "[a]\nTIME_FORMAT = %s\n", true),
            ("props.conf", "[a]\nTRANSFORMS-x = y\n", true),
            ("macros.conf", "[a]\ndefinition = x\n", false),
        ] {
            let mut a = ConfTree::default();
            let f = Path::new("apps/x/default").join(fichier);
            a.insert(f, parse_conf(texte));
            assert_eq!(au_demarrage(&a), attendu, "{fichier} {texte}");
        }
    }
}

//! Lecture des fichiers de configuration .conf de Splunk.
//!
//! Format : stanzas [nom], paires clé = valeur, commentaires '#', une stanza
//! [default] au plus par fichier. La précédence (system/local > apps/*/local >
//! apps/*/default > system/default) est appliquée par le chargeur.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct ConfFile {
    /// Stanzas dans l'ordre de lecture ; la clé est le nom de stanza.
    pub stanzas: BTreeMap<String, BTreeMap<String, String>>,
}

impl ConfFile {
    pub fn get(&self, stanza: &str, key: &str) -> Option<&str> {
        self.stanzas.get(stanza)?.get(key).map(|s| s.as_str())
    }

    /// Toutes les stanzas qui correspondent au préfixe (ex. "tcpout").
    pub fn stanzas_with_prefix(&self, prefix: &str) -> Vec<(&str, &BTreeMap<String, String>)> {
        self.stanzas
            .iter()
            .filter(|(name, _)| name.starts_with(prefix))
            .map(|(name, kv)| (name.as_str(), kv))
            .collect()
    }
}

/// Parse le contenu d'un .conf.
pub fn parse_conf(content: &str) -> ConfFile {
    let mut file = ConfFile::default();
    let mut current = String::from("default");
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current = name.trim().to_string();
            file.stanzas.entry(current.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let value = v.trim().to_string();
            file.stanzas
                .entry(current.clone())
                .or_default()
                .insert(key, value);
        }
    }
    file
}

/// Charge un .conf depuis le disque.
pub fn load_conf(path: &Path) -> anyhow::Result<ConfFile> {
    let content = std::fs::read_to_string(path)?;
    Ok(parse_conf(&content))
}

/// Configuration effective, fusionnée selon la précédence de Splunk.
#[derive(Debug, Clone, Default)]
pub struct ConfTree {
    /// chemin relatif (ex. "system/local/props.conf") -> contenu fusionné
    files: BTreeMap<PathBuf, ConfFile>,
}

impl ConfTree {
    /// Ajoute un fichier .conf en appliquant la précédence : un fichier de plus
    /// haute priorité écrase les valeurs déjà connues.
    pub fn insert(&mut self, relative: PathBuf, file: ConfFile) {
        let entry = self.files.entry(relative.clone()).or_default();
        for (stanza, kv) in file.stanzas {
            let target = entry.stanzas.entry(stanza).or_default();
            for (k, v) in kv {
                target.insert(k, v);
            }
        }
    }

    pub fn get(&self, relative: &Path, stanza: &str, key: &str) -> Option<&str> {
        self.files.get(relative)?.get(stanza, key)
    }

    pub fn file(&self, relative: &Path) -> Option<&ConfFile> {
        self.files.get(relative)
    }

    /// Charge l'arborescence $SPLUNK_HOME/etc en appliquant la précédence :
    /// system/local > apps/<app>/local > apps/<app>/default > system/default.
    pub fn load_etc(root: &Path) -> anyhow::Result<ConfTree> {
        let mut tree = ConfTree::default();
        let system_default = root.join("system/default");
        if system_default.is_dir() {
            for entry in std::fs::read_dir(&system_default)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) == Some("conf") {
                    let rel = Path::new("system/default").join(path.file_name().unwrap());
                    tree.insert(rel, load_conf(&path)?);
                }
            }
        }
        let apps = root.join("apps");
        if apps.is_dir() {
            for app in std::fs::read_dir(&apps)? {
                let app_path = app?.path();
                if !app_path.is_dir() {
                    continue;
                }
                let app_name = app_path.file_name().unwrap().to_string_lossy().to_string();
                for kind in ["default", "local"] {
                    let dir = app_path.join(kind);
                    if !dir.is_dir() {
                        continue;
                    }
                    for entry in std::fs::read_dir(&dir)? {
                        let path = entry?.path();
                        if path.extension().and_then(|e| e.to_str()) == Some("conf") {
                            let rel = Path::new("apps").join(&app_name).join(kind).join(path.file_name().unwrap());
                            tree.insert(rel, load_conf(&path)?);
                        }
                    }
                }
            }
        }
        let system_local = root.join("system/local");
        if system_local.is_dir() {
            for entry in std::fs::read_dir(&system_local)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) == Some("conf") {
                    let rel = Path::new("system/local").join(path.file_name().unwrap());
                    tree.insert(rel, load_conf(&path)?);
                }
            }
        }
        Ok(tree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stanzas_and_keys() {
        let c = parse_conf("# comment\n[default]\nindex = main\n[props]\nsourcetype = web\n");
        assert_eq!(c.get("default", "index"), Some("main"));
        assert_eq!(c.get("props", "sourcetype"), Some("web"));
    }

    #[test]
    fn precedence_keeps_last_inserted_value() {
        let mut tree = ConfTree::default();
        tree.insert(PathBuf::from("system/default/props.conf"), parse_conf("[a]\nk = 1\n"));
        tree.insert(PathBuf::from("system/local/props.conf"), parse_conf("[a]\nk = 2\n"));
        assert_eq!(tree.get(Path::new("system/local/props.conf"), "a", "k"), Some("2"));
    }
}

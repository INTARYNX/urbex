//! Collecte des evenements : point d'entree HTTP et surveillance de
//! fichiers (comme les entrees [monitor://...] de Splunk).

use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use tokio::sync::mpsc;

/// Evenement recu par le point d'entree HTTP.
#[derive(Debug, Deserialize)]
pub struct HecEvent {
    #[serde(default)]
    pub time: Option<f64>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub sourcetype: Option<String>,
    #[serde(default)]
    pub index: Option<String>,
    #[serde(default)]
    pub event: Option<String>,
    #[serde(default)]
    pub fields: Option<HashMap<String, Value>>,
}

impl HecEvent {
    /// Convertit l'evenement en document transmissible a l'indexeur.
    pub fn to_payload(&self) -> Value {
        let mut out = serde_json::Map::new();
        if let Some(t) = self.time {
            out.insert("time".into(), json!(t));
        }
        if let Some(v) = &self.host {
            out.insert("host".into(), json!(v));
        }
        if let Some(v) = &self.source {
            out.insert("source".into(), json!(v));
        }
        if let Some(v) = &self.sourcetype {
            out.insert("sourcetype".into(), json!(v));
        }
        if let Some(v) = &self.index {
            out.insert("index".into(), json!(v));
        }
        out.insert(
            "event".into(),
            json!(self.event.clone().unwrap_or_default()),
        );
        if let Some(fields) = &self.fields {
            if !fields.is_empty() {
                let mut map = serde_json::Map::new();
                for (k, v) in fields {
                    map.insert(k.clone(), v.clone());
                }
                out.insert("fields".into(), Value::Object(map));
            }
        }
        Value::Object(out)
    }
}

/// Surveille des fichiers et emet les lignes nouvelles.
#[derive(Debug, Default)]
pub struct FileWatcher {
    /// Position de lecture dans chaque fichier.
    offsets: HashMap<PathBuf, u64>,
}

impl FileWatcher {
    /// Lit les lignes nouvelles de tous les fichiers surveilles.
    pub async fn poll(
        &mut self,
        specs: &[crate::config::MonitorSpec],
        tx: &mpsc::Sender<Value>,
    ) -> Result<usize> {
        let mut count = 0;
        for spec in specs {
            for path in expand(spec.path.clone()) {
                count += self.read_new_lines(&path, spec, tx).await?;
            }
        }
        Ok(count)
    }

    /// Lit les lignes ajoutees depuis la derniere lecture.
    async fn read_new_lines(
        &mut self,
        path: &PathBuf,
        spec: &crate::config::MonitorSpec,
        tx: &mpsc::Sender<Value>,
    ) -> Result<usize> {
        let Ok(meta) = std::fs::metadata(path) else {
            return Ok(0);
        };
        let len = meta.len();
        let offset = self.offsets.entry(path.clone()).or_insert(0);
        // Le fichier a ete tronque ou remplace : on repart du debut.
        if len < *offset {
            *offset = 0;
        }
        if len == *offset {
            return Ok(0);
        }
        let mut file = std::fs::File::open(path)?;
        use std::io::{Read, Seek};
        file.seek(std::io::SeekFrom::Start(*offset))?;
        // Lecture en octets, limitee aux octets presents au debut du tour :
        // read_to_string echouerait sur un fichier non UTF-8 (journal
        // binaire, encodage local) et la surveillance resterait bloquee.
        let mut brut = Vec::new();
        file.take(len.saturating_sub(*offset))
            .read_to_end(&mut brut)?;
        // On ne consomme que les lignes completes : la derniere peut encore
        // s'achever. Le decoupage se fait sur les octets pour que la
        // position reste exacte, puis chaque ligne est decodee a la tolerance.
        let consumed = brut
            .iter()
            .rposition(|b| *b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        *offset += consumed as u64;
        let texte = String::from_utf8_lossy(&brut[..consumed]);
        let mut count = 0;
        for line in texte.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let event = json!({
                "event": line,
                "index": spec.index,
                "sourcetype": spec.sourcetype,
                "source": path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
            });
            if tx.send(event).await.is_err() {
                break;
            }
            count += 1;
        }
        Ok(count)
    }
}

/// Un chemin surveille peut designer un fichier ou un repertoire.
fn expand(path: PathBuf) -> Vec<PathBuf> {
    if path.is_dir() {
        let mut out: Vec<PathBuf> = std::fs::read_dir(&path)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    } else {
        vec![path]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lit_un_fichier_non_utf8_sans_se_bloquer() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-forwarder")
            .join("octets-invalides");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("brut.log");
        std::fs::write(&file, b"ligne1\n\xff\xfe\n").unwrap();

        let spec = crate::config::MonitorSpec {
            path: file.clone(),
            index: "main".into(),
            sourcetype: "app".into(),
        };
        let (tx, mut rx) = mpsc::channel(10);
        let mut watcher = FileWatcher::default();

        assert_eq!(
            watcher
                .poll(std::slice::from_ref(&spec), &tx)
                .await
                .unwrap(),
            2
        );
        assert_eq!(rx.recv().await.unwrap()["event"], json!("ligne1"));
        let seconde = rx.recv().await.unwrap();
        assert!(seconde["event"].as_str().unwrap().contains('\u{FFFD}'));

        // La position a bien avance : la ligne suivante n'est pas relue.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        use std::io::Write;
        writeln!(f, "ligne3").unwrap();
        drop(f);
        assert_eq!(watcher.poll(&[spec], &tx).await.unwrap(), 1);
        assert_eq!(rx.recv().await.unwrap()["event"], json!("ligne3"));
    }

    #[tokio::test]
    async fn lit_les_lignes_nouvelles() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-forwarder")
            .join("watch");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("app.log");
        std::fs::write(&file, "ligne1\nligne2\n").unwrap();

        let spec = crate::config::MonitorSpec {
            path: file.clone(),
            index: "main".into(),
            sourcetype: "app".into(),
        };
        let (tx, mut rx) = mpsc::channel(10);
        let mut watcher = FileWatcher::default();

        assert_eq!(
            watcher
                .poll(std::slice::from_ref(&spec), &tx)
                .await
                .unwrap(),
            2
        );
        let first = rx.recv().await.unwrap();
        assert_eq!(first["event"], json!("ligne1"));
        assert_eq!(first["sourcetype"], json!("app"));
        // La deuxieme ligne est deja dans la file.
        let second = rx.recv().await.unwrap();
        assert_eq!(second["event"], json!("ligne2"));

        // Rien de neuf : aucune ligne relue.
        assert_eq!(
            watcher
                .poll(std::slice::from_ref(&spec), &tx)
                .await
                .unwrap(),
            0
        );

        // Une ligne de plus est prise en compte.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        use std::io::Write;
        writeln!(f, "ligne3").unwrap();
        drop(f);
        assert_eq!(watcher.poll(&[spec], &tx).await.unwrap(), 1);
        let third = rx.recv().await.unwrap();
        assert_eq!(third["event"], json!("ligne3"));
    }
}

//! File d'attente sur disque.
//!
//! Un forwarder leger ne doit jamais perdre d'evenement : ce qui n'a pas pu
//! etre envoye est ecrit dans un spool, puis rejoue au demarrage. Le spool
//! est un fichier texte, un evenement JSON par ligne.

use anyhow::{Context, Result};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "pending.jsonl";

/// Spool : un fichier d'attente des evenements a envoyer.
#[derive(Debug, Clone)]
pub struct Spool {
    path: PathBuf,
}

impl Spool {
    /// Ouvre (ou cree) le spool dans le repertoire donne.
    pub fn new(dir: impl AsRef<Path>) -> Result<Spool> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creation du repertoire de spool {}", dir.display()))?;
        Ok(Spool {
            path: dir.join(FILE_NAME),
        })
    }

    /// Ajoute un evenement a la file.
    pub fn append(&self, event: &Value) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("ouverture du spool {}", self.path.display()))?;
        let line = serde_json::to_string(event)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        Ok(())
    }

    /// Evenements en attente, dans l'ordre d'arrivee.
    pub fn pending(&self) -> Result<Vec<Value>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path)?;
        let mut out = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(&line) {
                Ok(v) => out.push(v),
                // Une ligne corrompue ne doit pas bloquer tout le spool.
                Err(e) => tracing::warn!("ligne de spool illisible, ignoree : {e}"),
            }
        }
        Ok(out)
    }

    /// Retire les n premiers evenements (envoyes avec succes).
    pub fn acknowledge(&self, count: usize) -> Result<()> {
        let pending = self.pending()?;
        if count == 0 {
            return Ok(());
        }
        let remaining = pending.into_iter().skip(count).collect::<Vec<_>>();
        let mut file = File::create(&self.path)?;
        for event in remaining {
            writeln!(file, "{}", serde_json::to_string(&event)?)?;
        }
        file.flush()?;
        Ok(())
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spool_dir(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-forwarder")
            .join(name)
    }

    #[test]
    fn conserve_les_evenements_en_attente() {
        let dir = spool_dir("spool");
        let _ = std::fs::remove_dir_all(&dir);
        let spool = Spool::new(&dir).unwrap();
        assert!(spool.pending().unwrap().is_empty());
        spool.append(&json!({"event": "un"})).unwrap();
        spool.append(&json!({"event": "deux"})).unwrap();
        assert_eq!(spool.pending().unwrap().len(), 2);
        assert_eq!(spool.pending().unwrap()[0]["event"], json!("un"));

        spool.acknowledge(1).unwrap();
        assert_eq!(spool.pending().unwrap().len(), 1);
        assert_eq!(spool.pending().unwrap()[0]["event"], json!("deux"));
    }
}

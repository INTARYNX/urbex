//! Journal d'audit : trace des actions sensibles, une ligne JSON par
//! evenement, dans un fichier appendu avec rotation.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Taille au-dela de laquelle le journal est mis en rotation.
pub const MAX_AUDIT_BYTES: u64 = 10 * 1024 * 1024;

/// Une entree du journal d'audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Horodatage epoch en millisecondes.
    pub ts: i64,
    /// Compte concerne, ou "anonymous".
    pub user: String,
    /// Action realisee : "login", "search", "ingest", "config", ...
    pub action: String,
    /// Objet de l'action : index, identifiant de job, ...
    #[serde(default)]
    pub target: String,
    /// Resultat : "success", "denied", "failure".
    pub result: String,
    /// Origine de l'appel (adresse IP si elle est connue).
    #[serde(default)]
    pub source: String,
    /// Detail libre de l'action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditEvent {
    /// Construit une entree horodatee a l'instant present.
    pub fn new(user: &str, action: &str, result: &str) -> AuditEvent {
        AuditEvent {
            ts: chrono::Utc::now().timestamp_millis(),
            user: user.to_string(),
            action: action.to_string(),
            target: String::new(),
            result: result.to_string(),
            source: String::new(),
            detail: None,
        }
    }

    /// Renseigne l'objet concerne.
    pub fn with_target(mut self, target: impl Into<String>) -> AuditEvent {
        self.target = target.into();
        self
    }

    /// Renseigne l'origine de l'appel.
    pub fn with_source(mut self, source: impl Into<String>) -> AuditEvent {
        self.source = source.into();
        self
    }

    /// Renseigne le detail de l'action.
    pub fn with_detail(mut self, detail: impl Into<String>) -> AuditEvent {
        self.detail = Some(detail.into());
        self
    }
}

/// Le journal d'audit : un fichier appendu, une ligne JSON par entree.
pub struct AuditLog {
    path: PathBuf,
    writer: Mutex<BufWriter<File>>,
}

impl AuditLog {
    /// Ouvre (ou cree) le journal et positionne l'ecriture en fin de fichier.
    pub fn open(path: impl AsRef<Path>) -> Result<AuditLog> {
        let path = path.as_ref().to_path_buf();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creation du repertoire d'audit impossible : {dir:?}"))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("ouverture du journal d'audit impossible : {path:?}"))?;
        Ok(AuditLog {
            path,
            writer: Mutex::new(BufWriter::new(file)),
        })
    }

    /// Chemin du journal.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Enregistre une entree. Une erreur d'ecriture n'interrompt pas le
    /// service : elle est seulement journalisee sur la sortie d'erreur.
    pub fn record(&self, event: &AuditEvent) {
        let Ok(line) = serde_json::to_string(event) else {
            tracing::warn!("entree d'audit serialisable impossible");
            return;
        };
        let mut guard = match self.writer.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("journal d'audit verrouille : {e}");
                return;
            }
        };
        if let Err(e) = guard
            .write_all(line.as_bytes())
            .and_then(|_| guard.write_all(b"\n"))
            .and_then(|_| guard.flush())
        {
            tracing::warn!("ecriture du journal d'audit impossible : {e}");
        }
    }

    /// Enregistre une entree construite a la volee.
    pub fn log(&self, event: AuditEvent) {
        self.record(&event);
    }
}

/// Fait tourner le journal quand il devient trop gros : le fichier courant
/// est renomme en `.1` et un nouveau fichier est cree.
pub fn rotate_if_needed(path: &Path, max_bytes: u64) -> Result<()> {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size < max_bytes {
        return Ok(());
    }
    let mut rotated = path.as_os_str().to_os_string();
    rotated.push(".1");
    std::fs::rename(path, PathBuf::from(rotated))?;
    Ok(())
}

/// Relit les dernieres entrees du journal, les plus recentes d'abord.
pub fn read_recent(path: &Path, limit: usize) -> Result<Vec<AuditEvent>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(1024 * 1024);
    file.seek(SeekFrom::Start(start))?;
    // Lecture en octets puis decodage tolerant : la fenetre d'un megaoctet
    // peut commencer au milieu d'un caractere multioctet, et une entree
    // ecrite par une autre version ne doit pas faire echouer la lecture.
    // La premiere ligne, eventuellement tronquee, ne s'analyse pas et est
    // ignoree par le filtre ci-dessous.
    let mut brut = Vec::new();
    file.read_to_end(&mut brut)?;
    let buffer = String::from_utf8_lossy(&brut);
    let mut events: Vec<AuditEvent> = buffer
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    events.reverse();
    events.truncate(limit);
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("urbex-audit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ecrit_et_relit_les_entrees() {
        let dir = temp_dir("ecrit");
        let path = dir.join("audit.log");
        let log = AuditLog::open(&path).unwrap();
        log.log(AuditEvent::new("alice", "login", "success"));
        log.log(
            AuditEvent::new("alice", "search", "success")
                .with_target("main")
                .with_detail("search index=main"),
        );
        let events = read_recent(&path, 10).unwrap();
        assert_eq!(events.len(), 2);
        // Les plus recentes d'abord.
        assert_eq!(events[0].action, "search");
        assert_eq!(events[0].target, "main");
        assert_eq!(events[1].user, "alice");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn le_fichier_absent_donne_une_liste_vide() {
        let events = read_recent(Path::new("/nonexistent/urbex/audit.log"), 5).unwrap();
        assert!(events.is_empty());
    }

    #[test]
    fn la_rotation_renomme_le_fichier() {
        let dir = temp_dir("rotation");
        let path = dir.join("audit.log");
        std::fs::write(&path, vec![b'x'; 2048]).unwrap();
        rotate_if_needed(&path, 1024).unwrap();
        assert!(!path.exists());
        assert!(dir.join("audit.log.1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn la_lecture_recente_supporte_une_fenetre_coupee_en_plein_caractere() {
        let dir = temp_dir("multioctet");
        let path = dir.join("audit.log");
        // Plus d'un megaoctet de caracteres multioctets, puis une entree
        // valide : la fenetre de lecture commence au milieu d'un caractere.
        let mut contenu = "é".repeat(600_000);
        contenu.push('\n');
        let entree = AuditEvent::new("alice", "search", "success");
        contenu.push_str(&serde_json::to_string(&entree).unwrap());
        contenu.push('\n');
        std::fs::write(&path, contenu).unwrap();
        let events = read_recent(&path, 10).expect("la lecture ne doit pas echouer");
        assert!(!events.is_empty());
        assert_eq!(events[0].action, "search");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn une_entree_sans_detail_omet_le_champ() {
        let e = AuditEvent::new("bob", "logout", "success");
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("detail"));
    }
}

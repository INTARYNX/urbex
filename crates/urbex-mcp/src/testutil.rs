//! Tools shared by the tests of the crate.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Counter to tell apart two tests that have the same name.
static COMPTEUR: AtomicU64 = AtomicU64::new(0);

/// Creates a unique temporary folder for a test.
///
/// The folder is created under the system's temporary directory and must be removed
/// by the test that uses it. The name alone is not enough: the tests of one binary
/// run in parallel in the same process, and two tests sharing a name would remove
/// each other's folder.
pub fn dossier_temporaire(nom: &str) -> PathBuf {
    let numero = COMPTEUR.fetch_add(1, Ordering::Relaxed);
    let base =
        std::env::temp_dir().join(format!("urbex-mcp-{nom}-{}-{numero}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("creation du dossier temporaire");
    base
}

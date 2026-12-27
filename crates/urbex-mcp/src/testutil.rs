//! Outils partages par les tests du crate.

use std::path::PathBuf;

/// Cree un dossier temporaire unique pour un test.
///
/// Le dossier est cree sous le repertoire temporaire du systeme et doit etre
/// supprime par le test qui l'utilise.
pub fn dossier_temporaire(nom: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("urbex-mcp-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("creation du dossier temporaire");
    base
}

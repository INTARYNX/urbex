//! Outils partages par les tests du crate.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Compteur pour distinguer deux tests qui portent le meme nom.
static COMPTEUR: AtomicU64 = AtomicU64::new(0);

/// Cree un dossier temporaire unique pour un test.
///
/// Le dossier est cree sous le repertoire temporaire du systeme et doit etre
/// supprime par le test qui l'utilise. Le nom seul ne suffit pas : les tests
/// d'un meme binaire tournent en parallele dans le meme processus, et deux
/// tests qui partagent un nom se supprimeraient mutuellement leur dossier.
pub fn dossier_temporaire(nom: &str) -> PathBuf {
    let numero = COMPTEUR.fetch_add(1, Ordering::Relaxed);
    let base =
        std::env::temp_dir().join(format!("urbex-mcp-{nom}-{}-{numero}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("creation du dossier temporaire");
    base
}

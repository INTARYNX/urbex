//! Entretien des resumes de data models, dans un fil a part : un premier resume
//! peut durer, et ne doit retarder ni la retention ni l'enregistrement.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use urbex_core::index::IndexStore;
use urbex_core::langage::resumes;

/// Pause entre deux passages. Un passage sans rien a faire ne lit que des
/// repertoires.
const PAUSE: Duration = Duration::from_secs(30);

pub struct Entretien {
    arret: Arc<AtomicBool>,
    fil: JoinHandle<()>,
}

impl Entretien {
    pub fn demarrer(store: Arc<IndexStore>) -> Entretien {
        let arret = Arc::new(AtomicBool::new(false));
        let vu = arret.clone();
        let fil = std::thread::spawn(move || {
            let arreter = || vu.load(Ordering::Relaxed);
            while !arreter() {
                resumes::entretenir(&store, &arreter);
                std::thread::park_timeout(PAUSE);
            }
        });
        Entretien { arret, fil }
    }

    /// Attend la fin du passage en cours : apres un redemarrage, un autre
    /// processus tient les memes fichiers.
    pub fn arreter(self) {
        self.arret.store(true, Ordering::Relaxed);
        self.fil.thread().unpark();
        let _ = self.fil.join();
    }
}

//! Maintenance of data model summaries, in a separate thread: a first summary may
//! take long, and must delay neither retention nor saving. A second thread entrusts
//! the indexers with the models of this search head.

use crate::noeud::Noeud;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use urbex_core::index::IndexStore;
use urbex_core::langage::resumes;

/// Pause between two passes. A pass with nothing to do only reads directories.
const PAUSE: Duration = Duration::from_secs(30);

/// One pass; what it receives says whether it must stop.
type Passage = Box<dyn Fn(&dyn Fn() -> bool) + Send>;

/// A thread that repeats a pass, and the bell that shortens its pause.
struct Fil {
    sonnette: SyncSender<()>,
    fil: JoinHandle<()>,
}

/// The pause waits for a bell and not `park`: `thread::scope`, which the passes use,
/// wakes the calling thread and would cancel the pause.
fn repeter(arret: &Arc<AtomicBool>, passage: Passage) -> Fil {
    let (sonnette, sonne) = sync_channel(1);
    let vu = arret.clone();
    let fil = std::thread::spawn(move || {
        let arreter = || vu.load(Ordering::Relaxed);
        while !arreter() {
            passage(&arreter);
            if sonne.recv_timeout(PAUSE) == Err(RecvTimeoutError::Disconnected) {
                return;
            }
        }
    });
    Fil { sonnette, fil }
}

pub struct Entretien {
    arret: Arc<AtomicBool>,
    fils: Vec<Fil>,
}

impl Entretien {
    pub fn demarrer(store: Arc<IndexStore>, noeud: Arc<Noeud>) -> Entretien {
        let arret = Arc::new(AtomicBool::new(false));
        let (s, n) = (store.clone(), noeud.clone());
        let tenir = repeter(
            &arret,
            Box::new(move |arreter| resumes::entretenir(&s, &n.paquets.presents(), arreter)),
        );
        noeud.paquets.reveiller(tenir.sonnette.clone());
        let confier = repeter(
            &arret,
            Box::new(move |_| {
                if let Some(c) = urbex_core::backend::Backend::context(&*store) {
                    noeud.confier_les_modeles(&c);
                }
            }),
        );
        Entretien {
            arret,
            fils: vec![tenir, confier],
        }
    }

    /// Waits for the end of the current pass: after a restart, another process holds the
    /// same files.
    pub fn arreter(self) {
        self.arret.store(true, Ordering::Relaxed);
        for f in self.fils {
            let _ = f.sonnette.try_send(());
            let _ = f.fil.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn un_passage_attend_la_pause_ou_la_sonnette() {
        let arret = Arc::new(AtomicBool::new(false));
        let passages = Arc::new(AtomicUsize::new(0));
        let n = passages.clone();
        let f = repeter(
            &arret,
            Box::new(move |_| {
                // Like a question asked to all the indexers.
                std::thread::scope(|s| s.spawn(|| ()).join().unwrap());
                n.fetch_add(1, Ordering::Relaxed);
            }),
        );
        let laisser = || std::thread::sleep(Duration::from_millis(300));
        laisser();
        assert_eq!(passages.load(Ordering::Relaxed), 1);
        f.sonnette.try_send(()).unwrap();
        laisser();
        assert_eq!(passages.load(Ordering::Relaxed), 2);
        arret.store(true, Ordering::Relaxed);
        f.sonnette.try_send(()).unwrap();
        f.fil.join().unwrap();
        assert_eq!(passages.load(Ordering::Relaxed), 2);
    }
}

//! Partage d'un travail entre les coeurs de la machine.

use crate::time::{au_fuseau, fuseau_du_compte};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Applique `f` a des lots d'au moins `minimum` elements, en parallele, et rend
/// les resultats dans l'ordre. Sans element, `f` recoit un lot vide.
pub fn sur_les_lots<T: Sync, R: Send>(
    l: &[T],
    minimum: usize,
    f: impl Fn(&[T]) -> R + Sync,
) -> Vec<R> {
    let fils = std::thread::available_parallelism().map_or(1, |n| n.get());
    // Des lots plus nombreux que les fils : un coeur lent ne retarde pas tout.
    let taille = l.len().div_ceil(fils * 3).max(minimum);
    if l.len() <= taille {
        return vec![f(l)];
    }
    let lots: Vec<&[T]> = l.chunks(taille).collect();
    let suivant = AtomicUsize::new(0);
    let faits: Vec<Mutex<Option<R>>> = lots.iter().map(|_| Mutex::new(None)).collect();
    let fuseau = fuseau_du_compte();
    std::thread::scope(|s| {
        for _ in 0..fils.min(lots.len()) {
            s.spawn(|| {
                au_fuseau(fuseau, || loop {
                    let i = suivant.fetch_add(1, Ordering::Relaxed);
                    let Some(lot) = lots.get(i) else { break };
                    let r = f(lot);
                    *faits[i].lock().unwrap() = Some(r);
                })
            });
        }
    });
    let faits = faits.into_iter();
    faits
        .map(|m| m.into_inner().unwrap().expect("chaque lot est traite"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l_ordre_des_lots_est_garde() {
        let l: Vec<u32> = (0..10_000).collect();
        let r = sur_les_lots(&l, 7, |lot| lot.to_vec()).concat();
        assert_eq!(r, l);
        assert_eq!(sur_les_lots(&[0u8; 0], 7, <[u8]>::len), [0]);
    }

    #[test]
    fn les_fils_gardent_le_fuseau_du_compte() {
        let paris = crate::time::Fuseau::lire("Europe/Paris");
        let l = [0u8; 1000];
        let vus = au_fuseau(paris, || sur_les_lots(&l, 1, |_| fuseau_du_compte()));
        assert!(vus.iter().all(|f| *f == paris));
        assert_eq!(fuseau_du_compte(), None);
    }
}

//! Acknowledgements of the collector (`useACK`): a sending is confirmed when all its
//! events are on disk, in the index or in its journal.
//!
//! A marker follows the events of the sending in the pipeline, which keeps the
//! order of arrival: when it reaches the writing, they have gone through it.

use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use urbex_core::event::Event;
use urbex_core::index::IndexStore;
use urbex_core::ingest::{EventSink, Refuse};

/// Unanswered sendings a channel may accumulate, and number of channels: Splunk's
/// values (`limits.conf`, [http_input]).
const MAX_PAR_CANAL: usize = 1_000_000;
const MAX_CANAUX: usize = 1_000_000;

/// Token and channel: a client does not see the sendings of another.
pub type Cle = (String, String);

struct Canal {
    suivant: u64,
    /// Sendings whose `true` has not been returned yet; true once written.
    envois: BTreeMap<u64, bool>,
    vu: Instant,
}

#[derive(Default)]
struct Etat {
    canaux: HashMap<Cle, Canal>,
    /// Markers in the pipeline.
    en_route: HashMap<i64, (Cle, u64)>,
    dernier: i64,
    /// An event has been given up since the last marker.
    perdu: bool,
}

/// Writes into the indexes, and notes the passing of the markers.
pub struct Accuses {
    store: Arc<IndexStore>,
    /// Forgetting of silent channels (`ackIdleCleanup`, `maxIdleTime`).
    oubli: Option<Duration>,
    etat: Mutex<Etat>,
}

impl Accuses {
    pub fn new(store: Arc<IndexStore>, oubli: Option<Duration>) -> Accuses {
        Accuses {
            store,
            oubli,
            etat: Mutex::default(),
        }
    }

    /// Opens a sending: its number in the channel, and the marker to submit after its
    /// events. `None` if the client never queries its acknowledgements.
    pub fn ouvrir(&self, cle: &Cle) -> Option<(u64, i64)> {
        let mut e = self.etat.lock().unwrap();
        if let Some(duree) = self.oubli {
            e.canaux
                .retain(|c, canal| c == cle || canal.vu.elapsed() < duree);
        }
        if !e.canaux.contains_key(cle) && e.canaux.len() >= MAX_CANAUX {
            return None;
        }
        let canal = e.canaux.entry(cle.clone()).or_insert_with(|| Canal {
            suivant: 0,
            envois: BTreeMap::new(),
            vu: Instant::now(),
        });
        canal.vu = Instant::now();
        if canal.envois.len() >= MAX_PAR_CANAL {
            return None;
        }
        let numero = canal.suivant;
        canal.suivant += 1;
        canal.envois.insert(numero, false);
        e.dernier += 1;
        let id = e.dernier;
        e.en_route.insert(id, (cle.clone(), numero));
        Some((numero, id))
    }

    /// State of the sendings asked for. A confirmed sending is forgotten at once, as in
    /// Splunk: asking again returns false.
    pub fn interroger(&self, cle: &Cle, numeros: &[u64]) -> BTreeMap<u64, bool> {
        let mut r: BTreeMap<u64, bool> = numeros.iter().map(|n| (*n, false)).collect();
        let ecrits: Vec<u64> = {
            let mut e = self.etat.lock().unwrap();
            let Some(canal) = e.canaux.get_mut(cle) else {
                return r;
            };
            canal.vu = Instant::now();
            let ecrit = |n: &&u64| canal.envois.get(n) == Some(&true);
            r.keys().filter(ecrit).copied().collect()
        };
        if ecrits.is_empty() {
            return r;
        }
        if let Err(e) = self.store.mettre_a_l_abri() {
            tracing::warn!("accuse de reception differe : {e:#}");
            return r;
        }
        if let Some(canal) = self.etat.lock().unwrap().canaux.get_mut(cle) {
            for n in ecrits {
                r.insert(n, canal.envois.remove(&n).is_some());
            }
        }
        r
    }

    fn temoin_passe(&self, id: i64) {
        let mut e = self.etat.lock().unwrap();
        let perdu = std::mem::take(&mut e.perdu);
        let Some((cle, numero)) = e.en_route.remove(&id) else {
            return;
        };
        // A truncated sending is never confirmed: its sender will send it again.
        if let Some(canal) = e.canaux.get_mut(&cle).filter(|_| !perdu) {
            canal.envois.entry(numero).and_modify(|ecrit| *ecrit = true);
        }
    }
}

impl EventSink for Accuses {
    fn write(&self, events: &[Event]) -> Result<(), Refuse> {
        self.store.write(events)
    }

    fn abandonner(&self) {
        self.etat.lock().unwrap().perdu = true;
    }

    fn flush(&self) -> Result<()> {
        self.store.flush()
    }

    fn mettre_a_l_abri(&self) -> Result<()> {
        self.store.mettre_a_l_abri()
    }

    fn temoin(&self, id: i64) {
        self.temoin_passe(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use urbex_core::index::BucketConfig;

    fn ouvrir(nom: &str, oubli: Option<Duration>) -> Accuses {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-accuses")
            .join(nom);
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(dir, BucketConfig::default()).unwrap();
        Accuses::new(Arc::new(store), oubli)
    }

    fn evenement(index: &str, time: i64) -> Event {
        Event {
            time,
            index: index.into(),
            host: "h".into(),
            source: "s".into(),
            sourcetype: "st".into(),
            raw: "x".into(),
            fields: BTreeMap::new(),
        }
    }

    #[test]
    fn un_envoi_est_confirme_une_fois_ecrit_et_une_seule_fois() {
        let a = ouvrir("cycle", None);
        let cle = ("j".to_string(), "c".to_string());
        let (n0, t0) = a.ouvrir(&cle).unwrap();
        let (n1, t1) = a.ouvrir(&cle).unwrap();
        assert_eq!((n0, n1), (0, 1));
        a.write(&[evenement("main", 1)]).unwrap();
        assert_eq!(
            a.interroger(&cle, &[0, 1, 7]).into_values().max(),
            Some(false)
        );
        a.temoin(t0);
        let autre = ("j".to_string(), "d".to_string());
        assert!(!a.interroger(&autre, &[0])[&0]);
        let r = a.interroger(&cle, &[0, 1]);
        assert_eq!((r[&0], r[&1]), (true, false));
        assert!(!a.interroger(&cle, &[0])[&0]);
        a.temoin(t1);
        assert!(a.interroger(&cle, &[1])[&1]);
        assert_eq!(a.store.index_names(), ["main"]);
    }

    #[test]
    fn un_evenement_abandonne_prive_l_envoi_d_accuse() {
        let a = ouvrir("abandon", None);
        let cle = ("j".to_string(), "c".to_string());
        // Refuses, retries, then gives up.
        let (_, t) = a.ouvrir(&cle).unwrap();
        let faux = [evenement("main", 1), evenement("../x", 1)];
        assert_eq!(a.write(&faux).unwrap_err().ecrits, 1);
        a.abandonner();
        a.write(&[evenement("main", 2)]).unwrap();
        a.temoin(t);
        // Abandonne en dernier.
        let (_, t) = a.ouvrir(&cle).unwrap();
        a.abandonner();
        a.temoin(t);
        // The next sending does not suffer from it.
        let (_, t) = a.ouvrir(&cle).unwrap();
        a.write(&[evenement("main", 2)]).unwrap();
        a.temoin(t);
        let r = a.interroger(&cle, &[0, 1, 2]);
        assert_eq!(r.into_values().collect::<Vec<_>>(), [false, false, true]);
    }

    #[test]
    fn un_canal_muet_s_oublie_si_on_le_demande() {
        let a = ouvrir("oubli", Some(Duration::ZERO));
        let cles = ["c", "d"].map(|c| ("j".to_string(), c.to_string()));
        let (_, t) = a.ouvrir(&cles[0]).unwrap();
        a.ouvrir(&cles[1]).unwrap();
        a.temoin(t);
        assert!(!a.interroger(&cles[0], &[0])[&0]);
    }
}

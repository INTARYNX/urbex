//! Accuses de reception de la collecte (`useACK`) : un envoi est confirme quand
//! tous ses evenements sont sur le disque, dans l'index ou dans son journal.
//!
//! Un temoin suit les evenements de l'envoi dans le pipeline, qui garde l'ordre
//! d'arrivee : quand il parvient a l'ecriture, eux y sont passes.

use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use urbex_core::event::Event;
use urbex_core::index::IndexStore;
use urbex_core::ingest::{EventMeta, EventSink, RawLine};

/// Index du temoin ; aucun index ne peut porter ce nom.
const TEMOIN: &str = "\0accuse";

/// Envois sans reponse qu'un canal peut accumuler, et nombre de canaux : les
/// valeurs de Splunk (`limits.conf`, [http_input]).
const MAX_PAR_CANAL: usize = 1_000_000;
const MAX_CANAUX: usize = 1_000_000;

/// Jeton et canal : un client ne voit pas les envois d'un autre.
pub type Cle = (String, String);

struct Canal {
    suivant: u64,
    /// Envois dont `true` n'a pas encore ete rendu ; vrai une fois ecrits.
    envois: BTreeMap<u64, bool>,
    vu: Instant,
}

#[derive(Default)]
struct Etat {
    canaux: HashMap<Cle, Canal>,
    /// Temoins dans le pipeline.
    en_route: HashMap<i64, (Cle, u64)>,
    dernier: i64,
    /// Evenement refuse, que le pipeline va retenter ou abandonner.
    refuse: Option<(i64, String)>,
    /// Un evenement a ete abandonne depuis le dernier temoin.
    perdu: bool,
}

/// Ecrit dans les index, et releve le passage des temoins.
pub struct Accuses {
    store: Arc<IndexStore>,
    /// Oubli des canaux muets (`ackIdleCleanup`, `maxIdleTime`).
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

    /// Ouvre un envoi : son numero dans le canal, et le temoin a soumettre apres
    /// ses evenements. `None` si le client n'interroge jamais ses accuses.
    pub fn ouvrir(&self, cle: &Cle) -> Option<(u64, RawLine)> {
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
        let meta = EventMeta {
            index: TEMOIN.into(),
            ..Default::default()
        };
        let temoin = RawLine {
            entier: true,
            time: Some(id),
            ..RawLine::new("", meta)
        };
        Some((numero, temoin))
    }

    /// Etat des envois demandes. Un envoi confirme est aussitot oublie, comme
    /// chez Splunk : le redemander rend faux.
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
        let perdu = std::mem::take(&mut e.perdu) | e.refuse.take().is_some();
        let Some((cle, numero)) = e.en_route.remove(&id) else {
            return;
        };
        // Un envoi ampute n'est jamais confirme : son emetteur le renverra.
        if let Some(canal) = e.canaux.get_mut(&cle).filter(|_| !perdu) {
            canal.envois.entry(numero).and_modify(|ecrit| *ecrit = true);
        }
    }
}

impl EventSink for Accuses {
    fn write(&self, events: &[Event]) -> Result<()> {
        for e in events {
            if e.index == TEMOIN {
                self.temoin_passe(e.time);
                continue;
            }
            let issue = self.store.write_event(&e.index, e);
            let mut etat = self.etat.lock().unwrap();
            // Le pipeline retente le meme evenement ; un autre signifie qu'il a
            // renonce au precedent.
            let retente = etat
                .refuse
                .take()
                .is_none_or(|(t, brut)| t == e.time && brut == e.raw);
            etat.perdu |= !retente;
            if issue.is_err() {
                etat.refuse = Some((e.time, e.raw.clone()));
            }
            drop(etat);
            issue?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.store.flush()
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

    fn passer(a: &Accuses, temoin: &RawLine) {
        let t = evenement(&temoin.meta.index, temoin.time.unwrap());
        a.write(&[t]).unwrap();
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
        passer(&a, &t0);
        let autre = ("j".to_string(), "d".to_string());
        assert!(!a.interroger(&autre, &[0])[&0]);
        let r = a.interroger(&cle, &[0, 1]);
        assert_eq!((r[&0], r[&1]), (true, false));
        assert!(!a.interroger(&cle, &[0])[&0]);
        passer(&a, &t1);
        assert!(a.interroger(&cle, &[1])[&1]);
        assert_eq!(a.store.index_names(), ["main"]);
    }

    #[test]
    fn un_evenement_abandonne_prive_l_envoi_d_accuse() {
        let a = ouvrir("abandon", None);
        let cle = ("j".to_string(), "c".to_string());
        // Refuse, puis suivi d'un evenement accepte.
        let (_, t) = a.ouvrir(&cle).unwrap();
        assert!(a.write(&[evenement("../x", 1)]).is_err());
        a.write(&[evenement("main", 2)]).unwrap();
        passer(&a, &t);
        // Refuse en dernier.
        let (_, t) = a.ouvrir(&cle).unwrap();
        assert!(a.write(&[evenement("../x", 1)]).is_err());
        passer(&a, &t);
        // L'envoi suivant n'en souffre pas.
        let (_, t) = a.ouvrir(&cle).unwrap();
        a.write(&[evenement("main", 2)]).unwrap();
        passer(&a, &t);
        let r = a.interroger(&cle, &[0, 1, 2]);
        assert_eq!(r.into_values().collect::<Vec<_>>(), [false, false, true]);
    }

    #[test]
    fn un_canal_muet_s_oublie_si_on_le_demande() {
        let a = ouvrir("oubli", Some(Duration::ZERO));
        let cles = ["c", "d"].map(|c| ("j".to_string(), c.to_string()));
        let (_, t) = a.ouvrir(&cles[0]).unwrap();
        a.ouvrir(&cles[1]).unwrap();
        passer(&a, &t);
        assert!(!a.interroger(&cles[0], &[0])[&0]);
    }
}

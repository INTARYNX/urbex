//! Memoire des resumes tstats.
//!
//! Chez Splunk, l acceleration des data models maintient un index de resume
//! que la commande `tstats` lit au lieu de recalculer. Urbex garde la meme
//! idee sous une forme plus simple : le resultat d une requete `tstats` sur
//! un data model est memorise pendant une duree courte. Une requete repetee,
//! le cas typique d un tableau de bord, ne relit donc pas l index.

use crate::event::Event;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Duree de validite par defaut d un resume : cinq minutes.
pub const TTL_PAR_DEFAUT: Duration = Duration::from_secs(300);

/// Nombre maximum de resumes conserves en memoire.
pub const TAILLE_MAX: usize = 128;

/// Un resume memorise.
#[derive(Debug, Clone)]
struct Entree {
    /// Instant d expiration.
    expire: Instant,
    /// Lignes du resume.
    lignes: Vec<Event>,
}

/// Cache des resumes tstats.
///
/// Les entrees expirent : un resume devient obsolete quand de nouveaux
/// evenements arrivent, et le cache le recalcule au bout du delai.
#[derive(Debug)]
pub struct SummaryCache {
    entrees: Mutex<HashMap<String, Entree>>,
    /// Duree de validite, en millisecondes.
    ttl_millis: AtomicU64,
}

impl Default for SummaryCache {
    fn default() -> Self {
        SummaryCache::new(TTL_PAR_DEFAUT)
    }
}

impl SummaryCache {
    /// Cache dont les resumes expirent au bout de `ttl`.
    pub fn new(ttl: Duration) -> SummaryCache {
        SummaryCache {
            entrees: Mutex::new(HashMap::new()),
            ttl_millis: AtomicU64::new(ttl.as_millis() as u64),
        }
    }

    /// Change la duree de validite des resumes.
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_millis
            .store(ttl.as_millis() as u64, Ordering::Relaxed);
    }

    /// Duree de validite courante.
    pub fn ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_millis.load(Ordering::Relaxed))
    }

    /// Resultat memorise, s'il existe et n'est pas expire.
    pub fn get(&self, cle: &str) -> Option<Vec<Event>> {
        let mut entrees = self.entrees.lock().unwrap();
        match entrees.get(cle) {
            Some(entree) if entree.expire > Instant::now() => Some(entree.lignes.clone()),
            Some(_) => {
                entrees.remove(cle);
                None
            }
            None => None,
        }
    }

    /// Memorise un resultat.
    pub fn put(&self, cle: &str, lignes: Vec<Event>) {
        let mut entrees = self.entrees.lock().unwrap();
        if entrees.len() >= TAILLE_MAX {
            // La place libere vient de l entree la plus proche de l expiration.
            let plus_proche = entrees
                .iter()
                .min_by_key(|(_, e)| e.expire)
                .map(|(k, _)| k.clone());
            if let Some(k) = plus_proche {
                entrees.remove(&k);
            }
        }
        let ttl = self.ttl();
        entrees.insert(
            cle.to_string(),
            Entree {
                expire: Instant::now() + ttl,
                lignes,
            },
        );
    }

    /// Vide le cache.
    pub fn clear(&self) {
        self.entrees.lock().unwrap().clear();
    }

    /// Nombre de resumes memorises.
    pub fn len(&self) -> usize {
        self.entrees.lock().unwrap().len()
    }

    /// Le cache est-il vide ?
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::FieldValue;

    fn evenement(valeur: &str) -> Event {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("status".to_string(), FieldValue::Str(valeur.to_string()));
        Event {
            time: 0,
            index: "main".into(),
            host: String::new(),
            source: String::new(),
            sourcetype: String::new(),
            raw: valeur.into(),
            fields,
        }
    }

    #[test]
    fn un_resume_expire_est_recalcule() {
        let cache = SummaryCache::new(Duration::from_millis(20));
        cache.put("cle", vec![evenement("200")]);
        assert_eq!(cache.get("cle").unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(40));
        assert!(cache.get("cle").is_none(), "le resume aurait du expirer");
    }

    #[test]
    fn le_cache_borne_son_nombre_de_resumes() {
        let cache = SummaryCache::new(Duration::from_secs(60));
        for i in 0..(TAILLE_MAX + 10) {
            cache.put(&format!("cle-{i}"), vec![evenement("200")]);
        }
        assert!(
            cache.len() <= TAILLE_MAX,
            "cache trop grand : {}",
            cache.len()
        );
    }
}

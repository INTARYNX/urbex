//! Gestion des jobs de recherche.
//!
//! Comme Splunk, une recherche soumise devient un job : il s'execute en
//! arriere-plan, son etat est consultable, et ses resultats sont conserves
//! en memoire jusqu'a expiration.

use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use urbex_core::langage::Resultat;

/// Duree de vie d'un job apres son dernier usage, comme le `ttl` par defaut
/// de Splunk.
pub const TTL_MS: i64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Running,
    Done,
    Failed,
    /// Recherche arretee a la demande (`finalize`).
    Finalized,
}

#[derive(Debug, Clone)]
pub struct Job {
    pub sid: String,
    /// Compte qui a lance la recherche.
    pub compte: String,
    pub query: String,
    /// Vrai si la recherche produit un tableau.
    pub transformante: bool,
    /// Recherche planifiee a son origine : compte, application, nom.
    pub origine: Option<(String, String, String)>,
    pub state: JobState,
    /// Present quand la recherche est terminee sans erreur.
    pub resultat: Option<Arc<Resultat>>,
    pub error: Option<String>,
    pub started: i64,
    rang: u64,
    pub finished: Option<i64>,
    /// Dernier usage, pour l'expiration.
    pub touche: i64,
    /// Duree de vie apres ce dernier usage, en millisecondes.
    pub vie: i64,
}

impl Job {
    pub fn elapsed_ms(&self) -> i64 {
        self.finished.unwrap_or_else(maintenant) - self.started
    }
}

fn maintenant() -> i64 {
    Utc::now().timestamp_millis()
}

#[derive(Default)]
struct Depot {
    jobs: HashMap<String, Arc<Job>>,
    /// Taches d'execution, pour pouvoir interrompre une recherche en cours.
    taches: HashMap<String, tokio::task::AbortHandle>,
    compteur: u64,
}

impl Depot {
    fn modifier(&mut self, sid: &str, f: impl FnOnce(&mut Job)) -> bool {
        let job = self.jobs.get_mut(sid).map(Arc::make_mut);
        job.map(f).is_some()
    }

    fn supprimer(&mut self, sid: &str) -> bool {
        if let Some(t) = self.taches.remove(sid) {
            t.abort();
        }
        self.jobs.remove(sid).is_some()
    }
}

/// Depot de jobs, partage entre les handlers HTTP.
#[derive(Default)]
pub struct JobManager {
    depot: Mutex<Depot>,
}

impl JobManager {
    pub fn new() -> Arc<JobManager> {
        Arc::new(JobManager::default())
    }

    /// Enregistre un nouveau job a l'etat Running, et oublie les jobs expires.
    pub fn create(
        &self,
        compte: &str,
        query: &str,
        transformante: bool,
        origine: Option<(String, String, String)>,
    ) -> Arc<Job> {
        let mut d = self.depot.lock().unwrap();
        let t = maintenant();
        let expires: Vec<String> = d
            .jobs
            .values()
            .filter(|j| j.state != JobState::Running && j.touche < t - j.vie)
            .map(|j| j.sid.clone())
            .collect();
        for sid in &expires {
            d.supprimer(sid);
        }
        d.compteur += 1;
        let job = Arc::new(Job {
            // Secondes puis rang, comme chez Splunk.
            sid: format!("{}.{}", t / 1000, d.compteur),
            compte: compte.to_string(),
            query: query.to_string(),
            transformante,
            origine,
            state: JobState::Running,
            resultat: None,
            error: None,
            started: t,
            rang: d.compteur,
            finished: None,
            touche: t,
            vie: TTL_MS,
        });
        d.jobs.insert(job.sid.clone(), job.clone());
        job
    }

    /// Un job deja fini, pour poursuivre un resultat.
    pub fn deposer(&self, compte: &str, r: Arc<Resultat>) -> String {
        let sid = self.create(compte, "", r.transformante, None).sid.clone();
        self.depot.lock().unwrap().modifier(&sid, |j| {
            (j.state, j.resultat, j.finished) = (JobState::Done, Some(r), Some(j.started));
        });
        sid
    }

    /// Allonge la vie d'un job ; elle ne descend pas sous la duree commune.
    pub fn garder(&self, sid: &str, secondes: i64) {
        let vie = secondes.saturating_mul(1000).max(TTL_MS);
        self.depot
            .lock()
            .unwrap()
            .modifier(sid, |j| j.vie = j.vie.max(vie));
    }

    /// Lit un job, ce qui prolonge sa vie.
    pub fn get(&self, sid: &str) -> Option<Arc<Job>> {
        let mut d = self.depot.lock().unwrap();
        d.modifier(sid, |j| j.touche = maintenant());
        d.jobs.get(sid).cloned()
    }

    /// Enregistre la tache d'execution d'un job encore en cours.
    pub fn attach(&self, sid: &str, tache: tokio::task::AbortHandle) {
        let mut d = self.depot.lock().unwrap();
        if d.jobs
            .get(sid)
            .is_some_and(|j| j.state == JobState::Running)
        {
            d.taches.insert(sid.to_string(), tache);
        }
    }

    /// Arrete une recherche en cours ; le job reste consultable, sans
    /// resultat. Sans effet sur un job termine. Faux si le job est inconnu.
    pub fn finalize(&self, sid: &str) -> bool {
        let mut d = self.depot.lock().unwrap();
        if let Some(t) = d.taches.remove(sid) {
            t.abort();
        }
        d.modifier(sid, |j| {
            if j.state == JobState::Running {
                j.state = JobState::Finalized;
                j.finished = Some(maintenant());
            }
        })
    }

    /// Supprime un job, en interrompant sa recherche. Faux si le job est
    /// inconnu.
    pub fn delete(&self, sid: &str) -> bool {
        self.depot.lock().unwrap().supprimer(sid)
    }

    /// Termine un job. Un job arrete entre-temps garde son etat.
    pub fn finish(&self, sid: &str, issue: Result<Resultat, String>) {
        let mut d = self.depot.lock().unwrap();
        d.taches.remove(sid);
        d.modifier(sid, |j| {
            if j.state != JobState::Running {
                return;
            }
            j.finished = Some(maintenant());
            j.touche = maintenant();
            match issue {
                Ok(r) => (j.state, j.resultat) = (JobState::Done, Some(Arc::new(r))),
                Err(e) => (j.state, j.error) = (JobState::Failed, Some(e)),
            }
        });
    }

    /// Liste des jobs (les plus recents d'abord).
    pub fn list(&self) -> Vec<Arc<Job>> {
        let mut v: Vec<Arc<Job>> = self.depot.lock().unwrap().jobs.values().cloned().collect();
        v.sort_by_key(|j| std::cmp::Reverse((j.started, j.rang)));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_job_arrete_ne_devient_pas_termine() {
        let mgr = JobManager::new();
        let job = mgr.create("admin", "search index=main", false, None);
        assert!(mgr.finalize(&job.sid));
        mgr.finish(&job.sid, Ok(Resultat::default()));
        let apres = mgr.get(&job.sid).unwrap();
        assert_eq!(apres.state, JobState::Finalized);
        assert!(apres.resultat.is_none());
    }

    #[test]
    fn arreter_un_job_termine_ne_change_rien() {
        let mgr = JobManager::new();
        let job = mgr.create("admin", "search index=main", false, None);
        mgr.finish(&job.sid, Ok(Resultat::default()));
        assert!(mgr.finalize(&job.sid));
        assert_eq!(mgr.get(&job.sid).unwrap().state, JobState::Done);
        assert!(!mgr.finalize("inconnu"));
        assert!(mgr.delete(&job.sid));
        assert!(!mgr.delete(&job.sid));
    }

    #[test]
    fn un_job_inutilise_expire() {
        let mgr = JobManager::new();
        let vieux = mgr.create("admin", "a", false, None).sid.clone();
        mgr.finish(&vieux, Ok(Resultat::default()));
        mgr.depot
            .lock()
            .unwrap()
            .modifier(&vieux, |j| j.touche -= TTL_MS + 1);
        let recent = mgr.create("admin", "b", false, None).sid.clone();
        let sids: Vec<String> = mgr.list().iter().map(|j| j.sid.clone()).collect();
        assert_eq!(sids, [recent]);
    }
}

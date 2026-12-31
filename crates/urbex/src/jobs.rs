//! Management of search jobs.
//!
//! As in Splunk, a submitted search becomes a job: it runs in the background, its
//! state can be consulted, and its results are kept in memory until they expire.

use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use urbex_core::langage::Resultat;

/// Lifetime of a job after its last use, like Splunk's default `ttl`.
pub const TTL_MS: i64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Running,
    Done,
    Failed,
    /// Search stopped on request (`finalize`).
    Finalized,
}

#[derive(Debug, Clone)]
pub struct Job {
    pub sid: String,
    /// Account that launched the search.
    pub compte: String,
    pub query: String,
    /// True if the search produces a table.
    pub transformante: bool,
    /// Scheduled search at its origin: account, application, name.
    pub origine: Option<(String, String, String)>,
    pub state: JobState,
    /// Present when the search has finished without error.
    pub resultat: Option<Arc<Resultat>>,
    pub error: Option<String>,
    pub started: i64,
    rang: u64,
    pub finished: Option<i64>,
    /// Last use, for expiry.
    pub touche: i64,
    /// Lifetime after this last use, in milliseconds.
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

/// Under this number of rows, a result costs too little to be forgotten early.
const GROS: usize = 1_000;

#[derive(Default)]
struct Depot {
    /// Rows that large results may hold, all jobs together; 0 for no limit.
    quota: usize,
    jobs: HashMap<String, Arc<Job>>,
    /// Execution tasks, to be able to interrupt a running search.
    taches: HashMap<String, tokio::task::AbortHandle>,
    compteur: u64,
}

impl Depot {
    fn modifier(&mut self, sid: &str, f: impl FnOnce(&mut Job)) -> bool {
        let job = self.jobs.get_mut(sid).map(Arc::make_mut);
        job.map(f).is_some()
    }

    /// Forgets the jobs whose large results were used longest ago, while they hold more
    /// than the quota together. The job named `garde` stays.
    fn liberer(&mut self, garde: &str) {
        if self.quota == 0 {
            return;
        }
        let mut gros: Vec<(i64, u64, String, usize)> = self
            .jobs
            .values()
            .filter_map(|j| {
                let n = j.resultat.as_ref()?.lignes.len();
                (n > GROS).then(|| (j.touche, j.rang, j.sid.clone(), n))
            })
            .collect();
        gros.sort();
        let mut total: usize = gros.iter().map(|g| g.3).sum();
        for (_, _, sid, n) in gros {
            if total <= self.quota {
                break;
            }
            if sid != garde {
                self.supprimer(&sid);
                total -= n;
            }
        }
    }

    fn supprimer(&mut self, sid: &str) -> bool {
        if let Some(t) = self.taches.remove(sid) {
            t.abort();
        }
        self.jobs.remove(sid).is_some()
    }
}

/// Store of jobs, shared between the HTTP handlers.
#[derive(Default)]
pub struct JobManager {
    depot: Mutex<Depot>,
}

impl JobManager {
    pub fn new() -> Arc<JobManager> {
        Arc::new(JobManager::default())
    }

    /// Bounds the rows that large results keep in memory, as Splunk bounds the disk
    /// that jobs use.
    pub fn limiter(&self, lignes: usize) {
        self.depot.lock().unwrap().quota = lignes;
    }

    /// Registers a new job in the Running state, and forgets the expired jobs.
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
            // Seconds then rank, as in Splunk.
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

    /// A job already finished, to pursue a result.
    pub fn deposer(&self, compte: &str, r: Arc<Resultat>) -> String {
        let sid = self.create(compte, "", r.transformante, None).sid.clone();
        self.depot.lock().unwrap().modifier(&sid, |j| {
            (j.state, j.resultat, j.finished) = (JobState::Done, Some(r), Some(j.started));
        });
        sid
    }

    /// Extends the life of a job; it does not go below the common duration.
    pub fn garder(&self, sid: &str, secondes: i64) {
        let vie = secondes.saturating_mul(1000).max(TTL_MS);
        self.depot
            .lock()
            .unwrap()
            .modifier(sid, |j| j.vie = j.vie.max(vie));
    }

    /// Reads a job, which extends its life.
    pub fn get(&self, sid: &str) -> Option<Arc<Job>> {
        let mut d = self.depot.lock().unwrap();
        d.modifier(sid, |j| j.touche = maintenant());
        d.jobs.get(sid).cloned()
    }

    /// Registers the execution task of a job still running.
    pub fn attach(&self, sid: &str, tache: tokio::task::AbortHandle) {
        let mut d = self.depot.lock().unwrap();
        if d.jobs
            .get(sid)
            .is_some_and(|j| j.state == JobState::Running)
        {
            d.taches.insert(sid.to_string(), tache);
        }
    }

    /// Stops a running search; the job remains available, without a result. No effect
    /// on a finished job. False if the job is unknown.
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

    /// Removes a job, interrupting its search. False if the job is unknown.
    pub fn delete(&self, sid: &str) -> bool {
        self.depot.lock().unwrap().supprimer(sid)
    }

    /// Finishes a job. A job stopped in the meantime keeps its state.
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
        d.liberer(sid);
    }

    /// List of the jobs (most recent first).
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
    fn les_plus_vieux_gros_resultats_sont_oublies() {
        let mgr = JobManager::new();
        mgr.limiter(5_000);
        let finir = |n: usize| {
            let sid = mgr.create("admin", "a", false, None).sid.clone();
            let r = Resultat {
                lignes: vec![Default::default(); n],
                ..Default::default()
            };
            mgr.finish(&sid, Ok(r));
            sid
        };
        let (petit, vieux, moyen) = (finir(10), finir(3_000), finir(2_000));
        assert!(mgr.get(&vieux).is_some());
        let neuf = finir(3_000);
        assert!(mgr.get(&vieux).is_none());
        for sid in [&petit, &moyen, &neuf] {
            assert!(mgr.get(sid).is_some());
        }
        // Alone above the quota, the last one stays.
        let enorme = finir(9_000);
        assert!(mgr.get(&enorme).is_some());
        assert!(mgr.get(&neuf).is_none());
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

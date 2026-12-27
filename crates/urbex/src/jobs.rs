//! Gestion des jobs de recherche.
//!
//! Comme Splunk, une recherche soumise devient un job : il s'execute en
//! arriere-plan, son etat est consultable, et ses resultats sont conserves
//! jusqu'a expiration. Le stockage est en memoire pour la version 0.

use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use urbex_core::event::Event;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum JobState {
    Running,
    Done,
    Failed,
    /// Recherche interrompue a la demande.
    Cancelled,
}

#[derive(Debug, Clone)]
pub struct Job {
    pub sid: String,
    pub query: String,
    pub state: JobState,
    pub events: Vec<Event>,
    pub error: Option<String>,
    pub started: i64,
    pub finished: Option<i64>,
    pub matched: usize,
}

impl Job {
    pub fn elapsed_ms(&self) -> i64 {
        let end = self
            .finished
            .unwrap_or_else(|| Utc::now().timestamp_millis());
        end - self.started
    }
}

/// Depot de jobs, partage entre les handlers HTTP.
#[derive(Default)]
pub struct JobManager {
    jobs: Mutex<HashMap<String, Arc<Job>>>,
    counter: Mutex<u64>,
    /// Taches d execution, pour pouvoir interrompre une recherche en cours.
    handles: Mutex<HashMap<String, tokio::task::AbortHandle>>,
}

impl JobManager {
    pub fn new() -> Arc<JobManager> {
        Arc::new(JobManager::default())
    }

    /// Enregistre un nouveau job a l'etat Running.
    pub fn create(&self, query: &str) -> Arc<Job> {
        let mut counter = self.counter.lock().unwrap();
        *counter += 1;
        let sid = format!("{:016x}", *counter);
        let job = Arc::new(Job {
            sid,
            query: query.to_string(),
            state: JobState::Running,
            events: Vec::new(),
            error: None,
            started: Utc::now().timestamp_millis(),
            finished: None,
            matched: 0,
        });
        self.jobs
            .lock()
            .unwrap()
            .insert(job.sid.clone(), job.clone());
        job
    }

    pub fn get(&self, sid: &str) -> Option<Arc<Job>> {
        self.jobs.lock().unwrap().get(sid).cloned()
    }

    /// Enregistre la tache d execution d un job, pour pouvoir l interrompre.
    pub fn attach(&self, sid: &str, handle: tokio::task::AbortHandle) {
        self.handles.lock().unwrap().insert(sid.to_string(), handle);
    }

    /// Interrompt une recherche en cours.
    ///
    /// Renvoie false si le job est inconnu ou deja termine.
    pub fn cancel(&self, sid: &str) -> bool {
        // Meme ordre de verrous que finish() : handles puis jobs. Ainsi une
        // annulation et une fin simultanees ne peuvent pas s ecraser.
        let mut handles = self.handles.lock().unwrap();
        let mut jobs = self.jobs.lock().unwrap();
        let en_cours = match jobs.get(sid) {
            Some(job) => job.state == JobState::Running,
            None => false,
        };
        if !en_cours {
            return false;
        }
        if let Some(handle) = handles.remove(sid) {
            handle.abort();
        }
        if let Some(job) = jobs.get(sid) {
            let mut updated = (**job).clone();
            updated.state = JobState::Cancelled;
            updated.finished = Some(Utc::now().timestamp_millis());
            jobs.insert(sid.to_string(), Arc::new(updated));
        }
        true
    }

    /// Supprime un job ; une recherche en cours est d abord interrompue.
    ///
    /// Renvoie false si le job est inconnu.
    pub fn delete(&self, sid: &str) -> bool {
        self.cancel(sid);
        self.handles.lock().unwrap().remove(sid);
        self.jobs.lock().unwrap().remove(sid).is_some()
    }

    /// Met a jour un job termine.
    ///
    /// Un job annule entre-temps conserve l etat Cancelled.
    pub fn finish(&self, sid: &str, events: Vec<Event>, error: Option<String>) {
        let mut handles = self.handles.lock().unwrap();
        handles.remove(sid);
        let mut jobs = self.jobs.lock().unwrap();
        if let Some(job) = jobs.get(sid) {
            if job.state != JobState::Running {
                return;
            }
            let mut updated = (**job).clone();
            updated.events = events;
            updated.matched = updated.events.len();
            updated.state = if error.is_some() {
                JobState::Failed
            } else {
                JobState::Done
            };
            updated.finished = Some(Utc::now().timestamp_millis());
            jobs.insert(sid.to_string(), Arc::new(updated));
        }
    }

    /// Liste des jobs (les plus recents d'abord).
    pub fn list(&self) -> Vec<Arc<Job>> {
        let jobs = self.jobs.lock().unwrap();
        let mut v: Vec<Arc<Job>> = jobs.values().cloned().collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.started));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_job_annule_ne_devient_pas_termine() {
        let mgr = JobManager::new();
        let job = mgr.create("search index=main");
        assert!(mgr.cancel(&job.sid));
        mgr.finish(&job.sid, Vec::new(), None);
        let apres = mgr.get(&job.sid).unwrap();
        assert_eq!(apres.state, JobState::Cancelled);
        assert!(!mgr.cancel(&job.sid));
    }

    #[test]
    fn annuler_un_job_deja_termine_renvoie_false() {
        let mgr = JobManager::new();
        let job = mgr.create("search index=main");
        mgr.finish(&job.sid, Vec::new(), None);
        assert!(!mgr.cancel(&job.sid));
        assert_eq!(mgr.get(&job.sid).unwrap().state, JobState::Done);
    }
}

//! The inputs of `db_inputs.conf` running in the server: each has its thread, and a
//! configuration changed through the API applies without restart.

use super::bases::{fichier, Bilan, Releve};
use super::{Arret, Sortie, Stanza};
use crate::bases::Partagees;
use crate::config::ConfFile;
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

type Cles = BTreeMap<String, String>;

pub struct Releveurs {
    data: PathBuf,
    serveur: String,
    bases: Partagees,
    /// `None` once the server is stopped.
    sortie: Option<Arc<dyn Sortie>>,
    suivis: BTreeMap<String, Suivi>,
}

/// An input being followed, or finishing to stop.
struct Suivi {
    /// `None` : arretee.
    cles: Option<Cles>,
    arret: Arret,
    bilan: Arc<Mutex<Bilan>>,
    fil: Option<JoinHandle<()>>,
}

impl Suivi {
    fn arreter(&mut self) {
        self.cles = None;
        self.arret.demander();
    }
}

fn stanza<'a>(conf: &'a ConfFile, nom: &'a str) -> Stanza<'a> {
    Stanza {
        fichier: "db_inputs.conf",
        conf,
        nom,
    }
}

impl Releveurs {
    pub fn new(
        data: PathBuf,
        serveur: String,
        bases: Partagees,
        sortie: Arc<dyn Sortie>,
    ) -> Releveurs {
        Releveurs {
            data,
            serveur,
            bases,
            sortie: Some(sortie),
            suivis: BTreeMap::new(),
        }
    }

    fn lire(&self, conf: &ConfFile, nom: &str) -> Result<Releve> {
        let s = stanza(conf, nom);
        Releve::lire(&s, s.commun(&self.serveur), &self.bases)
    }

    /// Refuses an input that could not run.
    pub fn verifier(&self, conf: &ConfFile, nom: &str) -> Result<()> {
        self.lire(conf, nom).map(drop)
    }

    /// Starts, restarts or stops the inputs whose configuration changed.
    pub fn appliquer(&mut self, conf: &ConfFile) {
        let Some(sortie) = self.sortie.clone() else {
            return;
        };
        let actives: BTreeMap<String, Cles> = conf
            .noms()
            .filter(|n| !stanza(conf, n).vrai("disabled", false))
            .map(|n| {
                let cles = conf.cles(n).into_iter();
                let cles = cles.map(|(k, v)| (k.to_string(), v.to_string()));
                (n.to_string(), cles.collect())
            })
            .collect();
        for (nom, s) in &mut self.suivis {
            if s.cles.is_some() && s.cles.as_ref() != actives.get(nom) {
                s.arreter();
            }
        }
        for (nom, cles) in actives {
            if self.suivis.get(&nom).is_some_and(|s| s.cles.is_some()) {
                continue;
            }
            // The previous thread finishes first: they share a file.
            let ancien = self.suivis.remove(&nom).and_then(|s| s.fil);
            let mut suivi = Suivi {
                cles: Some(cles),
                arret: Arret::default(),
                bilan: Arc::default(),
                fil: None,
            };
            suivi.fil = match self.lire(conf, &nom) {
                Ok(r) => {
                    let (sortie, data) = (sortie.clone(), self.data.clone());
                    let (arret, bilan) = (suivi.arret.clone(), suivi.bilan.clone());
                    Some(std::thread::spawn(move || {
                        attendre(ancien);
                        r.suivre(&*sortie, &data, &arret, &bilan)
                    }))
                }
                Err(e) => {
                    tracing::error!("entree ecartee : {e:#}");
                    suivi.bilan.lock().unwrap().error = Some(format!("{e:#}"));
                    ancien
                }
            };
            self.suivis.insert(nom, suivi);
        }
    }

    /// Stops an input and erases its position: it will start from the beginning.
    pub fn oublier(&mut self, nom: &str) {
        let ancien = self.suivis.remove(nom).and_then(|mut s| {
            s.arreter();
            s.fil
        });
        let position = fichier(nom, &self.data);
        let fil = std::thread::spawn(move || {
            attendre(ancien);
            match std::fs::remove_file(&position) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    tracing::error!("{} : {e}", position.display())
                }
                _ => {}
            }
        });
        let suivi = Suivi {
            cles: None,
            arret: Arret::default(),
            bilan: Arc::default(),
            fil: Some(fil),
        };
        self.suivis.insert(nom.to_string(), suivi);
    }

    /// Where an input stands; empty if it is not running.
    pub fn bilan(&self, nom: &str) -> Bilan {
        let s = self.suivis.get(nom).filter(|s| s.cles.is_some());
        s.map(|s| s.bilan.lock().unwrap().clone())
            .unwrap_or_default()
    }

    /// Stops all the inputs and waits for them.
    pub fn arreter(&mut self) {
        self.suivis.values_mut().for_each(Suivi::arreter);
        for (_, s) in std::mem::take(&mut self.suivis) {
            attendre(s.fil);
        }
        self.sortie = None;
    }
}

fn attendre(fil: Option<JoinHandle<()>>) {
    if fil.is_some_and(|f| f.join().is_err()) {
        tracing::error!("une entree de db_inputs.conf s'est arretee sur une erreur interne");
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, Recus};
    use super::*;
    use crate::config::parse_conf;
    use std::time::{Duration, Instant};

    #[test]
    fn une_configuration_changee_s_applique_sans_redemarrage() {
        let data = dossier("releveurs");
        let sortie: Arc<dyn Sortie> = Arc::new(Recus::default());
        let mut r = Releveurs::new(
            data.clone(),
            "srv".into(),
            Partagees::default(),
            sortie.clone(),
        );
        let conf = |cles: &str| {
            parse_conf(&format!(
                "[t]\nconnection = absente\nsourcetype = s\nmode = batch\nquery = SELECT 1\n{cles}"
            ))
        };
        let attendre = |r: &Releveurs, bon: &dyn Fn(&Bilan) -> bool| {
            let debut = Instant::now();
            while !bon(&r.bilan("t")) {
                assert!(debut.elapsed().as_secs() < 20, "{:?}", r.bilan("t"));
                std::thread::sleep(Duration::from_millis(20));
            }
            r.bilan("t")
        };
        assert!(r.verifier(&conf(""), "t").is_err());
        r.appliquer(&conf("interval = 3600\n"));
        let premier = attendre(&r, &|b| b.error.is_some());
        assert!(premier.error.unwrap().contains("'absente' does not exist"));
        // Nothing changed: the thread and its report stay.
        r.appliquer(&conf("interval = 3600\n"));
        assert_eq!(r.bilan("t").last_run, premier.last_run);
        r.appliquer(&conf("interval = 3600\nindex = autre\n"));
        attendre(&r, &|b| {
            b.last_run.is_some() && b.last_run != premier.last_run
        });
        r.appliquer(&conf("interval = jamais\n"));
        assert!(r.bilan("t").error.unwrap().contains("cron"));
        // Stopped, then removed with its position.
        r.appliquer(&conf("interval = 3600\ndisabled = 1\n"));
        assert!(r.bilan("t").error.is_none());
        let position = fichier("t", &data);
        std::fs::create_dir_all(position.parent().unwrap()).unwrap();
        std::fs::write(&position, "{\"value\":\"7\"}").unwrap();
        r.oublier("t");
        r.arreter();
        assert!(!position.exists());
        assert_eq!(Arc::strong_count(&sortie), 1);
    }
}

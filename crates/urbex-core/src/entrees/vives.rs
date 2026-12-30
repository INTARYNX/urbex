//! The inputs of `inputs.conf` running in the server. They go by groups: all the
//! monitored files, each port, each script, each log. A changed configuration only
//! restarts the groups touched.

use super::fichiers::Comptes;
use super::{conf_effective, reseau, Arret, Entrees, Sortie, Stanza, CUITS, JETON};
use crate::config::{booleen, ConfFile, ConfTree};
use crate::ingest::Analyse;
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// Active stanzas of a group, with their keys.
type Reglages = BTreeMap<String, BTreeMap<String, String>>;

struct Groupe {
    /// `None`: stopped, or finishing.
    reglages: Option<Reglages>,
    arret: Arret,
    fil: Option<JoinHandle<()>>,
}

pub struct Vives {
    etc: PathBuf,
    data: PathBuf,
    serveur: String,
    analyse: Analyse,
    /// `None` once the server is stopped.
    sortie: Option<Arc<dyn Sortie>>,
    groupes: BTreeMap<String, Groupe>,
    fichiers: Comptes,
}

/// Group of a stanza; `None` if it reads nothing.
fn groupe(nom: &str) -> Option<String> {
    let port = |a: &str| a.rsplit(':').next().unwrap_or(a).to_string();
    let reste = |l: &[&str]| l.iter().find_map(|t| nom.strip_prefix(t));
    if reste(&["monitor://", "batch://"]).is_some() {
        Some("fichiers".into())
    } else if let Some(a) = reste(&["tcp://", "tcp:", "tcp-ssl://", "tcp-ssl:"]) {
        Some(format!("tcp:{}", port(a)))
    } else if let Some(a) = reste(&CUITS) {
        Some(format!("tcp:{}", port(a)))
    } else if let Some(a) = reste(&["udp://", "udp:"]) {
        Some(format!("udp:{}", port(a)))
    } else {
        (nom.contains("://") && !nom.starts_with("http://") && !nom.starts_with(JETON))
            .then(|| nom.to_string())
    }
}

fn active(conf: &ConfFile, nom: &str) -> bool {
    !conf.valeur(nom, "disabled").is_some_and(booleen)
}

impl Vives {
    pub fn new(
        etc: PathBuf,
        data: PathBuf,
        serveur: String,
        analyse: Analyse,
        sortie: Arc<dyn Sortie>,
    ) -> Vives {
        Vives {
            etc,
            data,
            serveur,
            analyse,
            sortie: Some(sortie),
            groupes: BTreeMap::new(),
            fichiers: Comptes::default(),
        }
    }

    /// Refuses an input that could not run, alone or with the others of the same port.
    /// A port not yet opened by urbex must be free.
    pub fn verifier(&self, arbre: &ConfTree, nom: &str) -> Result<()> {
        let conf = conf_effective(arbre);
        let Some(g) = groupe(nom) else {
            bail!("[{nom}] n'est pas une entree");
        };
        let mut e = Entrees::lire_si(arbre, &self.etc, &self.serveur, |n| {
            n != nom && groupe(n).as_ref() == Some(&g)
        });
        let s = Stanza {
            fichier: "inputs.conf",
            conf: &conf,
            nom,
        };
        let liaison = super::adresse_d_ecoute(&self.etc);
        e.ajouter(&s, arbre, &self.etc, &self.serveur, &liaison)?;
        let ouvert = self.groupes.get(&g).is_some_and(|g| g.reglages.is_some());
        if active(&conf, nom) && !ouvert {
            // The previous group may finish freeing the port.
            let mut essais = 20;
            for r in &e.reseaux {
                while let Err(x) = reseau::libre(r) {
                    essais -= 1;
                    if essais <= 0 {
                        return Err(x);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        Ok(())
    }

    /// Starts, restarts or stops the groups whose configuration changed.
    pub fn appliquer(&mut self, arbre: &ConfTree) {
        let Some(sortie) = self.sortie.clone() else {
            return;
        };
        let conf = conf_effective(arbre);
        let mut voulus: BTreeMap<String, Reglages> = BTreeMap::new();
        for nom in conf.noms().filter(|n| active(&conf, n)) {
            if let Some(g) = groupe(nom) {
                let cles = conf.cles(nom).into_iter();
                let cles = cles.map(|(k, v)| (k.to_string(), v.to_string()));
                let l = voulus.entry(g).or_default();
                l.insert(nom.to_string(), cles.collect());
            }
        }
        for (nom, g) in &mut self.groupes {
            if g.reglages.is_some() && g.reglages.as_ref() != voulus.get(nom) {
                g.reglages = None;
                g.arret.demander();
            }
        }
        if !voulus.contains_key("fichiers") {
            self.fichiers.lock().unwrap().clear();
        }
        for (nom, reglages) in voulus {
            if self.groupes.get(&nom).is_some_and(|g| g.reglages.is_some()) {
                continue;
            }
            // The previous thread finishes first: the port and positions are its own.
            let ancien = self.groupes.remove(&nom).and_then(|g| g.fil);
            let garde = |n: &str| reglages.contains_key(n);
            let mut entrees = Entrees::lire_si(arbre, &self.etc, &self.serveur, garde);
            entrees.comptes = self.fichiers.clone();
            let arret = Arret::default();
            let demarrer = {
                let (sortie, analyse) = (sortie.clone(), self.analyse.clone());
                let (data, arret) = (self.data.clone(), arret.clone());
                move || match entrees.demarrer(sortie, analyse, &data, &arret) {
                    Ok(fils) => fils,
                    Err(e) => {
                        tracing::error!("entrees arretees : {e:#}");
                        Vec::new()
                    }
                }
            };
            let fil = if ancien.is_none() {
                let fils = demarrer();
                std::thread::spawn(move || fils.into_iter().for_each(|f| attendre(Some(f))))
            } else {
                std::thread::spawn(move || {
                    attendre(ancien);
                    demarrer().into_iter().for_each(|f| attendre(Some(f)))
                })
            };
            let g = Groupe {
                reglages: Some(reglages),
                arret,
                fil: Some(fil),
            };
            self.groupes.insert(nom, g);
        }
    }

    /// Files a `[monitor://<path>]` designates, at the last turn.
    pub fn fichiers(&self, chemin: &str) -> Option<usize> {
        self.fichiers.lock().unwrap().get(chemin).copied()
    }

    /// Stops all the inputs and waits for them.
    pub fn arreter(&mut self) {
        self.groupes.values().for_each(|g| g.arret.demander());
        for (_, g) in std::mem::take(&mut self.groupes) {
            attendre(g.fil);
        }
        self.sortie = None;
    }
}

fn attendre(fil: Option<JoinHandle<()>>) {
    if fil.is_some_and(|f| f.join().is_err()) {
        tracing::error!("une entree de inputs.conf s'est arretee sur une erreur interne");
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, Recus};
    use super::*;
    use crate::config::parse_conf;
    use std::io::Write;
    use std::net::TcpStream;

    fn arbre(texte: &str) -> ConfTree {
        let mut a = ConfTree::default();
        a.insert("system/local/inputs.conf".into(), parse_conf(texte));
        a
    }

    fn port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn seules_les_entrees_changees_redemarrent() {
        let d = dossier("vives");
        std::fs::write(d.join("splunk-launch.conf"), "SPLUNK_BINDIP = 127.0.0.1\n").unwrap();
        std::fs::write(d.join("a.log"), "fichier\n").unwrap();
        let recus = Arc::new(Recus::default());
        let mut v = Vives::new(
            d.clone(),
            d.join("data"),
            "srv".into(),
            Default::default(),
            recus.clone(),
        );
        let (p, q) = (port(), port());
        let tcp = |p: u16, cles: &str| format!("[tcp://{p}]\nconnection_host = ip\n{cles}");
        v.appliquer(&arbre(&tcp(p, "")));
        let mut garde = TcpStream::connect(("127.0.0.1", p)).unwrap();
        garde.write_all(b"un\n").unwrap();
        recus.attendre("un\n");

        // One more file and port: the open connection stays.
        let log = format!("[monitor://{}]\n", d.join("a.log").display());
        v.appliquer(&arbre(&(tcp(p, "") + &tcp(q, "") + &log)));
        recus.attendre("un\nfichier\n");
        assert_eq!(v.fichiers(&d.join("a.log").to_string_lossy()), Some(1));
        garde.write_all(b"deux\n").unwrap();
        recus.attendre("un\nfichier\ndeux\n");

        // The port set differently reopens, the other closes.
        v.appliquer(&arbre(&tcp(p, "sourcetype = s\n")));
        let debut = std::time::Instant::now();
        while TcpStream::connect(("127.0.0.1", q)).is_ok() {
            assert!(debut.elapsed().as_secs() < 20);
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut f = loop {
            // The connection may fall on the listener that is closing.
            assert!(debut.elapsed().as_secs() < 20);
            std::thread::sleep(Duration::from_millis(500));
            if let Ok(f) = TcpStream::connect(("127.0.0.1", p)) {
                break f;
            }
        };
        f.write_all(b"trois\n").unwrap();
        recus.attendre("un\nfichier\ndeux\ntrois\n");
        let l = recus.recus.lock().unwrap();
        assert_eq!(l.last().unwrap().meta.sourcetype, "s");
        drop(l);
        assert_eq!(v.fichiers(&d.join("a.log").to_string_lossy()), None);

        // Two kinds on one port, a taken port, a wrong value.
        let pris = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pris = pris.local_addr().map(|a| (a.port(), pris)).unwrap();
        for (texte, nom) in [
            (tcp(pris.0, ""), format!("tcp://{}", pris.0)),
            (tcp(q, "connection_host = x\n"), format!("tcp://{q}")),
            ("[tcp://99999]\n".into(), "tcp://99999".into()),
            (
                "[monitor://x]\nwhitelist = (\n".into(),
                "monitor://x".into(),
            ),
        ] {
            assert!(v.verifier(&arbre(&texte), &nom).is_err(), "{texte}");
        }
        v.verifier(&arbre(&tcp(q, "")), &format!("tcp://{q}"))
            .unwrap();
        v.verifier(&arbre(&tcp(p, "")), &format!("tcp://{p}"))
            .unwrap();
        v.arreter();
        assert!(TcpStream::connect(("127.0.0.1", p)).is_err());
        assert_eq!(Arc::strong_count(&recus), 1);
    }
}

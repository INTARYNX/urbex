//! urbex-forwarder: the light forwarder.
//!
//! It reads the inputs of `inputs.conf` and sends them raw to the indexers of
//! `outputs.conf`. It parses nothing: splitting, timestamping and storage are the
//! indexer's work, and field extraction the search head's. The indexer may be urbex
//! or Splunk. Sending goes through its HTTP collector (`[httpout]`) or through its
//! forwarder receiving port (`[tcpout]`).
//!
//! Nothing piles up: an input waits for its sending to be accepted before reading
//! on, and the position of a file only advances afterwards.
//!
//! With `deploymentclient.conf`, it receives its applications from a deployment
//! server, Splunk or urbex, and restarts when they ask for it.

mod annonce;
mod config;
mod tcp;

use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};
use config::{Config, Voie};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use urbex_core::config::{ConfTree, ServerSettings};
use urbex_core::deploiement::client::{Client, Reglages};
use urbex_core::entrees::fichiers::Refus;
use urbex_core::entrees::{Arret, Donnees, Sortie};
use urbex_core::http::HttpClient;
use urbex_core::ingest::EventMeta;

#[derive(Parser)]
#[command(
    name = "urbex-forwarder",
    version,
    about = "Envoie des fichiers a des indexeurs urbex ou Splunk"
)]
struct Cli {
    /// Configuration directory; by default $SPLUNK_HOME/etc, otherwise ./etc.
    #[arg(long, global = true)]
    etc: Option<PathBuf>,
    /// Directory of the read positions; by default $SPLUNK_HOME/var/lib/splunk,
    /// otherwise ./data.
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    /// Starts the forwarder, in the foreground.
    Start,
}

/// Time spent on an indexer before changing (Splunk's `autoLBFrequency`), and
/// before calling a failed indexer again.
const TOUR: Duration = Duration::from_secs(30);

/// Waiting for the inputs before restarting. What is not accepted by then is read
/// again afterwards.
const ARRET: Duration = Duration::from_secs(15);

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    urbex_core::time::adopter_le_fuseau_du_systeme();
    let cli = Cli::parse();
    let Commande::Start = cli.commande;
    let home = std::env::var_os("SPLUNK_HOME").map(PathBuf::from);
    let etc = cli
        .etc
        .or(home.as_ref().map(|h| h.join("etc")))
        .unwrap_or_else(|| "./etc".into());
    let data = cli
        .data
        .or(home.map(|h| h.join("var/lib/splunk")))
        .unwrap_or_else(|| "./data".into());
    urbex_core::tls::installer_fournisseur();
    let arret = Arret::default();
    let Some(mut client) = deploiement(&etc, &data)? else {
        for f in demarrer(&etc, &data, &arret)? {
            let _ = f.join();
        }
        return Ok(());
    };
    // A new machine only has `deploymentclient.conf` yet, and a wrong configuration is
    // repaired the same way.
    let fils = demarrer(&etc, &data, &arret).unwrap_or_else(|e| {
        tracing::warn!("rien n'est envoye, en attente du serveur de deploiement : {e:#}");
        Vec::new()
    });
    if client.suivre(&arret) {
        tracing::info!("redemarrage demande par une application");
        arret.demander();
        let fin = Instant::now() + ARRET;
        while Instant::now() < fin && !fils.iter().all(|f| f.is_finished()) {
            std::thread::sleep(Duration::from_millis(50));
        }
        urbex_core::relance::relancer()?;
    }
    Ok(())
}

/// The client of the deployment server, if there is one.
fn deploiement(etc: &Path, data: &Path) -> Result<Option<Client>> {
    let arbre = ConfTree::load_etc(etc)?;
    let serveur = ServerSettings::load(etc, Path::new(".")).unwrap_or_else(|e| {
        tracing::error!("server.conf : {e:#}");
        ServerSettings::default()
    });
    let guid = urbex_core::config::guid(etc)?;
    let r = Reglages::lire(&arbre, etc, data, &serveur, &guid)?;
    Ok(r.map(Client::new))
}

/// Starts the inputs and the sending; returns the reading threads.
fn demarrer(etc: &Path, data: &Path, arret: &Arret) -> Result<Vec<JoinHandle<()>>> {
    let config = Config::charger(etc)?;
    if config.entrees.vide() {
        bail!("inputs.conf : aucune entree active");
    }
    let (sortie, veille): (Arc<dyn Sortie>, Box<dyn FnOnce() + Send>) = match config.voie {
        Voie::Http(sortie) => {
            tracing::info!("envoi vers {}", sortie.uris.join(", "));
            let envoi = Arc::new(Envoi::new(sortie)?);
            let identite = annonce::Identite::new(config.nom, config.guid);
            let ici = envoi.clone();
            (envoi, Box::new(move || annonce::annoncer(&ici, &identite)))
        }
        Voie::Tcp(groupes) => {
            let l = groupes.iter().flat_map(|g| g.serveurs.iter().cloned());
            tracing::info!("envoi vers {}", l.collect::<Vec<_>>().join(", "));
            let envoi = Arc::new(tcp::Envoi::new(groupes, config.nom, config.guid));
            let ici = envoi.clone();
            (envoi, Box::new(move || ici.veiller()))
        }
    };
    let fils = config
        .entrees
        .demarrer(sortie, config.analyse, data, arret)?;
    if fils.is_empty() {
        bail!("aucune entree n'a pu demarrer");
    }
    std::thread::spawn(veille);
    Ok(fils)
}

/// Encodes a URL parameter value.
fn encoder(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Entry point and metadata of a sending.
fn chemin(m: &EventMeta) -> String {
    let mut out = format!(
        "/services/collector/raw?host={}&source={}",
        encoder(&m.host),
        encoder(&m.source)
    );
    for (cle, v) in [("sourcetype", &m.sourcetype), ("index", &m.index)] {
        if !v.is_empty() {
            out += &format!("&{cle}={}", encoder(v));
        }
    }
    out
}

/// Body of a sending of events already cut and dated: one JSON object each.
fn objets(d: &Donnees) -> String {
    let m = &d.meta;
    let mut commun = serde_json::Map::new();
    for (cle, v) in [
        ("host", &m.host),
        ("source", &m.source),
        ("sourcetype", &m.sourcetype),
        ("index", &m.index),
    ] {
        if !v.is_empty() {
            commun.insert(cle.into(), v.as_str().into());
        }
    }
    d.evenements
        .iter()
        .map(|(temps, texte)| {
            let mut o = commun.clone();
            o.insert("time".into(), (*temps as f64 / 1000.0).into());
            o.insert("event".into(), texte.as_str().into());
            serde_json::Value::Object(o).to_string() + "\n"
        })
        .collect()
}

/// Indexer in service, and those that are down.
struct Etat {
    courant: usize,
    depuis: Instant,
    pannes: Vec<Option<Instant>>,
}

/// Client of the indexers: they take turns, without those that do not answer.
struct Envoi {
    sortie: config::Sortie,
    clients: Vec<HttpClient>,
    etat: Mutex<Etat>,
    /// Bytes accepted since the last announcement.
    octets: AtomicU64,
}

impl Envoi {
    fn new(sortie: config::Sortie) -> Result<Envoi> {
        let clients = sortie
            .uris
            .iter()
            .map(|uri| {
                Ok(HttpClient::from_url(uri)?
                    .with_token(Some(sortie.jeton.clone()))
                    .with_confiance(&sortie.confiance))
            })
            .collect::<Result<Vec<_>>>()?;
        let etat = Mutex::new(Etat {
            courant: 0,
            depuis: Instant::now(),
            pannes: vec![None; clients.len()],
        });
        Ok(Envoi {
            sortie,
            clients,
            etat,
            octets: AtomicU64::default(),
        })
    }

    /// Indexers to try, in order; those that are down as a last resort.
    fn ordre(&self) -> Vec<usize> {
        let mut e = self.etat.lock().unwrap();
        let n = self.clients.len();
        if e.depuis.elapsed() >= TOUR {
            e.courant = (e.courant + 1) % n;
            e.depuis = Instant::now();
        }
        let mut ordre: Vec<usize> = (0..n).map(|i| (e.courant + i) % n).collect();
        ordre.sort_by_key(|i| e.pannes[*i].is_some_and(|p| p.elapsed() < TOUR));
        ordre
    }

    fn noter(&self, n: usize, repond: bool) {
        let mut e = self.etat.lock().unwrap();
        if repond && e.courant != n {
            tracing::info!("bascule vers {}", self.sortie.uris[n]);
            (e.courant, e.depuis) = (n, Instant::now());
        }
        e.pannes[n] = (!repond).then(Instant::now);
    }

    fn poster(&self, chemin: &str, genre: &str, corps: &str) -> Result<()> {
        // A failure takes precedence over a refusal: the absent indexer might accept.
        let (mut panne, mut refus) = (None, None);
        for n in self.ordre() {
            let uri = &self.sortie.uris[n];
            match self.clients[n].post(chemin, genre, corps.as_bytes()) {
                Ok(r) if (200..300).contains(&r.status) => {
                    self.noter(n, true);
                    return Ok(());
                }
                Ok(r) => {
                    let texte = format!("{uri} repond {} : {}", r.status, r.body_text());
                    if (400..500).contains(&r.status) && r.status != 429 {
                        refus = Some(texte);
                    } else {
                        self.noter(n, false);
                        panne = Some(texte);
                    }
                }
                Err(e) => {
                    self.noter(n, false);
                    panne = Some(format!("{uri} : {e:#}"));
                }
            }
        }
        Err(match (panne, refus) {
            (Some(p), _) => anyhow!(p),
            (None, Some(r)) => Refus(r).into(),
            (None, None) => anyhow!("aucun indexeur"),
        })
    }
}

const EVENEMENTS: &str = "/services/collector/event";

impl Sortie for Envoi {
    fn envoyer(&self, d: &Donnees) -> Result<()> {
        let taille = match d.evenements.is_empty() {
            true => {
                self.poster(&chemin(&d.meta), "text/plain", &d.texte)?;
                d.texte.len()
            }
            false => {
                let corps = objets(d);
                self.poster(EVENEMENTS, "application/json", &corps)?;
                corps.len()
            }
        };
        self.octets.fetch_add(taille as u64, Ordering::Relaxed);
        Ok(())
    }

    fn taille_lot(&self) -> usize {
        self.sortie.taille_lot
    }

    fn attente(&self) -> Duration {
        self.sortie.attente
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_metadonnees_sont_dans_l_adresse() {
        let mut m = EventMeta {
            index: "web".into(),
            host: "web 01".into(),
            source: "/var/log/app.log.1".into(),
            sourcetype: "app.log".into(),
        };
        assert_eq!(
            chemin(&m),
            "/services/collector/raw?host=web%2001&source=%2Fvar%2Flog%2Fapp.log.1&sourcetype=app.log&index=web"
        );
        m.index.clear();
        assert!(chemin(&m).ends_with("&sourcetype=app.log"));
    }

    #[test]
    fn des_evenements_coupes_partent_en_json() {
        let d = Donnees {
            meta: EventMeta {
                host: "h".into(),
                source: "WinEventLog:System".into(),
                ..Default::default()
            },
            evenements: vec![(1_706_933_106_789, "a\n\"b\"".into()), (1000, "c".into())],
            ..Default::default()
        };
        assert_eq!(
            objets(&d),
            "{\"event\":\"a\\n\\\"b\\\"\",\"host\":\"h\",\"source\":\"WinEventLog:System\",\"time\":1706933106.789}\n\
             {\"event\":\"c\",\"host\":\"h\",\"source\":\"WinEventLog:System\",\"time\":1.0}\n"
        );
    }

    #[test]
    fn les_indexeurs_se_relaient_sans_celui_en_panne() {
        let e = Envoi::new(config::Sortie {
            uris: ["http://a:1", "http://b:1", "http://c:1"]
                .map(String::from)
                .to_vec(),
            jeton: "j".into(),
            taille_lot: 1024,
            attente: Duration::ZERO,
            confiance: Default::default(),
        })
        .unwrap();
        let vieillir = || {
            let mut x = e.etat.lock().unwrap();
            x.depuis = Instant::now().checked_sub(TOUR).unwrap();
        };
        assert_eq!(e.ordre(), [0, 1, 2]);
        assert_eq!(e.ordre(), [0, 1, 2]);
        vieillir();
        assert_eq!(e.ordre(), [1, 2, 0]);
        e.noter(2, false);
        vieillir();
        assert_eq!(e.ordre(), [0, 1, 2]);
        // An indexer that answers takes over and is no longer down.
        e.noter(2, true);
        assert_eq!(e.ordre(), [2, 0, 1]);
    }
}

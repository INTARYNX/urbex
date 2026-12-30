//! urbex-forwarder : le forwarder leger.
//!
//! Il lit les entrees de `inputs.conf` et les envoie brutes aux indexeurs de
//! `outputs.conf`. Il n'analyse rien : decoupage, horodatage et stockage
//! sont le travail de l'indexeur, et l'extraction des champs celui du search
//! head. L'indexeur peut etre urbex ou Splunk. L'envoi passe par sa collecte
//! HTTP (`[httpout]`) ou par son port de reception des forwarders (`[tcpout]`).
//!
//! Rien ne s'accumule : une entree attend que son envoi soit accepte avant de
//! lire la suite, et la position d'un fichier n'avance qu'ensuite.
//!
//! Avec `deploymentclient.conf`, il recoit ses applications d'un serveur de
//! deploiement, Splunk ou urbex, et se relance quand elles le demandent.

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
    /// Repertoire de configuration ; par defaut $SPLUNK_HOME/etc, sinon ./etc.
    #[arg(long, global = true)]
    etc: Option<PathBuf>,
    /// Repertoire des positions de lecture ; par defaut
    /// $SPLUNK_HOME/var/lib/splunk, sinon ./data.
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    /// Demarre le forwarder, au premier plan.
    Start,
}

/// Duree passee sur un indexeur avant de changer (`autoLBFrequency` de Splunk),
/// et avant de rappeler un indexeur en panne.
const TOUR: Duration = Duration::from_secs(30);

/// Attente des entrees avant de se relancer. Ce qui n'est pas accepte alors est
/// relu ensuite.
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
    // Une machine neuve n'a encore que `deploymentclient.conf`, et une
    // configuration fausse se repare par le meme chemin.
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

/// Le client du serveur de deploiement, s'il y en a un.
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

/// Demarre les entrees et l'envoi ; rend les fils de lecture.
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

/// Encode une valeur de parametre d'URL.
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

/// Point d'entree et metadonnees d'un envoi.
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

/// Corps d'un envoi d'evenements deja coupes et dates : un objet JSON chacun.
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

/// Indexeur en service, et ceux qui sont en panne.
struct Etat {
    courant: usize,
    depuis: Instant,
    pannes: Vec<Option<Instant>>,
}

/// Client des indexeurs : ils se relaient, sans ceux qui ne repondent pas.
struct Envoi {
    sortie: config::Sortie,
    clients: Vec<HttpClient>,
    etat: Mutex<Etat>,
    /// Octets acceptes depuis la derniere annonce.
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

    /// Indexeurs a essayer, dans l'ordre ; ceux en panne en dernier recours.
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
        // Une panne l'emporte sur un refus : l'indexeur absent accepterait
        // peut-etre.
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
        // Un indexeur qui repond prend la main et n'est plus en panne.
        e.noter(2, true);
        assert_eq!(e.ordre(), [2, 0, 1]);
    }
}

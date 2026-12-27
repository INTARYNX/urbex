//! urbex-forwarder : le forwarder leger.
//!
//! Il lit les fichiers de `inputs.conf` et les envoie bruts aux indexeurs de
//! `outputs.conf`. Il n'analyse rien : decoupage, horodatage et stockage
//! sont le travail de l'indexeur, et l'extraction des champs celui du search
//! head. L'envoi passe par `/services/collector/raw` : l'indexeur peut etre
//! urbex ou Splunk.

mod config;
mod fichiers;

use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};
use config::{Config, Moniteur, Sortie};
use fichiers::{designes, Guetteur};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use urbex_core::http::HttpClient;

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

/// Pause entre deux tours de surveillance.
const TOUR: Duration = Duration::from_secs(1);

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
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
    let config = Config::charger(&etc)?;
    if config.moniteurs.is_empty() {
        bail!("inputs.conf : aucune entree [monitor://] active");
    }
    let mut guetteur = Guetteur::ouvrir(&data)?;
    let mut envoi = Envoi::new(config.sortie)?;
    tracing::info!(
        "{} entree(s) vers {}",
        config.moniteurs.len(),
        envoi.sortie.uris.join(", ")
    );
    let mut attentes = HashMap::new();
    loop {
        if !tour(&config.moniteurs, &mut guetteur, &mut envoi, &mut attentes) {
            std::thread::sleep(TOUR);
        }
    }
}

/// Un tour : un lot par fichier. Vrai s'il reste sans doute a lire.
fn tour(
    moniteurs: &[Moniteur],
    guetteur: &mut Guetteur,
    envoi: &mut Envoi,
    attentes: &mut HashMap<PathBuf, Instant>,
) -> bool {
    let mut plein = false;
    for m in moniteurs {
        for fichier in designes(m) {
            let morceau = match guetteur.nouveau(&fichier, envoi.sortie.taille_lot) {
                Ok(Some(x)) => x,
                Ok(None) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    tracing::warn!("lecture de {} : {e}", fichier.display());
                    continue;
                }
            };
            // Un lot incomplet attend la suite, au plus `batchTimeout`.
            let complet = morceau.octets.len() * 2 >= envoi.sortie.taille_lot;
            let depuis = *attentes.entry(fichier.clone()).or_insert_with(Instant::now);
            if !complet && depuis.elapsed() < envoi.sortie.attente {
                continue;
            }
            match envoi.envoyer(&chemin(m, &fichier), &morceau.octets) {
                Ok(()) => {
                    attentes.remove(&fichier);
                    plein |= complet;
                    if let Err(e) = guetteur.livre(morceau) {
                        tracing::error!("{e:#} : ces donnees seront renvoyees");
                    }
                }
                // Le fichier est repris au tour suivant ; les autres
                // continuent, au cas ou lui seul serait refuse.
                Err(e) => tracing::error!("{} non envoye : {e:#}", fichier.display()),
            }
        }
    }
    plein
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

/// Point d'entree et metadonnees d'un fichier.
fn chemin(m: &Moniteur, fichier: &Path) -> String {
    let source = m
        .source
        .clone()
        .unwrap_or_else(|| fichier.to_string_lossy().into_owned());
    // Sans sourcetype declare, Splunk le derive du nom du fichier.
    let sourcetype = m.sourcetype.clone().unwrap_or_else(|| {
        let nom = fichier.file_stem().unwrap_or_default().to_string_lossy();
        nom.trim_end_matches(|c: char| !c.is_alphabetic())
            .to_string()
    });
    let mut out = format!(
        "/services/collector/raw?host={}&source={}",
        encoder(&m.host),
        encoder(&source)
    );
    if !sourcetype.is_empty() {
        out += &format!("&sourcetype={}", encoder(&sourcetype));
    }
    if let Some(i) = &m.index {
        out += &format!("&index={}", encoder(i));
    }
    out
}

/// Client des indexeurs : le premier qui repond garde la main.
struct Envoi {
    sortie: Sortie,
    clients: Vec<HttpClient>,
    courant: usize,
}

impl Envoi {
    fn new(sortie: Sortie) -> Result<Envoi> {
        let clients = sortie
            .uris
            .iter()
            .map(|uri| {
                let c = HttpClient::from_url(uri)?.with_token(Some(sortie.jeton.clone()));
                Ok(match &sortie.autorite {
                    Some(pem) => c.with_ca_pem(pem),
                    None => c,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Envoi {
            sortie,
            clients,
            courant: 0,
        })
    }

    fn envoyer(&mut self, chemin: &str, octets: &[u8]) -> Result<()> {
        let mut derniere = anyhow!("aucun indexeur");
        for i in 0..self.clients.len() {
            let n = (self.courant + i) % self.clients.len();
            let c = &self.clients[n];
            match c.post(chemin, "text/plain", octets) {
                Ok(r) if (200..300).contains(&r.status) => {
                    if n != self.courant {
                        tracing::info!("bascule vers {}", self.sortie.uris[n]);
                        self.courant = n;
                    }
                    return Ok(());
                }
                Ok(r) => {
                    derniere = anyhow!(
                        "{} repond {} : {}",
                        self.sortie.uris[n],
                        r.status,
                        r.body_text()
                    )
                }
                Err(e) => derniere = e,
            }
        }
        Err(derniere)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_metadonnees_sont_dans_l_adresse() {
        let mut m = Moniteur {
            chemin: "/var/log".into(),
            index: Some("web".into()),
            sourcetype: None,
            source: None,
            host: "web 01".into(),
            whitelist: None,
            blacklist: None,
        };
        let f = Path::new("/var/log/app.log.1");
        assert_eq!(
            chemin(&m, f),
            "/services/collector/raw?host=web%2001&source=%2Fvar%2Flog%2Fapp.log.1&sourcetype=app.log&index=web"
        );
        m.sourcetype = Some("access_combined".into());
        assert!(chemin(&m, f).contains("&sourcetype=access_combined&"));
    }
}

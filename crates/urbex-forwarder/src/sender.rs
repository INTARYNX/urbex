//! Client d'envoi vers l'indexeur.
//!
//! Le forwarder parle le dialecte HEC d'Urbex : un lot d'evenements est
//! envoye en JSON sur /services/collector/batch. Le client est volontairement
//! minimal : une connexion TCP, une requete HTTP/1.1, une reponse lue en
//! entier. Aucune dependance supplementaire.

use anyhow::{anyhow, Result};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Destination d'un envoi : hote, port et chemin.
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub token: Option<String>,
}

impl Target {
    /// Analyse une URL de la forme http://hote:port/chemin.
    ///
    /// Une URL https:// est refusee : le forwarder n'embarque pas de TLS et
    /// ne doit pas envoyer en clair un lot cense etre chiffre.
    pub fn parse(url: &str, path: &str) -> Result<Target> {
        if url.to_ascii_lowercase().starts_with("https://") {
            return Err(anyhow!(
                "TLS non pris en charge : seule une URL http:// est acceptee ({url})"
            ));
        }
        let rest = url.strip_prefix("http://").unwrap_or(url);
        let rest = rest.split('/').next().unwrap_or(rest);
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| anyhow!("port invalide dans l'URL : {url}"))?,
            ),
            None => (rest.to_string(), 8089),
        };
        Ok(Target {
            host,
            port,
            path: path.to_string(),
            token: None,
        })
    }
}

/// Reponse HTTP, reduite au code et au corps.
#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Client HTTP minimal (POST JSON).
#[derive(Debug, Clone)]
pub struct HttpClient {
    pub target: Target,
    pub timeout: Duration,
}

impl HttpClient {
    pub fn new(target: Target) -> HttpClient {
        HttpClient {
            target,
            timeout: Duration::from_secs(30),
        }
    }

    /// Envoie un corps JSON et renvoie la reponse.
    pub async fn post_json(&self, body: &str) -> Result<HttpResponse> {
        let addr = format!("{}:{}", self.target.host, self.target.port);
        let work = async {
            let mut stream = TcpStream::connect(&addr).await?;
            let mut request = format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                self.target.path,
                self.target.host,
                body.len()
            );
            if let Some(token) = &self.target.token {
                request.push_str(&format!("Authorization: Urbex {token}\r\n"));
            }
            request.push_str("Connection: close\r\n\r\n");
            request.push_str(body);
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;

            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await?;
            let text = String::from_utf8_lossy(&raw).to_string();
            let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
            let status = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok())
                .ok_or_else(|| {
                    anyhow!("reponse HTTP illisible : {}", &head[..head.len().min(120)])
                })?;
            Ok(HttpResponse {
                status,
                body: body.to_string(),
            })
        };

        match tokio::time::timeout(self.timeout, work).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!("delai depasse pour {addr}{}", self.target.path)),
        }
    }
}

/// Emetteur : regroupe les evenements par lots et les renvoie vers l'indexeur.
///
/// Plusieurs indexeurs peuvent etre configures : en cas d echec, le suivant
/// prend le relais. apres un succes, on reste sur l indexeur qui a repondu.
#[derive(Debug, Clone)]
pub struct Sender {
    clients: Vec<HttpClient>,
    batch_size: usize,
    max_retries: u32,
    /// Index de l indexeur actuellement utilise.
    courant: usize,
}

/// Pause de base entre deux tentatives.
const PAUSE_BASE: Duration = Duration::from_millis(200);
/// Pause maximale entre deux tentatives.
const PAUSE_MAX: Duration = Duration::from_secs(30);

impl Sender {
    /// Emetteur vers plusieurs indexeurs.
    pub fn with_clients(clients: Vec<HttpClient>, batch_size: usize, max_retries: u32) -> Sender {
        Sender {
            clients,
            batch_size: batch_size.max(1),
            max_retries,
            courant: 0,
        }
    }

    /// Envoie un lot d'evenements, en reessayant en cas d'echec.
    ///
    /// Les indexeurs sont essayes l'un apres l'autre ; le premier qui
    /// repond garde la main pour les lots suivants.
    pub async fn send(&mut self, events: &[Value]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        if self.clients.is_empty() {
            return Err(anyhow!("aucun indexeur configure"));
        }
        let corps = serde_json::to_string(events)?;
        let mut dernier: Option<anyhow::Error> = None;
        for decalage in 0..self.clients.len() {
            let index = (self.courant + decalage) % self.clients.len();
            match self.envoyer_a(index, &corps).await {
                Ok(()) => {
                    if index != self.courant {
                        tracing::info!(
                            "bascule vers l indexeur {}:{}",
                            self.clients[index].target.host,
                            self.clients[index].target.port
                        );
                    }
                    self.courant = index;
                    return Ok(());
                }
                Err(e) => {
                    tracing::warn!(
                        "indexeur {}:{} indisponible : {e}",
                        self.clients[index].target.host,
                        self.clients[index].target.port
                    );
                    dernier = Some(e);
                }
            }
        }
        Err(dernier.unwrap_or_else(|| anyhow!("envoi impossible")))
    }

    /// Envoie le corps vers un indexeur donne, en reessayant avec un temps
    /// d'attente croissant.
    async fn envoyer_a(&self, index: usize, corps: &str) -> Result<()> {
        let mut attempt = 0;
        loop {
            match self.clients[index].post_json(corps).await {
                Ok(resp) if (200..300).contains(&resp.status) => return Ok(()),
                Ok(resp) => {
                    let err = anyhow!("rejet de l'indexeur ({}): {}", resp.status, resp.body);
                    if attempt >= self.max_retries {
                        return Err(err);
                    }
                    attempt += 1;
                    tracing::warn!("envoi refuse, nouvel essai ({attempt}) : {err}");
                }
                Err(e) => {
                    if attempt >= self.max_retries {
                        return Err(e);
                    }
                    attempt += 1;
                    tracing::warn!("echec de l'envoi, nouvel essai ({attempt}) : {e}");
                }
            }
            // Attente exponentielle, plafonnee.
            let pause = PAUSE_BASE
                .saturating_mul(1u32 << attempt.min(6))
                .min(PAUSE_MAX);
            tokio::time::sleep(pause).await;
        }
    }

    /// Taille de lot configuree.
    pub fn batch_size(&self) -> usize {
        self.batch_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyse_les_urls_de_cible() {
        let t = Target::parse("http://127.0.0.1:8089", "/services/collector/batch").unwrap();
        assert_eq!(t.host, "127.0.0.1");
        assert_eq!(t.port, 8089);
        assert_eq!(t.path, "/services/collector/batch");

        let t = Target::parse("indexer.lan", "/x").unwrap();
        assert_eq!(t.host, "indexer.lan");
        assert_eq!(t.port, 8089);

        let err = Target::parse("https://indexer.lan/donnees", "/x").unwrap_err();
        assert!(err.to_string().contains("TLS"));
    }

    #[tokio::test]
    async fn le_forwarder_bascule_d_un_indexeur_a_l_autre() {
        // Premier indexeur : aucun service n'ecoute, la connexion echoue vite.
        let port_muet = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let muet =
            HttpClient::new(Target::parse(&format!("http://127.0.0.1:{port_muet}"), "/x").unwrap());

        // Second indexeur : un mini serveur qui repond 200.
        let serveur = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_serveur = serveur.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut flux, _) = serveur.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = flux.read(&mut buf).await;
            let reponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            let _ = flux.write_all(reponse.as_bytes()).await;
            let _ = flux.shutdown().await;
        });
        let actif = HttpClient::new(
            Target::parse(&format!("http://127.0.0.1:{port_serveur}"), "/x").unwrap(),
        );

        let mut sender = Sender::with_clients(vec![muet, actif], 10, 0);
        let evenements = vec![serde_json::json!({ "event": "bonjour" })];
        // Le premier indexeur est muet : le second doit prendre le relais.
        sender.send(&evenements).await.unwrap();
    }
}

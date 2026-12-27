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
    pub fn parse(url: &str, path: &str) -> Result<Target> {
        let rest = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("https://"))
            .unwrap_or(url);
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
#[derive(Debug, Clone)]
pub struct Sender {
    client: HttpClient,
    batch_size: usize,
    max_retries: u32,
}

impl Sender {
    pub fn new(client: HttpClient, batch_size: usize, max_retries: u32) -> Sender {
        Sender {
            client,
            batch_size: batch_size.max(1),
            max_retries,
        }
    }

    /// Envoie un lot d'evenements, en reessayant en cas d'echec.
    pub async fn send(&self, events: &[Value]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut attempt = 0;
        loop {
            match self.client.post_json(&serde_json::to_string(events)?).await {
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
            // Attente courte mais croissante entre les essais.
            let pause = Duration::from_millis(200 * attempt as u64);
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
    }
}

//! Client d'envoi vers l'indexeur.
//!
//! Le forwarder parle le dialecte HEC d'Urbex : un lot d'evenements est
//! envoye en JSON sur /services/collector/batch. Le client est volontairement
//! minimal : une connexion TCP (ou TLS), une requete HTTP/1.1, une reponse
//! lue en entier.

use anyhow::{anyhow, Result};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Destination d'un envoi : hote, port, chemin et transport.
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub token: Option<String>,
    pub tls: bool,
}

impl Target {
    /// Analyse une URL de la forme http://hote:port ou https://hote:port.
    ///
    /// Sans schema, http est suppose. Le port par defaut est 8089 en clair et
    /// 443 en TLS.
    pub fn parse(url: &str, path: &str) -> Result<Target> {
        let lower = url.to_ascii_lowercase();
        let (reste, tls, port_defaut) = if lower.starts_with("https://") {
            (&url["https://".len()..], true, 443u16)
        } else if lower.starts_with("http://") {
            (&url["http://".len()..], false, 8089u16)
        } else {
            (url, false, 8089u16)
        };
        if reste.contains("://") {
            return Err(anyhow!("schema d'URL non pris en charge : {url}"));
        }
        let rest = reste.split('/').next().unwrap_or(reste);
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| anyhow!("port invalide dans l'URL : {url}"))?,
            ),
            None => (rest.to_string(), port_defaut),
        };
        if host.is_empty() {
            return Err(anyhow!("hote vide dans l'URL : {url}"));
        }
        Ok(Target {
            host,
            port,
            path: path.to_string(),
            token: None,
            tls,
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
    /// Autorite de certification PEM supplementaire, en plus de webpki.
    pub ca_pem: Option<Vec<u8>>,
}

impl HttpClient {
    pub fn new(target: Target) -> HttpClient {
        HttpClient {
            target,
            timeout: Duration::from_secs(30),
            ca_pem: None,
        }
    }

    /// Ajoute une CA PEM (CA interne ou certificat de test).
    #[cfg(test)]
    pub fn with_ca_pem(mut self, pem: &[u8]) -> Self {
        self.ca_pem = Some(pem.to_vec());
        self
    }

    /// Envoie un corps JSON et renvoie la reponse.
    pub async fn post_json(&self, body: &str) -> Result<HttpResponse> {
        let addr = format!("{}:{}", self.target.host, self.target.port);
        let work = async {
            let stream = TcpStream::connect(&addr).await?;
            if self.target.tls {
                let config = urbex_core::tls::config_client(self.ca_pem.as_deref())?;
                let nom = urbex_core::tls::nom_serveur(&self.target.host)?;
                let connecteur = tokio_rustls::TlsConnector::from(config);
                let mut flux = connecteur.connect(nom, stream).await?;
                self.echanger(&mut flux, body).await
            } else {
                let mut flux = stream;
                self.echanger(&mut flux, body).await
            }
        };

        match tokio::time::timeout(self.timeout, work).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!("delai depasse pour {addr}{}", self.target.path)),
        }
    }

    /// Ecrit la requete POST et lit la reponse sur un flux etabli.
    async fn echanger<S>(&self, flux: &mut S, body: &str) -> Result<HttpResponse>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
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
        flux.write_all(request.as_bytes()).await?;
        flux.flush().await?;

        let mut raw = Vec::new();
        flux.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| anyhow!("reponse HTTP illisible : {}", &head[..head.len().min(120)]))?;
        Ok(HttpResponse {
            status,
            body: body.to_string(),
        })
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
        assert!(!t.tls);

        let t = Target::parse("indexer.lan", "/x").unwrap();
        assert_eq!(t.host, "indexer.lan");
        assert_eq!(t.port, 8089);
        assert!(!t.tls);

        let t = Target::parse("https://indexer.lan/donnees", "/x").unwrap();
        assert_eq!(t.host, "indexer.lan");
        assert_eq!(t.port, 443);
        assert!(t.tls);

        let err = Target::parse("ftp://indexer.lan", "/x").unwrap_err();
        assert!(err.to_string().contains("schema"));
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

    #[tokio::test]
    async fn le_forwarder_parle_https() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.pem();
        let config = urbex_core::tls::config_serveur(
            vec![cert.der().clone()],
            tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        let accepteur = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let serveur = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = serveur.local_addr().unwrap().port();
        let tache = tokio::spawn(async move {
            let (flux, _) = serveur.accept().await.unwrap();
            let mut flux = accepteur.accept(flux).await.unwrap();
            let mut buf = [0u8; 1024];
            let n = tokio::io::AsyncReadExt::read(&mut flux, &mut buf)
                .await
                .unwrap();
            let requete = String::from_utf8_lossy(&buf[..n]).to_string();
            let reponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            tokio::io::AsyncWriteExt::write_all(&mut flux, reponse.as_bytes())
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::flush(&mut flux).await.unwrap();
            tokio::io::AsyncWriteExt::shutdown(&mut flux).await.unwrap();
            requete
        });
        let client =
            HttpClient::new(Target::parse(&format!("https://localhost:{port}"), "/x").unwrap())
                .with_ca_pem(cert_pem.as_bytes());
        let response = client.post_json("[]").await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "ok");
        let requete = tache.await.unwrap();
        assert!(requete.starts_with("POST /x HTTP/1.1"));
    }
}

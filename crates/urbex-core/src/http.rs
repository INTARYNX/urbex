//! Client HTTP minimal, sans dependance externe.
//!
//! Une connexion TCP, une requete HTTP/1.1, une reponse lue en entier.
//! Suffisant pour les echanges internes d'Urbex (replication, recherche
//! distribuee) et pour les forwarders.

use anyhow::{anyhow, Result};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Reponse HTTP, reduite au code et au corps.
#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

/// Client HTTP bloquant.
#[derive(Debug, Clone)]
pub struct HttpClient {
    pub host: String,
    pub port: u16,
    pub token: Option<String>,
    pub timeout: Duration,
}

impl HttpClient {
    /// Construit un client a partir d'une URL (http://hote:port).
    pub fn from_url(url: &str) -> Result<HttpClient> {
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
        Ok(HttpClient {
            host,
            port,
            token: None,
            timeout: Duration::from_secs(30),
        })
    }

    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    /// Envoie une requete POST et renvoie la reponse.
    pub fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<HttpResponse> {
        let addr = format!("{}:{}", self.host, self.port);
        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| anyhow!("connexion a {addr} impossible : {e}"))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
            self.host,
            content_type,
            body.len()
        );
        if let Some(token) = &self.token {
            request.push_str(&format!("Authorization: Urbex {token}\r\n"));
        }
        request.push_str("Connection: close\r\n\r\n");
        // La requete est ecrite en un seul bloc, corps binaire compris : le
        // serveur peut la lire d'une traite.
        let mut payload = Vec::from(request.as_bytes());
        payload.extend_from_slice(body);
        stream.write_all(&payload)?;
        stream.flush()?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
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
            body: body.as_bytes().to_vec(),
        })
    }

    /// Envoie un corps JSON.
    pub fn post_json(&self, path: &str, body: &str) -> Result<HttpResponse> {
        self.post(path, "application/json", body.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::net::TcpListener;

    #[test]
    fn analyse_les_urls() {
        let c = HttpClient::from_url("http://127.0.0.1:9000").unwrap();
        assert_eq!(c.host, "127.0.0.1");
        assert_eq!(c.port, 9000);
        let c = HttpClient::from_url("indexer.lan").unwrap();
        assert_eq!(c.port, 8089);
    }

    #[test]
    fn envoie_une_requete_et_lit_la_reponse() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_millis(200)))
                .unwrap();
            let mut request = String::new();
            let mut buffer = [0u8; 1024];
            loop {
                match socket.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        request.push_str(&String::from_utf8_lossy(&buffer[..n]));
                        // La requete est complete quand les en-tetes sont la
                        // et que le corps annonce a ete recu.
                        if let Some(pos) = request.find("\r\n\r\n") {
                            let length = request
                                .find("Content-Length: ")
                                .and_then(|p| {
                                    request[p + 16..].split_whitespace().next()
                                })
                                .and_then(|v| v.parse::<usize>().ok())
                                .unwrap_or(0);
                            if request.len() >= pos + 4 + length {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            assert!(request.starts_with("POST /test HTTP/1.1"));
            assert!(request.contains("Content-Length: 2"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            socket.flush().unwrap();
        });

        let client = HttpClient::from_url(&format!("http://127.0.0.1:{port}")).unwrap();
        let response = client.post_json("/test", "{}").unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body_text(), "ok");
        handle.join().unwrap();
    }
}

//! Minimal HTTP client, with optional TLS.
//!
//! A TCP connection, an HTTP/1.1 request, a response read entirely. Enough for
//! Urbex's internal exchanges (replication, distributed search) and for the
//! forwarders.
//!
//! The body is kept as is in bytes: a binary or non-UTF-8 response is not altered.
//! The Content-Length and Transfer-Encoding: chunked headers are honoured; without
//! them, the response is read until the connection closes.
//!
//! An https:// URL sets up a TLS session verified according to `Confiance`.

use crate::tls::{self, Confiance};
use anyhow::{anyhow, Result};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// HTTP response, reduced to the code and the body.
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
    /// Headers specific to the server called, without line break.
    pub entetes: Vec<(String, String)>,
    pub timeout: Duration,
    pub tls: bool,
    pub confiance: Confiance,
}

impl HttpClient {
    /// Builds a client from a URL (http://host:port or https://host:port).
    ///
    /// Without a scheme, https is assumed, as between two splunkd. The default port is
    /// 8089, and 443 after https://.
    pub fn from_url(url: &str) -> Result<HttpClient> {
        let lower = url.to_ascii_lowercase();
        let (reste, use_tls, port_defaut) = if lower.starts_with("https://") {
            (&url["https://".len()..], true, 443u16)
        } else if lower.starts_with("http://") {
            (&url["http://".len()..], false, 8089u16)
        } else {
            (url, true, 8089u16)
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
        Ok(HttpClient {
            host,
            port,
            token: None,
            entetes: Vec::new(),
            timeout: Duration::from_secs(30),
            tls: use_tls,
            confiance: Confiance::default(),
        })
    }

    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    /// Chooses the accepted certificates.
    pub fn with_confiance(mut self, confiance: &Confiance) -> Self {
        self.confiance = confiance.clone();
        self
    }

    /// Adds a PEM certificate authority on top of the webpki roots.
    pub fn with_ca_pem(mut self, pem: &[u8]) -> Self {
        self.confiance.autorite = Some(pem.to_vec());
        self
    }

    /// Sends a POST request and returns the response.
    pub fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<HttpResponse> {
        self.request("POST", path, Some(content_type), body)
    }

    /// Sends bytes with PUT.
    pub fn put(&self, path: &str, body: &[u8]) -> Result<HttpResponse> {
        self.request("PUT", path, Some("application/octet-stream"), body)
    }

    /// Sends a GET request and returns the response.
    pub fn get(&self, path: &str) -> Result<HttpResponse> {
        self.request("GET", path, None, &[])
    }

    /// Sends a DELETE request and returns the response.
    pub fn delete(&self, path: &str) -> Result<HttpResponse> {
        self.request("DELETE", path, None, &[])
    }

    /// Sends a JSON body with PUT.
    #[cfg(test)]
    pub(crate) fn put_json(&self, path: &str, body: &str) -> Result<HttpResponse> {
        self.request("PUT", path, Some("application/json"), body.as_bytes())
    }

    /// Sends a DELETE request with a JSON body.
    pub fn delete_json(&self, path: &str, body: &str) -> Result<HttpResponse> {
        self.request("DELETE", path, Some("application/json"), body.as_bytes())
    }

    /// Sets up the connection (TLS if needed) and sends the request.
    fn request(
        &self,
        methode: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HttpResponse> {
        let addr = format!("{}:{}", self.host, self.port);
        let stream = TcpStream::connect(&addr)
            .map_err(|e| anyhow!("connexion a {addr} impossible : {e}"))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        if self.tls {
            let config = tls::config_client(&self.confiance)?;
            let nom = tls::nom_serveur(&self.host)?;
            let conn = rustls::ClientConnection::new(config, nom)
                .map_err(|e| anyhow!("handshake TLS impossible : {e}"))?;
            let mut flux = rustls::StreamOwned::new(conn, stream);
            self.envoyer(&mut flux, methode, path, content_type, body)
        } else {
            let mut flux = stream;
            self.envoyer(&mut flux, methode, path, content_type, body)
        }
    }

    /// Writes the request and reads the response on an already established stream.
    fn envoyer<S: Read + Write>(
        &self,
        flux: &mut S,
        methode: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HttpResponse> {
        let mut request = format!("{methode} {path} HTTP/1.1\r\nHost: {}\r\n", self.host);
        if let Some(content_type) = content_type {
            request.push_str(&format!(
                "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        if let Some(token) = &self.token {
            request.push_str(&format!("Authorization: Splunk {token}\r\n"));
        }
        for (nom, valeur) in &self.entetes {
            request.push_str(&format!("{nom}: {valeur}\r\n"));
        }
        request.push_str("Connection: close\r\n\r\n");
        // The request is written in a single block, binary body included: the server can
        // read it in one go.
        let mut payload = Vec::from(request.as_bytes());
        payload.extend_from_slice(body);
        flux.write_all(&payload)?;
        flux.flush()?;

        lire_reponse(flux)
    }

    /// Sends a JSON body.
    pub fn post_json(&self, path: &str, body: &str) -> Result<HttpResponse> {
        self.post(path, "application/json", body.as_bytes())
    }
}

/// Looks for a byte pattern in a buffer.
fn trouver(tampon: &[u8], motif: &[u8]) -> Option<usize> {
    if motif.is_empty() || tampon.len() < motif.len() {
        return None;
    }
    tampon.windows(motif.len()).position(|f| f == motif)
}

/// Reads a complete HTTP response on the connection.
///
/// The body is returned raw, without transcoding: only the headers are interpreted
/// as text (ASCII).
fn lire_reponse<S: Read>(stream: &mut S) -> Result<HttpResponse> {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    // 1. Headers: up to the empty separating line.
    let fin_entetes = loop {
        if let Some(pos) = trouver(&raw, b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            return Err(anyhow!("reponse HTTP tronquee : en-tetes incomplets"));
        }
        raw.extend_from_slice(&buffer[..n]);
    };
    let entetes = String::from_utf8_lossy(&raw[..fin_entetes]).to_string();
    let status = entetes
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            anyhow!(
                "reponse HTTP illisible : {}",
                &entetes[..entetes.len().min(120)]
            )
        })?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for ligne in entetes.lines().skip(1) {
        if let Some((nom, valeur)) = ligne.split_once(':') {
            let nom = nom.trim().to_ascii_lowercase();
            let valeur = valeur.trim();
            if nom == "content-length" {
                content_length = valeur.parse::<usize>().ok();
            } else if nom == "transfer-encoding" && valeur.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    // 2. Body: raw, chunks decoded if needed.
    let mut corps = raw.split_off(fin_entetes + 4);
    if chunked {
        corps = lire_chunked(&mut corps, stream)?;
    } else if let Some(n) = content_length {
        while corps.len() < n {
            let lu = stream.read(&mut buffer)?;
            if lu == 0 {
                return Err(anyhow!(
                    "reponse HTTP tronquee : {} octets annonces, {} recus",
                    n,
                    corps.len()
                ));
            }
            corps.extend_from_slice(&buffer[..lu]);
        }
        corps.truncate(n);
    } else {
        stream.read_to_end(&mut corps)?;
    }
    Ok(HttpResponse {
        status,
        body: corps,
    })
}

/// Decodes a Transfer-Encoding: chunked body.
///
/// `initial` holds the bytes already read after the headers; the function reads the
/// rest on the connection as it goes.
fn lire_chunked<S: Read>(initial: &mut Vec<u8>, stream: &mut S) -> Result<Vec<u8>> {
    let mut tampon = std::mem::take(initial);
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut buffer = [0u8; 4096];
    loop {
        // Size line: "<hexadecimal size>[;extension]\r\n".
        let fin = loop {
            if let Some(p) = trouver(&tampon[pos..], b"\r\n") {
                break pos + p;
            }
            let n = stream.read(&mut buffer)?;
            if n == 0 {
                return Err(anyhow!("flux chunked interrompu avant la taille"));
            }
            tampon.extend_from_slice(&buffer[..n]);
        };
        let ligne = String::from_utf8_lossy(&tampon[pos..fin]).to_string();
        let taille_txt = ligne.split(';').next().unwrap_or("").trim();
        let taille = usize::from_str_radix(taille_txt, 16)
            .map_err(|_| anyhow!("taille de chunk illisible : {ligne}"))?;
        pos = fin + 2;
        if taille == 0 {
            // End of the body: any trailers are ignored.
            return Ok(out);
        }
        // The chunk and its final CRLF.
        while tampon.len() < pos + taille + 2 {
            let n = stream.read(&mut buffer)?;
            if n == 0 {
                return Err(anyhow!("flux chunked interrompu dans un chunk"));
            }
            tampon.extend_from_slice(&buffer[..n]);
        }
        out.extend_from_slice(&tampon[pos..pos + taille]);
        pos += taille + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Reads a complete HTTP request on a stream (test).
    fn lire_requete<S: Read>(flux: &mut S) -> Vec<u8> {
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            match flux.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    request.extend_from_slice(&buffer[..n]);
                    if let Some(pos) = trouver(&request, b"\r\n\r\n") {
                        let entetes = String::from_utf8_lossy(&request[..pos]);
                        let length = entetes
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if request.len() >= pos + 4 + length {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        request
    }

    /// Starts a server that answers only once with `reponse` as soon as the whole
    /// request is received. Returns the port and the thread.
    fn serveur_unique(reponse: Vec<u8>) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_millis(200)))
                .unwrap();
            let request = lire_requete(&mut socket);
            assert!(request.starts_with(b"POST /test HTTP/1.1"));
            socket.write_all(&reponse).unwrap();
            socket.flush().unwrap();
        });
        (port, handle)
    }

    /// Single HTTPS server with a self-signed certificate for localhost.
    fn serveur_tls_unique(reponse: Vec<u8>) -> (u16, Vec<u8>, std::thread::JoinHandle<Vec<u8>>) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.pem().into_bytes();
        let config = tls::config_serveur(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let config = std::sync::Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut flux = rustls::StreamOwned::new(conn, socket);
            let request = lire_requete(&mut flux);
            let _ = flux.write_all(&reponse);
            let _ = flux.flush();
            request
        });
        (port, cert_pem, handle)
    }

    fn client(port: u16) -> HttpClient {
        HttpClient::from_url(&format!("http://127.0.0.1:{port}")).unwrap()
    }

    #[test]
    fn analyse_les_urls() {
        let c = HttpClient::from_url("http://127.0.0.1:9000").unwrap();
        assert_eq!(c.host, "127.0.0.1");
        assert_eq!(c.port, 9000);
        assert!(!c.tls);
        let c = HttpClient::from_url("indexer.lan").unwrap();
        assert_eq!(c.port, 8089);
        assert!(c.tls);
        let c = HttpClient::from_url("https://indexer.lan").unwrap();
        assert_eq!(c.host, "indexer.lan");
        assert_eq!(c.port, 443);
        assert!(c.tls);
    }

    #[test]
    fn refuse_un_schema_inconnu() {
        let err = HttpClient::from_url("ftp://127.0.0.1:21").unwrap_err();
        assert!(err.to_string().contains("schema"));
    }

    #[test]
    fn envoie_une_requete_et_lit_la_reponse() {
        let (port, handle) =
            serveur_unique(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let response = client(port).post_json("/test", "{}").unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body_text(), "ok");
        handle.join().unwrap();
    }

    #[test]
    fn preserve_un_corps_binaire_non_utf8() {
        let mut reponse = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec();
        reponse.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80]);
        let (port, handle) = serveur_unique(reponse);
        let response = client(port).post_json("/test", "{}").unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, vec![0xff, 0xfe, 0x00, 0x80]);
        handle.join().unwrap();
    }

    #[test]
    fn decode_un_corps_chunked() {
        let (port, handle) = serveur_unique(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".to_vec(),
        );
        let response = client(port).post_json("/test", "{}").unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body_text(), "ok");
        handle.join().unwrap();
    }

    #[test]
    fn signale_une_reponse_tronquee() {
        let (port, handle) =
            serveur_unique(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok".to_vec());
        let err = client(port).post_json("/test", "{}").unwrap_err();
        assert!(err.to_string().contains("tronquee"));
        handle.join().unwrap();
    }

    #[test]
    fn envoie_une_requete_https_avec_une_ca_personnalisee() {
        let (port, cert_pem, handle) =
            serveur_tls_unique(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let https = HttpClient::from_url(&format!("https://localhost:{port}"))
            .unwrap()
            .with_ca_pem(&cert_pem);
        let response = https.post_json("/test", "{}").unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body_text(), "ok");
        let request = handle.join().unwrap();
        assert!(request.starts_with(b"POST /test HTTP/1.1"));
    }

    #[test]
    fn un_certificat_inconnu_passe_sans_verification() {
        let (port, _, handle) =
            serveur_tls_unique(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let https = HttpClient::from_url(&format!("https://127.0.0.1:{port}"))
            .unwrap()
            .with_confiance(&Confiance {
                autorite: None,
                verifier: false,
            });
        assert_eq!(https.post_json("/test", "{}").unwrap().status, 200);
        handle.join().unwrap();
    }

    #[test]
    fn refuse_un_certificat_non_approuve() {
        let (port, _cert_pem, handle) =
            serveur_tls_unique(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let https = HttpClient::from_url(&format!("https://localhost:{port}")).unwrap();
        let err = https.post_json("/test", "{}").unwrap_err();
        let message = format!("{err:#}").to_lowercase();
        assert!(
            message.contains("certificat")
                || message.contains("certificate")
                || message.contains("tls"),
            "erreur TLS attendue : {message}"
        );
        let _ = handle.join();
    }
}

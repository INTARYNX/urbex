//! Client HTTP minimal, avec TLS optionnel.
//!
//! Une connexion TCP, une requete HTTP/1.1, une reponse lue en entier.
//! Suffisant pour les echanges internes d'Urbex (replication, recherche
//! distribuee) et pour les forwarders.
//!
//! Le corps est conserve tel quel en octets : une reponse binaire ou non
//! UTF-8 n'est pas alteree. Les en-tetes Content-Length et
//! Transfer-Encoding: chunked sont respectes ; sans eux, la reponse est lue
//! jusqu'a la fermeture de la connexion.
//!
//! Une URL https:// etablit une session TLS verifiee selon `Confiance`.

use crate::tls::{self, Confiance};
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
    /// En-tetes propres au serveur appele, sans saut de ligne.
    pub entetes: Vec<(String, String)>,
    pub timeout: Duration,
    pub tls: bool,
    pub confiance: Confiance,
}

impl HttpClient {
    /// Construit un client a partir d'une URL (http://hote:port ou https://hote:port).
    ///
    /// Sans schema, https est suppose, comme entre deux splunkd. Le port par
    /// defaut est 8089, et 443 apres https://.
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

    /// Choisit les certificats acceptes.
    pub fn with_confiance(mut self, confiance: &Confiance) -> Self {
        self.confiance = confiance.clone();
        self
    }

    /// Ajoute une autorite de certification PEM en plus des racines webpki.
    pub fn with_ca_pem(mut self, pem: &[u8]) -> Self {
        self.confiance.autorite = Some(pem.to_vec());
        self
    }

    /// Envoie une requete POST et renvoie la reponse.
    pub fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<HttpResponse> {
        self.request("POST", path, Some(content_type), body)
    }

    /// Envoie des octets par PUT.
    pub fn put(&self, path: &str, body: &[u8]) -> Result<HttpResponse> {
        self.request("PUT", path, Some("application/octet-stream"), body)
    }

    /// Envoie une requete GET et renvoie la reponse.
    pub fn get(&self, path: &str) -> Result<HttpResponse> {
        self.request("GET", path, None, &[])
    }

    /// Envoie une requete DELETE et renvoie la reponse.
    pub fn delete(&self, path: &str) -> Result<HttpResponse> {
        self.request("DELETE", path, None, &[])
    }

    /// Envoie un corps JSON par PUT.
    #[cfg(test)]
    pub(crate) fn put_json(&self, path: &str, body: &str) -> Result<HttpResponse> {
        self.request("PUT", path, Some("application/json"), body.as_bytes())
    }

    /// Envoie une requete DELETE avec un corps JSON.
    pub fn delete_json(&self, path: &str, body: &str) -> Result<HttpResponse> {
        self.request("DELETE", path, Some("application/json"), body.as_bytes())
    }

    /// Etablit la connexion (TLS si besoin) et envoie la requete.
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

    /// Ecrit la requete et lit la reponse sur un flux deja etabli.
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
        // La requete est ecrite en un seul bloc, corps binaire compris : le
        // serveur peut la lire d'une traite.
        let mut payload = Vec::from(request.as_bytes());
        payload.extend_from_slice(body);
        flux.write_all(&payload)?;
        flux.flush()?;

        lire_reponse(flux)
    }

    /// Envoie un corps JSON.
    pub fn post_json(&self, path: &str, body: &str) -> Result<HttpResponse> {
        self.post(path, "application/json", body.as_bytes())
    }
}

/// Cherche un motif d'octets dans un tampon.
fn trouver(tampon: &[u8], motif: &[u8]) -> Option<usize> {
    if motif.is_empty() || tampon.len() < motif.len() {
        return None;
    }
    tampon.windows(motif.len()).position(|f| f == motif)
}

/// Lit une reponse HTTP complete sur la connexion.
///
/// Le corps est renvoye brut, sans transcodage : seuls les en-tetes sont
/// interpretes comme du texte (ASCII).
fn lire_reponse<S: Read>(stream: &mut S) -> Result<HttpResponse> {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    // 1. En-tetes : jusqu'a la ligne vide separatrice.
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
    // 2. Corps : brut, decode des chunks si besoin.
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

/// Decode un corps Transfer-Encoding: chunked.
///
/// `initial` contient les octets deja lus apres les en-tetes ; la fonction
/// lit la suite sur la connexion au fur et a mesure.
fn lire_chunked<S: Read>(initial: &mut Vec<u8>, stream: &mut S) -> Result<Vec<u8>> {
    let mut tampon = std::mem::take(initial);
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut buffer = [0u8; 4096];
    loop {
        // Ligne de taille : "<taille hexadecimale>[;extension]\r\n".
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
            // Fin du corps : les eventuels trailers sont ignores.
            return Ok(out);
        }
        // Le chunk et son CRLF final.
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

    /// Lit une requete HTTP complete sur un flux (test).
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

    /// Demarre un serveur qui repond une seule fois avec `reponse` des que la
    /// requete complete est recue. Renvoie le port et le thread.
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

    /// Serveur HTTPS unique avec un certificat auto-signe pour localhost.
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

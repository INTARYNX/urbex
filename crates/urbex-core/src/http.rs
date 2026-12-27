//! Client HTTP minimal, sans dependance externe.
//!
//! Une connexion TCP, une requete HTTP/1.1, une reponse lue en entier.
//! Suffisant pour les echanges internes d'Urbex (replication, recherche
//! distribuee) et pour les forwarders.
//!
//! Le corps est conserve tel quel en octets : une reponse binaire ou non
//! UTF-8 n'est pas alteree. Les en-tetes Content-Length et
//! Transfer-Encoding: chunked sont respectes ; sans eux, la reponse est lue
//! jusqu'a la fermeture de la connexion.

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
    ///
    /// Une URL https:// est refusee : le client ne fait pas de TLS et ne doit
    /// pas envoyer en clair une requete censee etre chiffree.
    pub fn from_url(url: &str) -> Result<HttpClient> {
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

        lire_reponse(&mut stream)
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
fn lire_reponse(stream: &mut TcpStream) -> Result<HttpResponse> {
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
fn lire_chunked(initial: &mut Vec<u8>, stream: &mut TcpStream) -> Result<Vec<u8>> {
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
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                match socket.read(&mut buffer) {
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
            assert!(request.starts_with(b"POST /test HTTP/1.1"));
            socket.write_all(&reponse).unwrap();
            socket.flush().unwrap();
        });
        (port, handle)
    }

    fn client(port: u16) -> HttpClient {
        HttpClient::from_url(&format!("http://127.0.0.1:{port}")).unwrap()
    }

    #[test]
    fn analyse_les_urls() {
        let c = HttpClient::from_url("http://127.0.0.1:9000").unwrap();
        assert_eq!(c.host, "127.0.0.1");
        assert_eq!(c.port, 9000);
        let c = HttpClient::from_url("indexer.lan").unwrap();
        assert_eq!(c.port, 8089);
    }

    #[test]
    fn refuse_une_url_https() {
        let err = HttpClient::from_url("https://127.0.0.1:8089").unwrap_err();
        assert!(err.to_string().contains("TLS"));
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
}

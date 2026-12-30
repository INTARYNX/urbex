//! Le forwarder se fait connaitre : toutes les 30 s, il envoie dans `_internal`
//! la ligne `group=tcpin_connections` que Splunk ecrit pour ses propres
//! forwarders. Une meme recherche les montre tous, sur Splunk et sur urbex.

use crate::{Envoi, EVENEMENTS};
use anyhow::Result;
use std::net::{IpAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::Duration;
use urbex_core::entrees::fichiers::Refus;
use urbex_core::http::HttpClient;
use urbex_core::time::{locale, now_millis};

pub const PERIODE: Duration = Duration::from_secs(30);

/// Le systeme, nomme comme par Splunk.
pub fn systeme() -> &'static str {
    match std::env::consts::OS {
        "linux" => "Linux",
        "windows" => "Windows",
        "macos" => "Darwin",
        autre => autre,
    }
}

pub struct Identite {
    nom: String,
    guid: String,
}

impl Identite {
    pub fn new(nom: String, guid: String) -> Identite {
        Identite { nom, guid }
    }

    /// `connectionType=http` : ce n'est pas le protocole de Splunk (`cooked`).
    fn ligne(&self, ms: i64, c: &HttpClient, ip: Option<IpAddr>, octets: u64) -> String {
        let os = systeme();
        let ip = ip.map_or("unknown".to_string(), |ip| ip.to_string());
        let kb = octets as f64 / 1024.0;
        format!(
            "{} INFO  Metrics - group=tcpin_connections, connectionType=http, sourceHost={ip}, \
             sourceIp={ip}, destPort={}, kb={kb:.3}, _tcp_KBps={:.3}, version={}, os={os}, \
             arch={}, hostname={}, guid={}, fwdType=urbex, ssl={}",
            locale(ms).format("%m-%d-%Y %H:%M:%S%.3f %z"),
            c.port,
            kb / PERIODE.as_secs_f64(),
            env!("CARGO_PKG_VERSION"),
            std::env::consts::ARCH,
            self.nom,
            self.guid,
            c.tls,
        )
    }
}

/// L'adresse de cette machine vue du reseau de l'indexeur. Rien n'est envoye.
fn adresse(c: &HttpClient) -> Option<IpAddr> {
    let ici = |locale: &str| {
        let s = UdpSocket::bind(locale).ok()?;
        s.connect((c.host.as_str(), c.port)).ok()?;
        Some(s.local_addr().ok()?.ip())
    };
    ici("0.0.0.0:0").or_else(|| ici("[::]:0"))
}

fn une_fois(envoi: &Envoi, qui: &Identite) -> Result<()> {
    let ms = now_millis();
    let c = &envoi.clients[envoi.ordre()[0]];
    let octets = envoi.octets.load(Ordering::Relaxed);
    let corps = serde_json::json!({
        "time": ms as f64 / 1000.0,
        "host": qui.nom,
        "index": "_internal",
        "source": "urbex-forwarder",
        "sourcetype": "splunkd",
        "event": qui.ligne(ms, c, adresse(c), octets),
    });
    envoi.poster(EVENEMENTS, "application/json", &corps.to_string())?;
    envoi.octets.fetch_sub(octets, Ordering::Relaxed);
    Ok(())
}

/// Un refus ne gene pas l'envoi des donnees : il est dit une fois.
pub fn annoncer(envoi: &Envoi, qui: &Identite) {
    let mut dit = false;
    loop {
        match une_fois(envoi, qui) {
            Err(e) if e.is::<Refus>() && !dit => {
                tracing::warn!(
                    "ce forwarder n'apparaitra pas dans la liste des forwarders ; \
                     permettre l'index _internal a son jeton : {e:#}"
                );
                dit = true;
            }
            Ok(()) => dit = false,
            // Une panne est deja signalee par l'envoi des donnees.
            Err(_) => {}
        }
        std::thread::sleep(PERIODE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_ligne_est_celle_de_splunk() {
        let c = HttpClient::from_url("https://idx1:8088").unwrap();
        let qui = Identite::new("web-01".into(), "G".into());
        let l = qui.ligne(1_798_388_528_000, &c, "10.0.0.7".parse().ok(), 30_720);
        assert!(l.starts_with("12-27-2026 "), "{l}");
        assert!(
            l.contains(" INFO  Metrics - group=tcpin_connections, "),
            "{l}"
        );
        for champ in [
            "sourceIp=10.0.0.7,",
            "destPort=8088,",
            "kb=30.000,",
            "_tcp_KBps=1.000,",
            "hostname=web-01,",
            "guid=G,",
            "fwdType=urbex,",
            "ssl=true",
        ] {
            assert!(l.contains(champ), "{champ} : {l}");
        }
    }
}

//! Distribution de la configuration aux forwarders, compatible avec le serveur
//! de deploiement de Splunk : `serverclass.conf` dit quelles applications de
//! `etc/deployment-apps` va chercher chaque machine.
//!
//! Protocole releve entre un forwarder universel et un Splunk 10.9. Tout part
//! du client : il se connecte, s'abonne, se presente, puis demande a chaque
//! tour la liste de ses applications et telecharge celles qui ont change.

pub mod classes;
pub mod client;
pub mod paquet;

pub const CONF: &str = "serverclass.conf";
pub const CLIENT: &str = "deploymentclient.conf";

/// Canaux du protocole ; la reponse arrive sur `<canal>/reply/<hote>/<nom>`.
pub const BONJOUR: &str = "tenantService/handshake";
pub const APPEL: &str = "deploymentServer/phoneHome/default";
pub const BILAN: &str = "deploymentServer/phoneHome/default/metrics";

/// Texte sur dans du XML, en contenu comme en attribut.
pub fn xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            c if c.is_control() && !matches!(c, '\n' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

/// Encode un morceau d'adresse.
pub fn encoder(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Nom d'une classe ou d'une application, selon Splunk.
pub fn nom_valide(nom: &str) -> bool {
    !nom.is_empty()
        && nom.len() <= 200
        && !nom.starts_with('.')
        && !nom.ends_with(['.', ' '])
        && nom
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _-.~@".contains(c))
}

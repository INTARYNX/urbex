//! Distribution of the configuration to forwarders, compatible with Splunk's
//! deployment server: `serverclass.conf` says which applications of
//! `etc/deployment-apps` each machine fetches.
//!
//! Protocol observed between a universal forwarder and a Splunk 10.9. Everything
//! starts from the client: it connects, subscribes, introduces itself, then at
//! each turn asks for the list of its applications and downloads those that
//! changed.

pub mod classes;
pub mod client;
pub mod paquet;

pub const CONF: &str = "serverclass.conf";
pub const CLIENT: &str = "deploymentclient.conf";

/// Channels of the protocol; the answer arrives on `<channel>/reply/<host>/<name>`.
pub const BONJOUR: &str = "tenantService/handshake";
pub const APPEL: &str = "deploymentServer/phoneHome/default";
pub const BILAN: &str = "deploymentServer/phoneHome/default/metrics";

/// Safe text inside XML, in content as in attribute.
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

/// Encodes a piece of address.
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

/// Name of a class or an application, according to Splunk.
pub fn nom_valide(nom: &str) -> bool {
    !nom.is_empty()
        && nom.len() <= 200
        && !nom.starts_with('.')
        && !nom.ends_with(['.', ' '])
        && nom
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _-.~@".contains(c))
}

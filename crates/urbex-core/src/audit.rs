//! Journal d'audit : des evenements de l'index `_audit`, sourcetype
//! `audittrail`, dans la forme de Splunk.

use crate::event::Event;
use chrono::{TimeZone, Utc};

pub const INDEX: &str = "_audit";

/// Une action a tracer.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    champs: Vec<(String, String)>,
}

impl AuditEvent {
    /// `info` est l'issue : `granted`, `denied`, `succeeded`, `failed`...
    pub fn new(user: &str, action: &str, info: &str) -> AuditEvent {
        AuditEvent { champs: Vec::new() }
            .avec("user", user)
            .avec("action", action)
            .avec("info", info)
    }

    pub fn avec(mut self, nom: &str, valeur: impl Into<String>) -> AuditEvent {
        self.champs.push((nom.to_string(), valeur.into()));
        self
    }

    /// `Audit:[timestamp=12-27-2026 16:22:08.000, user=admin, action=..., ...]`
    pub fn evenement(&self, host: &str, ms: i64) -> Event {
        let date = Utc.timestamp_millis_opt(ms).single().unwrap_or_default();
        let mut brut = format!("Audit:[timestamp={}", date.format("%m-%d-%Y %H:%M:%S%.3f"));
        for (nom, v) in &self.champs {
            if v.is_empty() || v.contains([' ', ',', '\'', '"', '|', ']']) {
                brut += &format!(", {nom}='{v}'");
            } else {
                brut += &format!(", {nom}={v}");
            }
        }
        brut.push(']');
        Event {
            time: ms,
            index: INDEX.into(),
            host: host.into(),
            source: "audittrail".into(),
            sourcetype: "audittrail".into(),
            raw: brut,
            fields: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_forme_est_celle_de_splunk() {
        let e = AuditEvent::new("admin", "search", "granted")
            .avec("search", "search index=main")
            .evenement("h", 1_798_388_528_000);
        assert_eq!(
            e.raw,
            "Audit:[timestamp=12-27-2026 16:22:08.000, user=admin, action=search, info=granted, search='search index=main']"
        );
    }
}

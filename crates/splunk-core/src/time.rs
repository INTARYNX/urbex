//! Reconnaissance d'horodatage : le « timestamp processor » de Splunk.
//!
//! Splunk cherche un timestamp dans le texte de l'événement, selon un
//! préfixe (TIME_PREFIX) et un format (TIME_FORMAT) ; à défaut, l'heure de
//! réception sert d'horodatage.

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};

/// Formats courants reconnus sans configuration préalable.
pub fn parse_timestamp(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    // Epoch en secondes ou millisecondes (entier pur).
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(v) = trimmed.parse::<i64>() {
            // 10 chiffres = secondes, 13 = millisecondes.
            return Some(if v > 100_000_000_000 { v } else { v * 1000 });
        }
    }
    // ISO 8601, avec ou sans fraction de seconde et fuseau.
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(Utc.from_utc_datetime(&dt).timestamp_millis());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f") {
        return Some(Utc.from_utc_datetime(&dt).timestamp_millis());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%d/%b/%Y:%H:%M:%S %z") {
        return Some(dt.and_utc().timestamp_millis());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%d/%b/%Y:%H:%M:%S") {
        return Some(Utc.from_utc_datetime(&dt).timestamp_millis());
    }
    None
}

/// Cherche un timestamp dans une ligne en essayant chaque position de début
/// plausible (préfixe « timestamp » de Splunk).
pub fn extract_timestamp(line: &str) -> Option<i64> {
    if let Some(ts) = parse_timestamp(line) {
        return Some(ts);
    }
    // Recherche d'un motif ISO au milieu de la ligne.
    for (idx, _) in line.match_indices('2') {
        let rest = &line[idx..];
        let cut = rest.find(|c: char| !c.is_ascii_digit() && c != '-' && c != ':' && c != '.' && c != 'T' && c != 'Z' && c != '+');
        let candidate = match cut {
            Some(c) => &rest[..c],
            None => rest,
        };
        if candidate.len() >= 10 {
            if let Some(ts) = parse_timestamp(candidate) {
                return Some(ts);
            }
        }
    }
    None
}

/// Heure de réception, en millisecondes.
pub fn now_millis() -> i64 {
    Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iso_and_epoch() {
        assert!(parse_timestamp("2026-12-27T07:41:33Z").is_some());
        assert_eq!(parse_timestamp("1767225600"), Some(1767225600000));
    }

    #[test]
    fn extracts_timestamp_inside_line() {
        let line = "Dec 27 07:41:33 web01 sshd[123]: Accepted password";
        let ts = extract_timestamp(line);
        assert!(ts.is_some());
    }
}

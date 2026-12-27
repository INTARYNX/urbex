//! Reconnaissance d'horodatage : le « timestamp processor » de Splunk.
//!
//! Splunk cherche un timestamp dans le texte de l'événement, selon un
//! préfixe (TIME_PREFIX) et un format (TIME_FORMAT) ; à défaut, l'heure de
//! réception sert d'horodatage.

use regex::Regex;
use std::sync::OnceLock;

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};

/// Numero de mois a partir du nom abrege (anglois), comme « Dec ».
fn month_number(name: &str) -> Option<u32> {
    match name.get(..3)?.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Formats courants reconnus sans configuration préalable.
pub fn parse_timestamp(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Epoch en secondes ou millisecondes (entier pur).
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(v) = trimmed.parse::<i64>() {
            // 10 chiffres = secondes, 13 = millisecondes.
            return Some(if v > 100_000_000_000 { v } else { v * 1000 });
        }
    }
    // Epoch en secondes avec une fraction, comme Splunk : « 1700000000.250 ».
    if let Some((secondes, fraction)) = trimmed.split_once('.') {
        let chiffres = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit());
        if chiffres(secondes) && chiffres(fraction) {
            return trimmed
                .parse::<f64>()
                .ok()
                .map(|v| (v * 1000.0).round() as i64);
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
    // Horodatage Apache : 24/Jun/2016:18:11:03.404 +0200
    if let Ok(dt) = DateTime::parse_from_str(trimmed, "%d/%b/%Y:%H:%M:%S%.f %z") {
        return Some(dt.timestamp_millis());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%d/%b/%Y:%H:%M:%S%.f") {
        return Some(Utc.from_utc_datetime(&dt).timestamp_millis());
    }
    None
}

/// Cherche un timestamp dans une ligne en essayant les conventions courantes.
pub fn extract_timestamp(line: &str) -> Option<i64> {
    if let Some(ts) = parse_timestamp(line) {
        return Some(ts);
    }

    // Horodatage encadré : [24/Jun/2016:18:11:03.404 +0200]
    if let Some(open) = line.find('[') {
        if let Some(close) = line[open + 1..].find(']') {
            let inner = &line[open + 1..open + 1 + close];
            // On ignore les crochets qui n'enferment pas une date ("[123]").
            if inner.len() >= 8 && inner.contains('/') {
                if let Some(ts) = parse_timestamp(inner) {
                    return Some(ts);
                }
            }
        }
    }

    // Préfixe syslog : Dec 27 07:41:33. L'annee est absente de la ligne :
    // on la prend dans l'horloge systeme et on assimile l'heure a UTC.
    {
        let mut parts = line.split_whitespace();
        if let (Some(mon), Some(day), Some(hms)) = (parts.next(), parts.next(), parts.next()) {
            if let Some(month) = month_number(mon) {
                if let (Ok(day), Ok(time)) = (
                    day.parse::<u32>(),
                    NaiveTime::parse_from_str(hms, "%H:%M:%S"),
                ) {
                    let year = Utc::now().year();
                    if let Some(date) = NaiveDate::from_ymd_opt(year, month, day) {
                        let dt = date.and_time(time);
                        return Some(Utc.from_utc_datetime(&dt).timestamp_millis());
                    }
                }
            }
        }
    }

    // Date ISO n'importe ou dans la ligne, ou epoque en tete.
    static MOTIFS: OnceLock<[Regex; 2]> = OnceLock::new();
    let [iso, epoque] = MOTIFS.get_or_init(|| {
        [
            r"\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z| ?[+-]\d{2}:?\d{2})?",
            r"^\s*(1\d{9}(?:\d{3}|\.\d+)?)(?:\D|$)",
        ]
        .map(|m| Regex::new(m).expect("motif valide"))
    });
    if let Some(m) = iso.find(line) {
        let mut texte = m.as_str().replace('/', "-").replace(',', ".");
        texte.replace_range(10..11, "T");
        texte = texte.replace(' ', "");
        // Le fuseau `+0200` s'ecrit `+02:00` en RFC 3339.
        let n = texte.len();
        if matches!(texte.as_bytes()[n - 5], b'+' | b'-') {
            texte.insert(n - 2, ':');
        }
        return parse_timestamp(&texte);
    }
    parse_timestamp(epoque.captures(line)?.get(1)?.as_str())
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
        assert_eq!(parse_timestamp("1700000000.250"), Some(1_700_000_000_250));
        assert!(parse_timestamp("2026-12-27T07:41:33Z").is_some());
        assert_eq!(parse_timestamp("1767225600"), Some(1767225600000));
        for t in [
            "x 2026-12-27T07:41:33Z y",
            "2026-12-27 07:41:33 y",
            "a=2026/12/27 09:41:33,000 +0200",
            "a=2026-12-27T09:41:33.000+0200 z",
            "1798357293 z",
        ] {
            assert_eq!(extract_timestamp(t), Some(1_798_357_293_000), "{t}");
        }
        assert_eq!(extract_timestamp("un a=1700000000"), None);
    }

    #[test]
    fn extracts_timestamp_inside_line() {
        let line = "Dec 27 07:41:33 web01 sshd[123]: Accepted password";
        let ts = extract_timestamp(line);
        assert!(ts.is_some());
    }

    #[test]
    fn extracts_apache_timestamp() {
        let line = "127.0.0.1 - mm [24/Jun/2016:18:11:03.404 +0200] \"GET / HTTP/1.1\" 200 1";
        let ts = extract_timestamp(line).expect("horodatage Apache reconnu");
        // 24/06/2016 18:11:03 +0200 = 16:11:03.404 UTC.
        let expected = chrono::DateTime::parse_from_rfc3339("2016-06-24T16:11:03.404Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(ts, expected);
    }
}

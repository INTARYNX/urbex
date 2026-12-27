//! Reconnaissance d'horodatage : le « timestamp processor » de Splunk.
//!
//! Splunk cherche un timestamp dans le texte de l'événement, selon un
//! préfixe (TIME_PREFIX) et un format (TIME_FORMAT) ; à défaut, l'heure de
//! réception sert d'horodatage.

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

/// Analyse une borne temporelle relative, a la maniere de Splunk.
///
/// Les formats acceptes sont :
///
/// - `now` : l'instant present ;
/// - `now-1h`, `now-1h@h` : l'instant present decale, puis arrondi ;
/// - `-1h`, `+30m` : une duree avant ou apres l'instant present ;
/// - `@d`, `@h`, `@w`, `@mon`, `@y` : le debut de la periode en cours ;
/// - `@d+1h`, `@d-30m` : le debut de la periode, decale.
///
/// Les durees s'ecrivent `30s`, `5m`, `1h`, `2d`, `1w`.
pub fn parse_borne_temporelle(text: &str, maintenant: i64) -> Option<i64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let maintenant = maintenant / 1000 * 1000;
    if t.eq_ignore_ascii_case("now") {
        return Some(maintenant);
    }
    // « now-<duree> » eventuellement suivi d'un arrondi.
    if let Some(reste) = t.strip_prefix("now-").or_else(|| t.strip_prefix("now-")) {
        let (duree, arrondi) = separer_arrondi(reste);
        let base = maintenant - duree?;
        return Some(match arrondi {
            Some(a) => caler(a, base)?,
            None => base,
        });
    }
    if let Some(reste) = t.strip_prefix("now+") {
        let (duree, arrondi) = separer_arrondi(reste);
        let base = maintenant + duree?;
        return Some(match arrondi {
            Some(a) => caler(a, base)?,
            None => base,
        });
    }
    // Une periode arrondie, eventuellement decalee.
    if let Some(reste) = t.strip_prefix('@') {
        let (periode, decalage) = match reste.find(['+', '-']) {
            Some(position) => {
                let signe = if reste.as_bytes()[position] == b'+' {
                    1
                } else {
                    -1
                };
                (
                    &reste[..position],
                    Some((signe, duree(&reste[position + 1..])?)),
                )
            }
            None => (reste, None),
        };
        let base = caler(periode, maintenant)?;
        return Some(match decalage {
            Some((signe, duree)) => base + signe * duree,
            None => base,
        });
    }
    // Une duree avant ou apres l'instant present.
    if let Some(reste) = t.strip_prefix('-') {
        if reste.chars().all(|c| c.is_ascii_digit()) {
            // Un epoch negatif : la valeur est absolue.
            return Some(-epoch_en_millisecondes(reste)?);
        }
        return Some(maintenant - duree(reste)?);
    }
    if let Some(reste) = t.strip_prefix('+') {
        if reste.chars().all(|c| c.is_ascii_digit()) {
            return epoch_en_millisecondes(reste);
        }
        return Some(maintenant + duree(reste)?);
    }
    None
}

/// Convertit un epoch (secondes ou millisecondes) en millisecondes.
fn epoch_en_millisecondes(texte: &str) -> Option<i64> {
    let v: i64 = texte.trim().parse().ok()?;
    Some(if v.abs() > 100_000_000_000 {
        v
    } else {
        v * 1000
    })
}

/// Analyse une borne temporelle, absolue ou relative.
///
/// Les formats absolus (epoch, RFC 3339, ISO 8601, Apache) sont essayes
/// d'abord ; les formats relatifs de Splunk (« now », « -1h », « @d »)
/// ensuite.
pub fn parse_borne(text: &str) -> Option<i64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    parse_timestamp(t).or_else(|| parse_borne_temporelle(t, now_millis()))
}

/// Separe une duree d'un arrondi : « 1h@h » donne (1h, Some("h")).
fn separer_arrondi(reste: &str) -> (Option<i64>, Option<&str>) {
    match reste.find('@') {
        Some(position) => {
            let duree = duree(&reste[..position]);
            (duree, Some(&reste[position + 1..]))
        }
        None => (duree(reste), None),
    }
}

/// Duree en millisecondes : « 30s », « 5m », « 1h », « 2d », « 1w ».
fn duree(texte: &str) -> Option<i64> {
    let t = texte.trim();
    let (nombre, unite) = match t.find(|c: char| c.is_ascii_alphabetic()) {
        Some(position) => (&t[..position], &t[position..]),
        None => (t, ""),
    };
    let valeur: i64 = nombre.trim().parse().ok()?;
    let facteur = match unite {
        "" | "s" | "sec" | "secs" | "second" | "seconds" => 1_000,
        "m" | "min" | "mins" | "minute" | "minutes" => 60_000,
        "h" | "hour" | "hours" => 3_600_000,
        "d" | "day" | "days" => 86_400_000,
        "w" | "week" | "weeks" => 604_800_000,
        _ => return None,
    };
    Some(valeur * facteur)
}

/// Arrondit un instant sur le debut de la periode demandee.
///
/// Les periodes sont `s` (seconde), `m` (minute), `h` (heure), `d`
/// (jour), `w` (semaine, dimanche), `mon` (mois) et `y` (annee).
fn caler(periode: &str, instant: i64) -> Option<i64> {
    let periode = periode.trim();
    let dt = DateTime::from_timestamp_millis(instant)?;
    match periode {
        // Les periodes fixes sont des multiples de l'epoque : on tronque.
        "s" | "sec" => Some(instant - instant.rem_euclid(1_000)),
        "m" | "min" => Some(instant - instant.rem_euclid(60_000)),
        "h" | "hour" => Some(instant - instant.rem_euclid(3_600_000)),
        "d" | "day" => Some(instant - instant.rem_euclid(86_400_000)),
        "w" | "week" => {
            // La semaine commence le dimanche.
            let jour = instant - instant.rem_euclid(86_400_000);
            let jour = DateTime::from_timestamp_millis(jour)?;
            Some(
                jour.timestamp_millis() - jour.weekday().num_days_from_sunday() as i64 * 86_400_000,
            )
        }
        "mon" | "month" => {
            let date =
                NaiveDate::parse_from_str(&dt.format("%Y-%m-01").to_string(), "%Y-%m-%d").ok()?;
            Some(
                Utc.from_utc_datetime(&date.and_hms_opt(0, 0, 0)?)
                    .timestamp_millis(),
            )
        }
        "y" | "year" => {
            let date =
                NaiveDate::parse_from_str(&dt.format("%Y-01-01").to_string(), "%Y-%m-%d").ok()?;
            Some(
                Utc.from_utc_datetime(&date.and_hms_opt(0, 0, 0)?)
                    .timestamp_millis(),
            )
        }
        _ => None,
    }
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

    // Horodatage ISO au milieu de la ligne.
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if i + 10 > bytes.len() {
            break;
        }
        if bytes[i..i + 4].iter().all(|b| b.is_ascii_digit()) && bytes[i + 4] == b'-' {
            let rest = &line[i..];
            let end = rest
                .find(|c: char| {
                    !(c.is_ascii_digit()
                        || c == '-'
                        || c == ':'
                        || c == '.'
                        || c == 'T'
                        || c == 'Z'
                        || c == '+')
                })
                .unwrap_or(rest.len());
            let candidate = &rest[..end];
            if candidate.len() >= 10 {
                if let Some(ts) = parse_timestamp(candidate) {
                    return Some(ts);
                }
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
    fn epoch_avec_fraction_de_seconde() {
        assert_eq!(parse_borne("1700000000.250"), Some(1_700_000_000_250));
    }

    #[test]
    fn parses_iso_and_epoch() {
        assert!(parse_timestamp("2026-12-27T07:41:33Z").is_some());
        assert_eq!(parse_timestamp("1767225600"), Some(1767225600000));
    }

    #[test]
    fn analyse_les_bornes_relatives() {
        // 2026-01-01T00:00:00Z
        let maintenant = 1_767_225_600_000;
        assert_eq!(parse_borne_temporelle("now", maintenant), Some(maintenant));
        assert_eq!(
            parse_borne_temporelle("-1h", maintenant),
            Some(maintenant - 3_600_000)
        );
        assert_eq!(
            parse_borne_temporelle("+30m", maintenant),
            Some(maintenant + 1_800_000)
        );
        // Le debut du jour, de l'heure et de la minute.
        assert_eq!(parse_borne_temporelle("@d", maintenant), Some(maintenant));
        assert_eq!(parse_borne_temporelle("@h", maintenant), Some(maintenant));
        assert_eq!(parse_borne_temporelle("@m", maintenant), Some(maintenant));
        // Une heure en arriere, arrondie sur l'heure.
        assert_eq!(
            parse_borne_temporelle("now-1h@h", maintenant),
            Some(maintenant - 3_600_000)
        );
        // Le debut du jour decale d'une heure.
        assert_eq!(
            parse_borne_temporelle("@d+1h", maintenant),
            Some(maintenant + 3_600_000)
        );
        // Un format inconnu est refuse.
        assert!(parse_borne_temporelle("bientot", maintenant).is_none());
        assert!(parse_borne_temporelle("@bientot", maintenant).is_none());
    }

    #[test]
    fn analyse_une_borne_absolue_ou_relative() {
        // Un epoch en secondes reste en secondes.
        assert_eq!(parse_borne("1466784665"), Some(1_466_784_665_000));
        // Un epoch en millisecondes reste en millisecondes.
        assert_eq!(parse_borne("1466784665000"), Some(1_466_784_665_000));
        // Une date absolue.
        assert_eq!(parse_borne("2016-06-24T16:11:05Z"), Some(1_466_784_665_000));
        // Une borne relative est comprise.
        assert!(parse_borne("-1h").is_some());
        assert!(parse_borne("@d").is_some());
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

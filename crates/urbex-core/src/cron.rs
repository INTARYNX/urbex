//! Expressions cron de `savedsearches.conf` (`cron_schedule`).

use anyhow::{anyhow, bail, Result};
use chrono::{Datelike, TimeZone, Timelike};

/// Expression cron simple : cinq champs
/// « minute heure jour mois jour-semaine ».
///
/// Valeurs acceptées dans un champ : « * », « */n », « a », « a-b »,
/// « a-b/n » et « a,n,m ». Chaque valeur doit rester dans le domaine de son
/// champ (minute 0-59, heure 0-23, jour 1-31, mois 1-12, jour-semaine 0-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    days: Vec<u32>,
    months: Vec<u32>,
    weekdays: Vec<u32>,
}

impl Cron {
    /// Prochaine minute prevue apres cet instant, dans l'annee qui vient.
    pub fn suivante(&self, ts_ms: i64) -> Option<i64> {
        let debut = ts_ms.div_euclid(60_000) + 1;
        (debut..debut + 366 * 1440)
            .map(|m| m * 60_000)
            .find(|ms| self.matches(*ms))
    }

    /// L'horodatage correspond-il à l'expression ?
    ///
    /// La conversion se fait en heure locale (chrono::Local). Les cinq
    /// champs sont combinés en ET : le jour et le jour-semaine doivent
    /// tous deux correspondre.
    pub fn matches(&self, ts_ms: i64) -> bool {
        let Some(dt) = chrono::Local.timestamp_millis_opt(ts_ms).single() else {
            return false;
        };
        self.minutes.contains(&dt.minute())
            && self.hours.contains(&dt.hour())
            && self.days.contains(&dt.day())
            && self.months.contains(&dt.month())
            && self.weekdays.contains(&dt.weekday().num_days_from_sunday())
    }
}

/// Analyse une expression cron en cinq champs.
pub fn parse_cron(expr: &str) -> Result<Cron> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        bail!(
            "expression cron invalide : 5 champs attendus (minute heure jour mois jour-semaine), {} champ(s) reçu(s) dans « {expr} »",
            fields.len()
        );
    }
    let minutes = parse_field(fields[0], 0, 59, "minute")?;
    let hours = parse_field(fields[1], 0, 23, "heure")?;
    let days = parse_field(fields[2], 1, 31, "jour")?;
    let months = parse_field(fields[3], 1, 12, "mois")?;
    let weekdays = parse_field(fields[4], 0, 6, "jour-semaine")?;
    Ok(Cron {
        minutes,
        hours,
        days,
        months,
        weekdays,
    })
}

/// Analyse un champ cron (liste de valeurs) et renvoie les valeurs retenues.
fn parse_field(field: &str, min: u32, max: u32, label: &str) -> Result<Vec<u32>> {
    let mut out: Vec<u32> = Vec::new();
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            bail!("champ « {label} » : valeur vide dans la liste « {field} »");
        }
        let (range_part, step) = match part.split_once('/') {
            Some((range, step_text)) => {
                let step = step_text.trim().parse::<u32>().map_err(|_| {
                    anyhow!(
                        "champ « {label} » : pas « {step_text} » invalide (entier positif attendu)"
                    )
                })?;
                if step == 0 {
                    bail!(
                        "champ « {label} » : pas « {step_text} » invalide (doit être supérieur à zéro)"
                    );
                }
                (range.trim(), step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((low, high)) = range_part.split_once('-') {
            (
                parse_value(low, label, min, max)?,
                parse_value(high, label, min, max)?,
            )
        } else {
            let value = parse_value(range_part, label, min, max)?;
            if part.contains('/') {
                (value, max)
            } else {
                (value, value)
            }
        };
        if start > end {
            bail!("champ « {label} » : intervalle « {part} » inversé");
        }
        let mut value = start;
        while value <= end {
            out.push(value);
            value += step;
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Analyse une valeur numérique de champ cron et vérifie son domaine.
fn parse_value(text: &str, label: &str, min: u32, max: u32) -> Result<u32> {
    let value = text.trim().parse::<u32>().map_err(|_| {
        anyhow!(
            "champ « {label} » : valeur « {text} » invalide (entier attendu entre {min} et {max})"
        )
    })?;
    if value < min || value > max {
        bail!("champ « {label} » : valeur {value} hors du domaine {min}-{max}");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instant(heure: u32, minute: u32) -> i64 {
        chrono::Local
            .with_ymd_and_hms(2026, 12, 27, heure, minute, 0)
            .unwrap()
            .timestamp_millis()
    }

    #[test]
    fn analyse_d_un_cron_valide() {
        let cron = parse_cron("*/5 0-12 1,15 * 1-5").unwrap();
        assert_eq!(cron.minutes, (0..60).step_by(5).collect::<Vec<u32>>());
        assert_eq!(cron.hours, (0..=12).collect::<Vec<u32>>());
        assert_eq!(cron.days, vec![1, 15]);
        assert_eq!(cron.months, (1..=12).collect::<Vec<u32>>());
        assert_eq!(cron.weekdays, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn cron_invalide_nombre_de_champs() {
        let erreur = parse_cron("* * * *").unwrap_err();
        assert!(erreur.to_string().contains("5 champs"));
        assert!(parse_cron("").is_err());
        assert!(parse_cron("* * * * * *").is_err());
    }

    #[test]
    fn cron_invalide_valeurs_hors_domaine() {
        let erreur = parse_cron("60 * * * *").unwrap_err();
        assert!(erreur.to_string().contains("minute"));
        let erreur = parse_cron("* 24 * * *").unwrap_err();
        assert!(erreur.to_string().contains("heure"));
        let erreur = parse_cron("* * 0 * *").unwrap_err();
        assert!(erreur.to_string().contains("jour"));
        let erreur = parse_cron("* * * 13 *").unwrap_err();
        assert!(erreur.to_string().contains("mois"));
        let erreur = parse_cron("* * * * 7").unwrap_err();
        assert!(erreur.to_string().contains("jour-semaine"));
    }

    #[test]
    fn cron_invalide_syntaxe() {
        assert!(parse_cron("abc * * * *").is_err());
        assert!(parse_cron("*/0 * * * *").is_err());
        assert!(parse_cron("10-5 * * * *").is_err());
        assert!(parse_cron("1,,2 * * * *").is_err());
        assert!(parse_cron("1/ * * * *").is_err());
    }

    #[test]
    fn correspondance_cron_horaire() {
        let cron = parse_cron("0 * * * *").unwrap();
        assert!(cron.matches(instant(9, 0)));
        assert!(!cron.matches(instant(9, 30)));
        let quart = parse_cron("*/15 * * * *").unwrap();
        assert!(quart.matches(instant(9, 15)));
        assert!(!quart.matches(instant(9, 16)));
    }
}

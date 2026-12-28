//! Condition d'une alerte : `counttype`, `relation` et `quantity`, sous leur
//! nom d'API.

use crate::objets::Recherche;
use std::collections::HashSet;
use urbex_core::config::duree;
use urbex_core::langage::Resultat;

const TYPES: &[&str] = &[
    "",
    "always",
    "custom",
    "number of events",
    "number of hosts",
    "number of sources",
];

const RELATIONS: &[&str] = &[
    "greater than",
    "less than",
    "equal to",
    "not equal to",
    "drops by",
    "rises by",
    "drops by perc",
    "rises by perc",
];

/// Ce qu'une alerte compare : les resultats, ou leurs `host` ou `source`
/// distincts.
pub fn compter(r: &Recherche, resultat: &Resultat) -> usize {
    let champ = match r.param("alert_type") {
        "number of hosts" => "host",
        "number of sources" => "source",
        _ => return resultat.lignes.len(),
    };
    let valeurs = resultat.lignes.iter().filter_map(|l| l.get(champ));
    let distinctes: HashSet<String> = valeurs.flat_map(|v| v.valeurs()).collect();
    distinctes.len()
}

/// Une planification sans condition : un rapport, pas une alerte.
pub fn toujours(r: &Recherche) -> bool {
    matches!(r.param("alert_type"), "" | "always")
}

pub fn relative(r: &Recherche) -> bool {
    let c = r.param("alert_comparator");
    !toujours(r) && (c.starts_with("drops by") || c.starts_with("rises by"))
}

/// Seuil, et vrai s'il est en pour cent.
fn seuil(r: &Recherche) -> Result<(f64, bool), String> {
    let t = r.param("alert_threshold");
    let (nombre, marque) = match t.strip_suffix('%') {
        Some(n) => (n.trim(), true),
        None => (t, false),
    };
    let relation = r.param("alert_comparator");
    let pour_cent = marque || relation.ends_with(" perc");
    if pour_cent && !relative(r) {
        return Err(format!(
            "alert_threshold '{t}': a percentage needs 'drops by' or 'rises by'."
        ));
    }
    let n = if t.is_empty() { "0" } else { nombre };
    let n: u32 = n
        .parse()
        .map_err(|_| format!("Invalid alert_threshold '{t}'."))?;
    Ok((n.into(), pour_cent))
}

/// `precedent` : le nombre de l'execution d'avant ; sans lui, une variation
/// n'est jamais remplie.
pub fn comparer(r: &Recherche, nombre: usize, precedent: Option<usize>) -> Result<bool, String> {
    let (seuil, pour_cent) = seuil(r)?;
    let n = nombre as f64;
    let relation = r.param("alert_comparator");
    Ok(match relation {
        "" | "greater than" => n > seuil,
        "less than" => n < seuil,
        "equal to" => n == seuil,
        "not equal to" => n != seuil,
        _ if relative(r) => {
            let Some(p) = precedent.map(|p| p as f64) else {
                return Ok(false);
            };
            let ecart = if relation.starts_with("rises") {
                n - p
            } else {
                p - n
            };
            let attendu = if pour_cent { p * seuil / 100.0 } else { seuil };
            ecart > 0.0 && ecart >= attendu
        }
        autre => return Err(format!("Unknown alert_comparator '{autre}'.")),
    })
}

/// La condition en toutes lettres.
pub fn raison(r: &Recherche) -> String {
    let (genre, seuil) = (r.param("alert_type"), r.param("alert_threshold"));
    let relation = match r.param("alert_comparator") {
        "" => "greater than",
        c => c,
    };
    match genre {
        "" | "always" => "The scheduled search ran.".into(),
        "custom" => format!(
            "The custom condition was met: {}",
            r.param("alert_condition")
        ),
        _ => match relation.strip_suffix(" perc").unwrap_or(relation) {
            "drops by" => format!("The {genre} dropped by {seuil}."),
            "rises by" => format!("The {genre} rose by {seuil}."),
            relation => format!("The {genre} was {relation} {seuil}."),
        },
    }
}

/// Refuse une alerte qui ne pourrait jamais etre jugee.
pub fn valider(r: &Recherche) -> Result<(), String> {
    let genre = r.param("alert_type");
    if !TYPES.contains(&genre) {
        return Err(format!(
            "Unknown alert_type '{genre}': use {}.",
            TYPES[1..].join(", ")
        ));
    }
    if genre == "custom" && r.param("alert_condition").is_empty() {
        return Err("alert_type 'custom' needs an alert_condition.".into());
    }
    let relation = r.param("alert_comparator");
    if !relation.is_empty() && !RELATIONS.contains(&relation) {
        return Err(format!(
            "Unknown alert_comparator '{relation}': use {}.",
            RELATIONS.join(", ")
        ));
    }
    if genre.starts_with("number of") {
        seuil(r)?;
    }
    let severite = r.param("alert.severity");
    if !severite.is_empty() && !severite.parse().is_ok_and(|n| (1..=6).contains(&n)) {
        return Err("alert.severity must be between 1 and 6.".into());
    }
    let expire = r.param("alert.expires");
    if !expire.is_empty() && duree(expire).is_none() {
        return Err(format!("Invalid alert.expires '{expire}'."));
    }
    if r.active("alert.suppress") {
        if silence(r).is_none() {
            return Err("alert.suppress needs an alert.suppress.period such as 30m.".into());
        }
        if par_resultat(r) && champs_du_silence(r).is_empty() {
            return Err(
                "alert.suppress.fields is required when alert.digest_mode is false.".into(),
            );
        }
    }
    Ok(())
}

/// Vrai si les actions partent pour chaque resultat.
pub fn par_resultat(r: &Recherche) -> bool {
    let t = r.param("alert.digest_mode");
    !t.is_empty() && !r.active("alert.digest_mode")
}

/// Duree pendant laquelle une alerte partie se tait.
pub fn silence(r: &Recherche) -> Option<i64> {
    if !r.active("alert.suppress") {
        return None;
    }
    duree(r.param("alert.suppress.period")).filter(|d| *d > 0)
}

pub fn champs_du_silence(r: &Recherche) -> Vec<&str> {
    let l = r.param("alert.suppress.fields").split(',').map(str::trim);
    l.filter(|x| !x.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::super::essais::alerte;
    use super::*;
    use urbex_core::langage::{Ligne, Val};

    fn seuil_de(relation: &str, seuil: &str) -> Recherche {
        alerte(&[
            ("alert_type", "number of events"),
            ("alert_comparator", relation),
            ("alert_threshold", seuil),
        ])
    }

    #[test]
    fn la_condition_suit_le_comparateur() {
        for (relation, seuil, nombre, precedent, attendu) in [
            ("greater than", "1", 1, None, false),
            ("greater than", "1", 2, None, true),
            ("", "1", 2, None, true),
            ("less than", "1", 0, None, true),
            ("equal to", "1", 1, None, true),
            ("not equal to", "1", 0, None, true),
            ("rises by", "5", 20, None, false),
            ("rises by", "5", 14, Some(10), false),
            ("rises by", "5", 15, Some(10), true),
            ("rises by", "5", 1, Some(10), false),
            ("drops by", "5", 5, Some(10), true),
            ("drops by", "50%", 6, Some(10), false),
            ("drops by", "50%", 5, Some(10), true),
            ("drops by perc", "50", 5, Some(10), true),
            ("rises by", "10%", 3, Some(0), true),
            ("rises by", "0", 3, Some(3), false),
        ] {
            assert_eq!(
                comparer(&seuil_de(relation, seuil), nombre, precedent),
                Ok(attendu),
                "{relation} {seuil} : {precedent:?} puis {nombre}"
            );
        }
    }

    #[test]
    fn les_hotes_distincts_se_comptent() {
        let ligne = |h: &str| Ligne::from([("host".to_string(), Val::txt(h))]);
        let resultat = Resultat {
            lignes: vec![ligne("a"), ligne("b"), ligne("a"), Ligne::new()],
            ..Default::default()
        };
        let nombre = |t: &str| compter(&alerte(&[("alert_type", t)]), &resultat);
        assert_eq!(nombre("number of hosts"), 2);
        assert_eq!(nombre("number of sources"), 0);
        assert_eq!(nombre("number of events"), 4);
    }

    #[test]
    fn une_alerte_impossible_est_refusee() {
        assert!(valider(&alerte(&[])).is_ok());
        assert!(valider(&seuil_de("drops by", "10%")).is_ok());
        for (r, mot) in [
            (seuil_de("greater than", "10%"), "percentage"),
            (seuil_de("greater than", "x"), "alert_threshold"),
            (seuil_de("over", "1"), "alert_comparator"),
            (alerte(&[("alert_type", "x")]), "alert_type"),
            (alerte(&[("alert_type", "custom")]), "alert_condition"),
            (alerte(&[("alert.severity", "7")]), "severity"),
            (alerte(&[("alert.expires", "7x")]), "expires"),
            (alerte(&[("alert.suppress", "1")]), "period"),
            (
                alerte(&[
                    ("alert.suppress", "1"),
                    ("alert.suppress.period", "5m"),
                    ("alert.digest_mode", "0"),
                ]),
                "fields",
            ),
        ] {
            let e = valider(&r).unwrap_err();
            assert!(e.contains(mot), "{mot} : {e}");
        }
    }
}

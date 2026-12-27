//! Rendu CSV des résultats de recherche.
//!
//! Le CLI et l'API partagent le même format : une ligne d'en-tête porte
//! les colonnes, puis vient une ligne par événement. Les colonnes sont
//! l'union des champs portés par les résultats, après les métadonnées.

use urbex_core::event::Event;

/// Rend des événements au format CSV.
///
/// Les colonnes sont l'union des champs portés par les résultats, après
/// les métadonnées (`_time`, `host`, `sourcetype`, `source`, `index`,
/// `_raw`).
pub fn evenements_csv(evenements: &[&Event]) -> String {
    let mut colonnes: Vec<String> = vec![
        "_time".into(),
        "host".into(),
        "sourcetype".into(),
        "source".into(),
        "index".into(),
        "_raw".into(),
    ];
    for e in evenements {
        for k in e.fields.keys() {
            if !colonnes.contains(k) {
                colonnes.push(k.clone());
            }
        }
    }
    let mut out = String::new();
    let entete: Vec<String> = colonnes.iter().map(|c| echappe(c)).collect();
    out.push_str(&entete.join(","));
    out.push('\n');
    for e in evenements {
        let valeurs: Vec<String> = colonnes
            .iter()
            .map(|c| match c.as_str() {
                "_time" => e.time.to_string(),
                "host" => e.host.clone(),
                "sourcetype" => e.sourcetype.clone(),
                "source" => e.source.clone(),
                "index" => e.index.clone(),
                "_raw" => e.raw.clone(),
                autre => e.field_text(autre).unwrap_or_default(),
            })
            .map(|v| echappe(&v))
            .collect();
        out.push_str(&valeurs.join(","));
        out.push('\n');
    }
    out
}

/// Échappe une valeur CSV : les guillemets sont doublés, les séparateurs
/// sont protégés par des guillemets.
pub fn echappe(valeur: &str) -> String {
    if valeur.contains(',') || valeur.contains('"') || valeur.contains('\n') {
        format!("\"{}\"", valeur.replace('"', "\"\""))
    } else {
        valeur.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use urbex_core::event::FieldValue;

    fn evenement() -> Event {
        let mut champs = BTreeMap::new();
        champs.insert("uri".to_string(), FieldValue::Str("/a,b".to_string()));
        Event {
            time: 1_700_000_000_000,
            index: "main".into(),
            host: "web01".into(),
            source: "access.log".into(),
            sourcetype: "access".into(),
            raw: "ligne brute".into(),
            fields: champs,
        }
    }

    #[test]
    fn rend_un_en_tete_et_les_evenements() {
        let e = evenement();
        let rendu = evenements_csv(&[&e]);
        let lignes: Vec<&str> = rendu.lines().collect();
        assert_eq!(lignes.len(), 2);
        assert!(lignes[0].starts_with("_time,host,sourcetype,source,index,_raw"));
        assert!(lignes[0].ends_with(",uri"));
        // La virgule du champ est protegee.
        assert!(lignes[1].ends_with("\"/a,b\""));
    }

    #[test]
    fn echappe_les_valeurs() {
        assert_eq!(echappe("simple"), "simple");
        assert_eq!(echappe("a,b"), "\"a,b\"");
        assert_eq!(echappe("a\"b"), "\"a\"\"b\"");
    }
}

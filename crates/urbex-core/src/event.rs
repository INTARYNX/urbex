use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Valeur de champ typée, alignée sur la sémantique de champ de Splunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldValue {
    Str(String),
    Num(f64),
    Bool(bool),
    /// Champ multi-valeur : liste ordonnée de valeurs.
    Multi(Vec<FieldValue>),
    /// Valeur absente (champ non renseigné, expression sans résultat).
    Null,
}

impl FieldValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            FieldValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            FieldValue::Num(n) => Some(*n),
            FieldValue::Str(s) => s.parse::<f64>().ok(),
            FieldValue::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            FieldValue::Multi(_) | FieldValue::Null => None,
        }
    }

    /// Valeurs d'un champ multi-valeur.
    ///
    /// Une valeur simple est vue comme une liste d'un élément, Null comme
    /// une liste vide.
    pub fn as_list(&self) -> Vec<FieldValue> {
        match self {
            FieldValue::Multi(valeurs) => valeurs.clone(),
            FieldValue::Null => Vec::new(),
            autre => vec![autre.clone()],
        }
    }

    /// Vrai si le champ porte plusieurs valeurs.
    pub fn is_multi(&self) -> bool {
        matches!(self, FieldValue::Multi(_))
    }

    /// Rendu textuel canonique, utilisé pour les comparaisons et l'affichage.
    ///
    /// Un champ multi-valeur est rendu avec un séparateur de ligne, comme
    /// l'affichage Splunk.
    pub fn to_text(&self) -> String {
        match self {
            FieldValue::Str(s) => s.clone(),
            FieldValue::Num(n) => {
                if n.fract() == 0.0 && n.is_finite() {
                    format!("{}", *n as i64)
                } else {
                    format!("{n}")
                }
            }
            FieldValue::Bool(b) => b.to_string(),
            FieldValue::Multi(valeurs) => valeurs
                .iter()
                .map(|v| v.to_text())
                .collect::<Vec<_>>()
                .join("\n"),
            FieldValue::Null => String::new(),
        }
    }

    /// Convertit une valeur JSON en valeur de champ (tableaux -> Multi).
    pub fn from_json(value: &serde_json::Value) -> FieldValue {
        use serde_json::Value;
        match value {
            Value::String(s) => FieldValue::Str(s.clone()),
            Value::Number(n) => FieldValue::Num(n.as_f64().unwrap_or(0.0)),
            Value::Bool(b) => FieldValue::Bool(*b),
            Value::Array(items) => {
                FieldValue::Multi(items.iter().map(FieldValue::from_json).collect())
            }
            Value::Null | Value::Object(_) => FieldValue::Null,
        }
    }

    /// Convertit la valeur en JSON (une liste devient un tableau).
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value;
        match self {
            FieldValue::Str(s) => Value::String(s.clone()),
            FieldValue::Num(n) => serde_json::Number::from_f64(*n)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            FieldValue::Bool(b) => Value::Bool(*b),
            FieldValue::Multi(valeurs) => {
                Value::Array(valeurs.iter().map(FieldValue::to_json).collect())
            }
            FieldValue::Null => Value::Null,
        }
    }
}

/// Un événement indexé : les métadonnées Splunk plus les champs extraits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Horodatage en millisecondes depuis l'époque Unix.
    pub time: i64,
    pub index: String,
    pub host: String,
    pub source: String,
    pub sourcetype: String,
    /// Événement brut tel qu'il a été reçu.
    pub raw: String,
    /// Champs extraits (index-time et search-time confondus à la lecture).
    pub fields: BTreeMap<String, FieldValue>,
}

impl Event {
    /// Résout un nom de champ : métadonnées d'abord, champs extraits ensuite.
    ///
    /// La valeur est renvoyée par copie : les métadonnées sont calculées, on
    /// ne peut donc pas|prêter une référence à un temporaire.
    pub fn field(&self, name: &str) -> Option<FieldValue> {
        match name {
            "_time" => return Some(FieldValue::Num(self.time as f64)),
            "_raw" => return Some(FieldValue::Str(self.raw.clone())),
            "index" => return Some(FieldValue::Str(self.index.clone())),
            "host" => return Some(FieldValue::Str(self.host.clone())),
            "source" => return Some(FieldValue::Str(self.source.clone())),
            "sourcetype" => return Some(FieldValue::Str(self.sourcetype.clone())),
            _ => {}
        }
        self.fields.get(name).cloned()
    }

    pub fn field_text(&self, name: &str) -> Option<String> {
        self.field(name).map(|v| v.to_text())
    }

    pub fn field_num(&self, name: &str) -> Option<f64> {
        self.field(name).and_then(|v| v.as_f64())
    }

    /// Copie l'événement en CHANGEANT ses champs extraits (commande eval).
    pub fn with_fields(&self, new_fields: BTreeMap<String, FieldValue>) -> Event {
        let mut e = self.clone();
        e.fields = new_fields;
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_resolved_before_extracted_fields() {
        let mut fields = BTreeMap::new();
        fields.insert("host".to_string(), FieldValue::Str("extrait".to_string()));
        let e = Event {
            time: 42,
            index: "main".into(),
            host: "web01".into(),
            source: "src".into(),
            sourcetype: "st".into(),
            raw: "brut".into(),
            fields,
        };
        assert_eq!(
            e.field("host").map(|v| v.to_text()),
            Some("web01".to_string())
        );
        assert_eq!(e.field("autre"), None);
        assert_eq!(
            e.field("_time").map(|v| v.to_text()),
            Some("42".to_string())
        );
    }

    #[test]
    fn une_liste_fait_un_aller_retour_serde() {
        let v = FieldValue::Multi(vec![
            FieldValue::Str("a".to_string()),
            FieldValue::Str("b".to_string()),
        ]);
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(json, r#"["a","b"]"#);
        let relu: FieldValue = serde_json::from_str(&json).unwrap();
        assert_eq!(relu, v);
        // Une chaine simple ne devient pas une liste.
        let simple: FieldValue = serde_json::from_str(r#""a""#).unwrap();
        assert_eq!(simple, FieldValue::Str("a".to_string()));
    }

    #[test]
    fn le_texte_d_une_liste_est_separe_par_des_lignes() {
        let v = FieldValue::Multi(vec![FieldValue::Str("a".into()), FieldValue::Num(2.0)]);
        assert_eq!(v.to_text(), "a\n2");
        assert!(v.is_multi());
        assert_eq!(v.as_f64(), None);
        assert_eq!(v.as_list().len(), 2);
        assert_eq!(FieldValue::Null.as_list().len(), 0);
        assert_eq!(FieldValue::Str("seul".into()).as_list().len(), 1);
    }

    #[test]
    fn from_json_convertit_les_tableaux() {
        let v: serde_json::Value = serde_json::from_str(r#"["x", 2, ["y"]]"#).unwrap();
        let fv = FieldValue::from_json(&v);
        assert_eq!(
            fv,
            FieldValue::Multi(vec![
                FieldValue::Str("x".into()),
                FieldValue::Num(2.0),
                FieldValue::Multi(vec![FieldValue::Str("y".into())]),
            ])
        );
    }
}

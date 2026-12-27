use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Valeur de champ typée, alignée sur la sémantique de champ de Splunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldValue {
    Str(String),
    Num(f64),
    Bool(bool),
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
            FieldValue::Null => None,
        }
    }

    /// Rendu textuel canonique, utilisé pour les comparaisons et l'affichage.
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
            FieldValue::Null => String::new(),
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
}

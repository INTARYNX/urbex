use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Typed field value, aligned with Splunk's field semantics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldValue {
    Str(String),
    Num(f64),
    Bool(bool),
    /// Multivalued field: ordered list of values.
    Multi(Vec<FieldValue>),
    /// Missing value (field not set, expression without result).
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

    /// Values of a multivalued field.
    ///
    /// A single value is seen as a list of one element, Null as an empty list.
    pub fn as_list(&self) -> Vec<FieldValue> {
        match self {
            FieldValue::Multi(valeurs) => valeurs.clone(),
            FieldValue::Null => Vec::new(),
            autre => vec![autre.clone()],
        }
    }

    /// True if the field carries several values.
    pub fn is_multi(&self) -> bool {
        matches!(self, FieldValue::Multi(_))
    }

    /// Canonical text rendering, used for comparisons and display.
    ///
    /// A multivalued field is rendered with a line separator, like Splunk's display.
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

    /// Converts a JSON value into a field value (arrays -> Multi).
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

    /// Converts the value into JSON (a list becomes an array).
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

/// An indexed event: Splunk's metadata plus the extracted fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Timestamp in milliseconds since the Unix epoch.
    pub time: i64,
    pub index: String,
    pub host: String,
    pub source: String,
    pub sourcetype: String,
    /// Raw event as it was received.
    pub raw: String,
    /// Extracted fields (index-time and search-time mixed at reading).
    pub fields: BTreeMap<String, FieldValue>,
}

impl Event {
    /// Resolves a field name: metadata first, extracted fields next.
    ///
    /// The value is returned as a copy: metadata is computed, so a reference to a
    /// temporary cannot be lent.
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
        // A single string does not become a list.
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

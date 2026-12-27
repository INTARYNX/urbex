//! Data models, tags et statistiques temporelles.
//!
//! Un data model decrit un jeu de donnees logiques : une recherche de base,
//! des champs renommes et typees, des tags. Un tag est une etiquette posee
//! sur les evenements qui portent certains champs, comme chez Splunk.

use crate::config::ConfFile;
use crate::event::Event;
use std::collections::BTreeMap;

/// Type logique d'un champ de data model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    /// Le type n'est pas impose.
    Auto,
    Str,
    Num,
    Time,
    Ip,
    Bool,
}

impl FieldType {
    /// Lit le type depuis sa representation textuelle.
    pub fn parse(text: &str) -> FieldType {
        match text.trim().to_ascii_lowercase().as_str() {
            "string" | "str" => FieldType::Str,
            "number" | "num" | "integer" | "int" => FieldType::Num,
            "time" | "timestamp" => FieldType::Time,
            "ip" | "ipv4" => FieldType::Ip,
            "bool" | "boolean" => FieldType::Bool,
            _ => FieldType::Auto,
        }
    }

    /// Representation textuelle du type.
    pub fn as_str(&self) -> &'static str {
        match self {
            FieldType::Auto => "auto",
            FieldType::Str => "string",
            FieldType::Num => "number",
            FieldType::Time => "time",
            FieldType::Ip => "ip",
            FieldType::Bool => "boolean",
        }
    }
}

/// Un champ d'un data model : nom canonique, champ source, type.
#[derive(Debug, Clone)]
pub struct DataModelField {
    /// Nom canonique du champ dans le modele.
    pub name: String,
    /// Champ de l'evenement qui alimente le champ canonique.
    pub source: String,
    pub field_type: FieldType,
    /// Tags associes au champ.
    pub tags: Vec<String>,
}

/// Un data model : une recherche de base et ses champs.
#[derive(Debug, Clone)]
pub struct DataModel {
    pub name: String,
    /// Requete SPL qui produit les evenements du modele.
    pub search: String,
    pub description: String,
    pub fields: Vec<DataModelField>,
    /// Tags du modele lui-meme.
    pub tags: Vec<String>,
}

impl DataModel {
    /// Champ canonique correspondant a un nom de champ source.
    pub fn field_for_source(&self, source: &str) -> Option<&DataModelField> {
        self.fields.iter().find(|f| f.source == source)
    }
}

/// L'ensemble des data models declares.
#[derive(Debug, Clone, Default)]
pub struct DataModelRegistry {
    models: BTreeMap<String, DataModel>,
}

impl DataModelRegistry {
    /// Construit le registre depuis `datamodels.conf`.
    ///
    /// Format :
    /// ```text
    /// [Web]
    /// search = search index=main sourcetype=access_combined
    /// description = acces web
    /// tags = web,http
    ///
    /// [Web.fields]
    /// status = status
    /// status.type = number
    /// ```
    pub fn from_conf(conf: &ConfFile) -> DataModelRegistry {
        let mut registry = DataModelRegistry::default();
        // Les champs sont lus dans une seconde passe : la stanza
        // [Model.fields] peut venir apres [Model].
        let mut raw_fields: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for (stanza, kv) in &conf.stanzas {
            if let Some(model) = stanza.strip_suffix(".fields") {
                let entries = raw_fields.entry(model.to_string()).or_default();
                for (k, v) in kv {
                    entries.push((k.clone(), v.clone()));
                }
            }
        }
        for (stanza, kv) in &conf.stanzas {
            if stanza.contains('.') || stanza == "default" {
                continue;
            }
            let mut fields = Vec::new();
            for (key, value) in &raw_fields.get(stanza).cloned().unwrap_or_default() {
                // « nom.type = ... » est un attribut du champ « nom ».
                if let Some((field, attr)) = key.rsplit_once('.') {
                    if attr != "type" && attr != "tag" && attr != "tags" {
                        continue;
                    }
                    if let Some(existing) = fields
                        .iter_mut()
                        .find(|f: &&mut DataModelField| f.name == field)
                    {
                        match attr {
                            "type" => existing.field_type = FieldType::parse(value),
                            "tag" => existing.tags.push(value.clone()),
                            _ => {
                                for t in value.split(',') {
                                    let t = t.trim();
                                    if !t.is_empty() {
                                        existing.tags.push(t.to_string());
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                fields.push(DataModelField {
                    name: key.clone(),
                    source: value.trim().to_string(),
                    field_type: FieldType::Auto,
                    tags: Vec::new(),
                });
            }
            let model = DataModel {
                name: stanza.clone(),
                search: kv
                    .get("search")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                description: kv
                    .get("description")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                fields,
                tags: split_list(kv.get("tags")),
            };
            registry.models.insert(model.name.clone(), model);
        }
        registry
    }

    /// Ajoute ou remplace un data model.
    pub fn insert(&mut self, model: DataModel) {
        self.models.insert(model.name.clone(), model);
    }

    /// Data model par son nom.
    pub fn get(&self, name: &str) -> Option<&DataModel> {
        self.models.get(name)
    }

    /// Noms des data models declares.
    pub fn names(&self) -> Vec<String> {
        self.models.keys().cloned().collect()
    }

    /// Nombre de data models.
    pub fn len(&self) -> usize {
        self.models.len()
    }

    /// Le registre est-il vide ?
    pub fn is_empty(&self) -> bool {
        self.models.is_empty()
    }
}

/// Les tags, avec les champs qui les declenchent.
#[derive(Debug, Clone, Default)]
pub struct TagStore {
    /// Tags de type evenement : champs qui les declenchent.
    pub eventtype: BTreeMap<String, Vec<String>>,
    /// Tags de type sourcetype.
    pub sourcetype: BTreeMap<String, Vec<String>>,
}

impl TagStore {
    /// Construit le magasin depuis `tags.conf`.
    ///
    /// Format :
    /// ```text
    /// [eventtype]
    /// web_access = source,uri
    ///
    /// [sourcetype]
    /// web = access_combined
    /// ```
    pub fn from_conf(conf: &ConfFile) -> TagStore {
        let mut store = TagStore::default();
        for (stanza, kv) in &conf.stanzas {
            let target = match stanza.as_str() {
                "eventtype" => &mut store.eventtype,
                "sourcetype" => &mut store.sourcetype,
                _ => continue,
            };
            for (tag, fields) in kv {
                target.insert(tag.trim().to_string(), split_list(Some(fields)));
            }
        }
        store
    }

    /// Tags qu'un evenement porte : un tag est pose des qu'un des champs
    /// qui le declenchent est present.
    pub fn tags_for(&self, event: &Event) -> Vec<String> {
        let mut out = Vec::new();
        for (tag, fields) in &self.eventtype {
            if fields.iter().any(|f| {
                event
                    .field(f)
                    .is_some_and(|v| !matches!(v, crate::event::FieldValue::Null))
            }) {
                out.push(tag.clone());
            }
        }
        for (tag, values) in &self.sourcetype {
            if values
                .iter()
                .any(|v| event.sourcetype.eq_ignore_ascii_case(v.trim()))
            {
                out.push(tag.clone());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Nombre de tags declares.
    pub fn len(&self) -> usize {
        self.eventtype.len() + self.sourcetype.len()
    }

    /// Aucun tag declare ?
    pub fn is_empty(&self) -> bool {
        self.eventtype.is_empty() && self.sourcetype.is_empty()
    }
}

/// Decoupe une liste separee par des virgules.
fn split_list(value: Option<&String>) -> Vec<String> {
    value
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Une duree, comme `span=1h` : une taille de seau de temps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSpan {
    /// Duree en millisecondes.
    pub millis: i64,
}

impl TimeSpan {
    /// Analyse une duree : `30s`, `5m`, `1h`, `2d`.
    pub fn parse(text: &str) -> Option<TimeSpan> {
        let text = text.trim();
        let (number, unit) = split_number_unit(text)?;
        let factor = match unit {
            "s" | "sec" | "secs" | "second" | "seconds" => 1_000,
            "m" | "min" | "mins" | "minute" | "minutes" => 60_000,
            "h" | "hour" | "hours" => 3_600_000,
            "d" | "day" | "days" => 86_400_000,
            "w" | "week" | "weeks" => 604_800_000,
            _ => return None,
        };
        if number <= 0 {
            return None;
        }
        Some(TimeSpan {
            millis: number * factor,
        })
    }

    /// Debut du seau de temps qui contient un instant.
    pub fn bucket(&self, time_ms: i64) -> i64 {
        if self.millis <= 0 {
            return time_ms;
        }
        time_ms.div_euclid(self.millis) * self.millis
    }
}

/// Pas « rond » pour decouper une etendue en `bins` seaux au plus, comme le
/// fait Splunk quand `timechart` ne recoit pas de `span`.
pub fn pas_automatique(etendue_ms: i64, bins: usize) -> String {
    const PAS: [(&str, i64); 14] = [
        ("1s", 1_000),
        ("5s", 5_000),
        ("10s", 10_000),
        ("30s", 30_000),
        ("1m", 60_000),
        ("5m", 300_000),
        ("10m", 600_000),
        ("30m", 1_800_000),
        ("1h", 3_600_000),
        ("2h", 7_200_000),
        ("1d", 86_400_000),
        ("2d", 172_800_000),
        ("1w", 604_800_000),
        ("4w", 2_419_200_000),
    ];
    let bins = bins.max(1) as i64;
    PAS.iter()
        .find(|(_, millis)| etendue_ms / millis < bins)
        .map_or("52w", |(texte, _)| *texte)
        .to_string()
}

/// Separe un nombre et son unite : `1h` donne (1, "h").
fn split_number_unit(text: &str) -> Option<(i64, &str)> {
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let unit = &text[digits.len()..];
    let number = digits.parse::<i64>().ok()?;
    Some((number, unit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::FieldValue;
    use std::collections::BTreeMap;

    fn conf(text: &str) -> ConfFile {
        crate::config::parse_conf(text)
    }

    fn event(sourcetype: &str, fields: &[(&str, &str)]) -> Event {
        let mut map = BTreeMap::new();
        for (k, v) in fields {
            map.insert(k.to_string(), FieldValue::Str(v.to_string()));
        }
        Event {
            time: 1_000,
            index: "main".into(),
            host: "h1".into(),
            source: "s".into(),
            sourcetype: sourcetype.into(),
            raw: "brut".into(),
            fields: map,
        }
    }

    #[test]
    fn lit_un_data_model_et_ses_champs() {
        let c = conf("[Web]\nsearch = search index=main\ndescription = web\ntags = web,http\n\n[Web.fields]\nstatus = code\nstatus.type = number\nuri = path\n");
        let reg = DataModelRegistry::from_conf(&c);
        assert_eq!(reg.len(), 1);
        let model = reg.get("Web").unwrap();
        assert_eq!(model.search, "search index=main");
        assert_eq!(model.description, "web");
        assert_eq!(model.tags, vec!["web".to_string(), "http".to_string()]);
        assert_eq!(model.fields.len(), 2);
        let status = model.field_for_source("code").unwrap();
        assert_eq!(status.name, "status");
        assert_eq!(status.field_type, FieldType::Num);
        assert!(model.field_for_source("path").is_some());
    }

    #[test]
    fn un_champ_sans_type_est_auto() {
        let c = conf("[M]\nsearch = x\n\n[M.fields]\na = b\n");
        let reg = DataModelRegistry::from_conf(&c);
        assert_eq!(reg.get("M").unwrap().fields[0].field_type, FieldType::Auto);
    }

    #[test]
    fn pose_les_tags_sur_les_evenements() {
        let c =
            conf("[eventtype]\nweb_access = source,uri\n\n[sourcetype]\nweb = access_combined\n");
        let store = TagStore::from_conf(&c);
        let e = event("access_combined", &[("uri", "/index.html")]);
        let tags = store.tags_for(&e);
        assert!(tags.contains(&"web_access".to_string()));
        assert!(tags.contains(&"web".to_string()));
    }

    #[test]
    fn un_evenement_sans_le_champ_ne_recoit_pas_le_tag() {
        let c = conf("[eventtype]\nweb_access = uri\n");
        let store = TagStore::from_conf(&c);
        let e = event("autre", &[("status", "200")]);
        assert!(store.tags_for(&e).is_empty());
    }

    #[test]
    fn analyse_les_durees() {
        assert_eq!(TimeSpan::parse("1h").unwrap().millis, 3_600_000);
        assert_eq!(TimeSpan::parse("5m").unwrap().millis, 300_000);
        assert_eq!(TimeSpan::parse("30s").unwrap().millis, 30_000);
        assert_eq!(TimeSpan::parse("2d").unwrap().millis, 172_800_000);
        assert!(TimeSpan::parse("abc").is_none());
        assert!(TimeSpan::parse("0h").is_none());
        assert!(TimeSpan::parse("10x").is_none());
    }

    #[test]
    fn range_les_evenements_par_seau() {
        let span = TimeSpan::parse("1h").unwrap();
        assert_eq!(span.bucket(0), 0);
        assert_eq!(span.bucket(3_599_999), 0);
        assert_eq!(span.bucket(3_600_000), 3_600_000);
    }
}

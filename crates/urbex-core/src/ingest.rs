//! Pipeline d'ingestion : une file bornee entre chaque etape.
//!
//! Splunk traite chaque evenement dans une serie fixe de pipelines relies par
//! des files (parsing, merging, typing, indexing). Le pipeline le plus lent
//! impose son rythme a l'ensemble : c'est le mecanisme de contre-pression qui
//! evite la perte de donnees quand la charge d'indexation depasse l'ingestion.
//!
//! Ce module reproduit cette architecture : chaque etape est une tache Tokio,
//! chaque file est un canal borne.

use crate::event::{Event, FieldValue};
use crate::time;
use anyhow::Result;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Metadonnees d'un evenement, renseignees a l'entree.
#[derive(Debug, Clone, Default)]
pub struct EventMeta {
    pub index: String,
    pub host: String,
    pub source: String,
    pub sourcetype: String,
}

/// Ligne brute capturee par une source d'entree.
#[derive(Debug, Clone)]
pub struct RawLine {
    pub text: String,
    pub meta: EventMeta,
}

/// Regles d'extraction appliquees a l'index-time.
#[derive(Debug, Clone, Default)]
pub struct ExtractionRules {
    /// Extraction cle/valeur a partir de separateurs (DELIMS de props.conf).
    pub kv_delims: Option<Vec<char>>,
    /// Regex d'extraction index-time : (nom, regex, groupe).
    pub extract: Vec<(String, String, usize)>,
    /// Champ contenant l'horodatage, s'il est connu.
    pub time_field: Option<String>,
}

/// Destination des evenements indexes.
pub trait EventSink: Send + Sync + 'static {
    /// Ecrit un lot d'evenements ; l'erreur arrete le pipeline.
    fn write(&self, events: &[Event]) -> Result<()>;

    /// Vidage final (commit de l'index).
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// Destination de test : conserve les evenements en memoire.
#[derive(Default)]
pub struct MemorySink {
    pub events: std::sync::Mutex<Vec<Event>>,
}

impl EventSink for MemorySink {
    fn write(&self, events: &[Event]) -> Result<()> {
        let mut guard = self.events.lock().unwrap();
        guard.extend_from_slice(events);
        Ok(())
    }
}

/// Configuration du pipeline.
#[derive(Debug, Clone)]
pub struct IngestConfig {
    pub queue_capacity: usize,
    pub max_line_bytes: usize,
    /// Une ligne commencant par un espace est une continuation de la precedente.
    pub merge_continuations: bool,
    /// Delai maximal d'attente pour detecter une continuation (millisecondes).
    /// Au-dela, l'evenement en attente est emis : un flux sans fin ne doit
    /// pas immobiliser le dernier evenement recu.
    pub merge_wait_ms: u64,
    pub rules: ExtractionRules,
    pub default_index: String,
    pub default_host: String,
    pub default_sourcetype: String,
}

impl Default for IngestConfig {
    fn default() -> Self {
        IngestConfig {
            queue_capacity: 1024,
            max_line_bytes: 10_000,
            merge_continuations: true,
            merge_wait_ms: 50,
            rules: ExtractionRules::default(),
            default_index: "main".to_string(),
            default_host: "localhost".to_string(),
            default_sourcetype: "unknown".to_string(),
        }
    }
}

/// Pipeline d'ingestion : submit applique la contre-pression.
pub struct IngestPipeline {
    input_tx: mpsc::Sender<RawLine>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl IngestPipeline {
    /// Demarre les quatre etapes du pipeline.
    pub fn start(sink: Arc<dyn EventSink>, cfg: IngestConfig) -> Self {
        let (tx_input, mut rx_input) = mpsc::channel::<RawLine>(cfg.queue_capacity);
        let (tx_parse, mut rx_parse) = mpsc::channel::<RawLine>(cfg.queue_capacity);
        let (tx_merge, mut rx_merge) = mpsc::channel::<RawLine>(cfg.queue_capacity);
        let (tx_type, mut rx_type) = mpsc::channel::<RawLine>(cfg.queue_capacity);

        let cfg2 = cfg.clone();
        let h1 = tokio::spawn(async move {
            while let Some(raw) = rx_input.recv().await {
                for line in raw.text.split('\n') {
                    if line.is_empty() {
                        continue;
                    }
                    let meta = raw.meta.clone();
                    if tx_parse.send(RawLine { text: line.to_string(), meta }).await.is_err() {
                        return;
                    }
                }
            }
        });

        let cfg3 = cfg.clone();
        let h2 = tokio::spawn(async move {
            while let Some(raw) = rx_parse.recv().await {
                let mut text = raw.text;
                if text.len() > cfg3.max_line_bytes {
                    text.truncate(cfg3.max_line_bytes);
                }
                if tx_merge.send(RawLine { text, meta: raw.meta }).await.is_err() {
                    return;
                }
            }
        });

        let cfg4 = cfg.clone();
        let merge_wait = std::time::Duration::from_millis(cfg4.merge_wait_ms);
        let h3 = tokio::spawn(async move {
            let mut pending: Option<RawLine> = None;
            loop {
                // Pour savoir si la ligne suivante est une continuation, il
                // faut la lire. Mais un flux permanent ne s'arrete jamais :
                // on borne donc l'attente, sinon le dernier evenement resterait
                // bloque dans le tampon.
                let (next, closed) = if pending.is_some() {
                    tokio::select! {
                        got = rx_merge.recv() => (got, false),
                        _ = tokio::time::sleep(merge_wait) => (None, false),
                    }
                } else {
                    match rx_merge.recv().await {
                        Some(r) => (Some(r), false),
                        None => (None, true),
                    }
                };

                if closed {
                    if let Some(prev) = pending.take() {
                        let _ = tx_type.send(prev).await;
                    }
                    return;
                }

                match next {
                    Some(raw) => {
                        let is_continuation = cfg4.merge_continuations
                            && raw.text.starts_with(' ')
                            && pending.is_some();
                        match pending.take() {
                            Some(mut prev) if is_continuation => {
                                prev.text.push('\n');
                                prev.text.push_str(&raw.text);
                                pending = Some(prev);
                            }
                            Some(prev) => {
                                if tx_type.send(prev).await.is_err() {
                                    return;
                                }
                                pending = Some(raw);
                            }
                            None => pending = Some(raw),
                        }
                    }
                    None => {
                        // Delai de fusion depasse : l'evenement en attente part.
                        if let Some(prev) = pending.take() {
                            if tx_type.send(prev).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });

        let h4 = tokio::spawn(async move {
            while let Some(raw) = rx_type.recv().await {
                let event = build_event(&raw, &cfg4);
                if let Err(e) = sink.write(&[event]) {
                    tracing::error!("echec d'indexation : {e:#}");
                    return;
                }
            }
            if let Err(e) = sink.flush() {
                tracing::error!("echec du commit final : {e:#}");
            }
        });

        let _ = cfg2;
        IngestPipeline {
            input_tx: tx_input,
            handles: vec![h1, h2, h3, h4],
        }
    }

    /// Soumet une ligne ; la future attend que la file ait de la place.
    pub async fn submit(&self, raw: RawLine) -> Result<()> {
        self.input_tx
            .send(raw)
            .await
            .map_err(|e| anyhow::anyhow!("pipeline d'ingestion arrete : {e}"))
    }

    /// Attend la fin du pipeline (fin des entrees).
    pub async fn drain(self) {
        drop(self.input_tx);
        for h in self.handles {
            let _ = h.await;
        }
    }
}

/// Construit un evenement : horodatage, metadonnees, champs index-time.
fn build_event(raw: &RawLine, cfg: &IngestConfig) -> Event {
    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();

    if let Some(delims) = &cfg.rules.kv_delims {
        for (k, v) in crate::segment::parse_kv(&raw.text, delims) {
            fields.insert(k, FieldValue::Str(v));
        }
    }
    for (name, pattern, group) in &cfg.rules.extract {
        if let Ok(re) = regex::Regex::new(pattern) {
            if let Some(caps) = re.captures(&raw.text) {
                if let Some(m) = caps.get(*group) {
                    fields.insert(name.clone(), FieldValue::Str(m.as_str().to_string()));
                }
            }
        }
    }

    let time = cfg
        .rules
        .time_field
        .as_ref()
        .and_then(|f| fields.get(f).and_then(|v| v.as_f64()))
        .map(|v| v as i64)
        .or_else(|| time::extract_timestamp(&raw.text))
        .unwrap_or_else(time::now_millis);

    Event {
        time,
        index: if raw.meta.index.is_empty() {
            cfg.default_index.clone()
        } else {
            raw.meta.index.clone()
        },
        host: if raw.meta.host.is_empty() {
            cfg.default_host.clone()
        } else {
            raw.meta.host.clone()
        },
        source: raw.meta.source.clone(),
        sourcetype: if raw.meta.sourcetype.is_empty() {
            cfg.default_sourcetype.clone()
        } else {
            raw.meta.sourcetype.clone()
        },
        raw: raw.text.clone(),
        fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> EventMeta {
        EventMeta {
            index: "main".into(),
            host: "web01".into(),
            source: "access".into(),
            sourcetype: "access_combined".into(),
        }
    }

    #[tokio::test]
    async fn pipeline_indexes_events() {
        let sink = Arc::new(MemorySink::default());
        let pipe = IngestPipeline::start(sink.clone(), IngestConfig::default());
        for i in 0..3 {
            pipe.submit(RawLine { text: format!("event {i}"), meta: meta() })
                .await
                .unwrap();
        }
        pipe.drain().await;
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].host, "web01");
        assert_eq!(events[0].index, "main");
        assert_eq!(events[0].raw, "event 0");
    }

    #[tokio::test]
    async fn merges_continuation_lines() {
        let sink = Arc::new(MemorySink::default());
        let pipe = IngestPipeline::start(sink.clone(), IngestConfig::default());
        pipe.submit(RawLine { text: "ligne 1".into(), meta: meta() }).await.unwrap();
        pipe.submit(RawLine { text: "  suite".into(), meta: meta() }).await.unwrap();
        pipe.drain().await;
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].raw, "ligne 1\n  suite");
    }

    #[tokio::test]
    async fn extracts_kv_fields() {
        let sink = Arc::new(MemorySink::default());
        let cfg = IngestConfig {
            rules: ExtractionRules {
                kv_delims: Some(vec![' ', ';']),
                ..Default::default()
            },
            ..Default::default()
        };
        let pipe = IngestPipeline::start(sink.clone(), cfg);
        pipe.submit(RawLine { text: "status=200; level=error".into(), meta: meta() })
            .await
            .unwrap();
        pipe.drain().await;
        let events = sink.events.lock().unwrap();
        assert_eq!(
            events[0].fields.get("status").map(|v| v.to_text()),
            Some("200".to_string())
        );
        assert_eq!(
            events[0].fields.get("level").map(|v| v.to_text()),
            Some("error".to_string())
        );
    }

    #[tokio::test]
    async fn pipeline_ecrit_dans_un_index_reel() {
        use crate::index::{BucketConfig, IndexStore};
        use crate::spl::Backend;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-index")
            .join("pipeline-index");
        let _ = std::fs::remove_dir_all(&dir);
        let store = std::sync::Arc::new(IndexStore::open(&dir, BucketConfig::default()).unwrap());
        let pipe = IngestPipeline::start(store.clone() as Arc<dyn EventSink>, IngestConfig::default());
        pipe.submit(RawLine { text: "hello world".into(), meta: meta() })
            .await
            .unwrap();
        pipe.drain().await;
        assert_eq!(store.bucket_summary("main").len(), 1, "le bucket doit exister");
        let req = crate::spl::SearchRequest {
            indexes: vec!["main".into()],
            limit: 10,
            ..Default::default()
        };
        let events = store.search(&req).unwrap();
        assert_eq!(events.len(), 1, "evenement interrogeable");
        assert_eq!(events[0].raw, "hello world");
    }

    #[tokio::test]
    async fn backpressure_blocks_when_sink_is_slow() {
        struct SlowSink;
        impl EventSink for SlowSink {
            fn write(&self, _events: &[Event]) -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(20));
                Ok(())
            }
        }
        let cfg = IngestConfig { queue_capacity: 2, ..Default::default() };
        let pipe = IngestPipeline::start(Arc::new(SlowSink), cfg);
        let start = std::time::Instant::now();
        for i in 0..40 {
            pipe.submit(RawLine { text: format!("e{i}"), meta: meta() }).await.unwrap();
        }
        assert!(
            start.elapsed().as_millis() >= 20,
            "la contre-pression doit ralentir l'emetteur"
        );
    }
}


use crate::config::ConfFile;

impl ExtractionRules {
    /// Deduit les regles d'extraction index-time d'un props.conf.
    ///
    /// Stanza cherchee : [sourcetype::<sourcetype>]. Regles reconnues :
    /// KV_MODE (avec FIELD_DELIMITERS) et EXTRACT-<n> (groupes nommes).
    pub fn from_props(conf: &ConfFile, sourcetype: &str) -> ExtractionRules {
        let mut rules = ExtractionRules::default();
        let prefix = format!("sourcetype::{sourcetype}");
        for (name, kv) in conf.stanzas_with_prefix(&prefix) {
            for (key, value) in kv {
                if key == "KV_MODE" {
                    let delims = conf
                        .get(name, "FIELD_DELIMITERS")
                        .map(parse_field_delimiters)
                        .unwrap_or_else(|| vec![' ', '=', ';', ',']);
                    rules.kv_delims = Some(delims);
                }
                if key.starts_with("EXTRACT-") {
                    if let Ok(re) = regex::Regex::new(value) {
                        if let Some((group, named)) = re
                            .capture_names()
                            .enumerate()
                            .find(|(_, n)| n.is_some())
                        {
                            rules
                                .extract
                                .push((named.unwrap().to_string(), value.to_string(), group));
                        }
                    }
                }
            }
        }
        rules
    }
}

/// Analyse FIELD_DELIMITERS : liste separee par des virgules.
fn parse_field_delimiters(spec: &str) -> Vec<char> {
    spec.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            let mut chars = s.chars();
            let first = chars.next()?;
            if first == '\\' {
                chars.next()
            } else {
                Some(first)
            }
        })
        .collect()
}

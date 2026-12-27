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
        let (tx_input, rx_input) = mpsc::channel(cfg.queue_capacity);
        let (tx_parse, rx_parse) = mpsc::channel(cfg.queue_capacity);
        let (tx_merge, rx_merge) = mpsc::channel(cfg.queue_capacity);
        let (tx_type, rx_type) = mpsc::channel(cfg.queue_capacity);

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
        let h3 = tokio::spawn(async move {
            let mut pending: Option<RawLine> = None;
            while let Some(raw) = rx_merge.recv().await {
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
            if let Some(prev) = pending {
                let _ = tx_type.send(prev).await;
            }
        });

        let h4 = tokio::spawn(async move {
            while let Some(raw) = rx_type.recv().await {
                let event = build_event(&raw, &cfg4);
                if sink.write(&[event]).is_err() {
                    return;
                }
            }
            let _ = sink.flush();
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
        raw: raw.text,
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

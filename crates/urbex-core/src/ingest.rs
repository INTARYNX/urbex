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
    /// Champs deja connus, indexes tels quels (collecte HEC).
    ///
    /// Ils sont ajoutes aux champs extraits, sans passer par les regles
    /// d'extraction : l'expediteur les a deja nommes.
    pub fields: BTreeMap<String, FieldValue>,
}

impl RawLine {
    /// Une ligne sans champ pre-connu.
    pub fn new(text: impl Into<String>, meta: EventMeta) -> RawLine {
        RawLine {
            text: text.into(),
            meta,
            fields: BTreeMap::new(),
        }
    }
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
    /// Ecrit un lot d'evenements. Le pipeline reessaie les erreurs de
    /// fichiers et ecarte, en le journalisant, un evenement invalide.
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
    /// Regles propres a un sourcetype (stanzas [sourcetype::...] de props.conf).
    pub rules_by_sourcetype: BTreeMap<String, ExtractionRules>,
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
            rules_by_sourcetype: BTreeMap::new(),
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
                    if tx_parse
                        .send(RawLine {
                            text: line.to_string(),
                            meta,
                            fields: raw.fields.clone(),
                        })
                        .await
                        .is_err()
                    {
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
                    // String::truncate panique si l'indice tombe au milieu
                    // d'un caractere multioctet : on recule jusqu'a la
                    // derniere frontiere de caractere valide.
                    let mut fin = cfg3.max_line_bytes;
                    while fin > 0 && !text.is_char_boundary(fin) {
                        fin -= 1;
                    }
                    text.truncate(fin);
                }
                if tx_merge
                    .send(RawLine {
                        text,
                        meta: raw.meta,
                        fields: raw.fields,
                    })
                    .await
                    .is_err()
                {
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
                let event = [build_event(&raw, &cfg4)];
                let mut attente = std::time::Duration::from_millis(200);
                let debut = std::time::Instant::now();
                // Une panne du disque suspend l'ingestion : les files se
                // remplissent et la collecte attend, sans rien perdre. Une
                // erreur propre a l'evenement ne bloque pas les suivants.
                while let Err(e) = sink.write(&event) {
                    if !est_passagere(&e) || debut.elapsed() > ABANDON {
                        tracing::error!(
                            index = %event[0].index,
                            "evenement perdu, indexation impossible : {e:#}"
                        );
                        break;
                    }
                    tracing::warn!("indexation en echec, nouvel essai : {e:#}");
                    tokio::time::sleep(attente).await;
                    attente = (attente * 2).min(std::time::Duration::from_secs(10));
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

/// Duree au bout de laquelle un evenement impossible a ecrire est abandonne.
const ABANDON: std::time::Duration = std::time::Duration::from_secs(300);

/// Une erreur du systeme de fichiers ou du moteur d'index peut se resorber ;
/// un evenement ou un nom d'index invalide, non.
fn est_passagere(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.is::<std::io::Error>() || c.is::<tantivy::TantivyError>())
}

/// Construit un evenement : horodatage, metadonnees, champs index-time.
fn build_event(raw: &RawLine, cfg: &IngestConfig) -> Event {
    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();

    // Les regles d'extraction dependent du sourcetype de l'evenement.
    let sourcetype = if raw.meta.sourcetype.is_empty() {
        cfg.default_sourcetype.clone()
    } else {
        raw.meta.sourcetype.clone()
    };
    let rules = cfg
        .rules_by_sourcetype
        .get(&sourcetype)
        .unwrap_or(&cfg.rules);
    tracing::debug!(
        sourcetype = %sourcetype,
        extract = rules.extract.len(),
        "regles d'extraction appliquees"
    );

    // Les champs fournis a la collecte sont indexes tels quels : ils
    // priment sur les regles d'extraction.
    for (k, v) in &raw.fields {
        fields.insert(k.clone(), v.clone());
    }
    if let Some(delims) = &rules.kv_delims {
        for (k, v) in crate::segment::parse_kv(&raw.text, delims) {
            fields.insert(k, FieldValue::Str(v));
        }
    }
    extraire_json(&raw.text, &mut fields);
    for (name, pattern, group) in &rules.extract {
        if let Ok(re) = regex::Regex::new(pattern) {
            if let Some(caps) = re.captures(&raw.text) {
                if let Some(m) = caps.get(*group) {
                    // Un champ deja fourni n'est pas ecrase par l'extraction.
                    fields
                        .entry(name.clone())
                        .or_insert_with(|| FieldValue::Str(m.as_str().to_string()));
                }
            }
        }
    }

    // Horodatage : un champ _time explicite (collecte HEC) prime, puis le
    // champ designe par les regles du sourcetype, puis l'extraction depuis
    // le texte. _time est une metadonnee : il ne reste pas dans les champs.
    let mut explicite = fields
        .remove("_time")
        .and_then(|v| v.as_f64())
        .map(|v| v as i64);
    if explicite.is_none() {
        explicite = rules
            .time_field
            .as_deref()
            .and_then(|f| fields.get(f).and_then(|v| v.as_f64()))
            .map(|v| v as i64);
    }
    let time = explicite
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

/// Un evenement qui est un objet JSON livre ses champs, comme avec le
/// KV_MODE=auto de Splunk. Les objets imbriques donnent des noms pointes.
fn extraire_json(texte: &str, fields: &mut BTreeMap<String, FieldValue>) {
    fn ajouter(
        prefixe: &str,
        valeur: &serde_json::Value,
        fields: &mut BTreeMap<String, FieldValue>,
    ) {
        match valeur {
            serde_json::Value::Object(map) => {
                for (cle, v) in map {
                    let nom = if prefixe.is_empty() {
                        cle.clone()
                    } else {
                        format!("{prefixe}.{cle}")
                    };
                    ajouter(&nom, v, fields);
                }
            }
            serde_json::Value::Null => {}
            // Un champ fourni a la collecte n'est pas ecrase.
            autre => {
                fields
                    .entry(prefixe.to_string())
                    .or_insert_with(|| FieldValue::from_json(autre));
            }
        }
    }
    let texte = texte.trim();
    if !texte.starts_with('{') {
        return;
    }
    if let Ok(valeur @ serde_json::Value::Object(_)) = serde_json::from_str(texte) {
        ajouter("", &valeur, fields);
    }
}

use crate::config::ConfFile;

impl ExtractionRules {
    /// Deduit les regles d'extraction index-time d'un props.conf.
    ///
    /// La stanza [default] s'applique a tous les sourcetypes, la stanza
    /// [sourcetype::<st>] la complete. Regles reconnues : KV_MODE (avec
    /// FIELD_DELIMITERS) et EXTRACT-<n> (groupes nommes ou positions).
    pub fn from_props(conf: &ConfFile, sourcetype: &str) -> ExtractionRules {
        let mut rules = ExtractionRules::default();
        rules.apply_stanza(conf, "default");
        if !sourcetype.is_empty() {
            let prefix = format!("sourcetype::{sourcetype}");
            for (name, _) in conf.stanzas_with_prefix(&prefix) {
                rules.apply_stanza(conf, name);
            }
        }
        rules
    }

    /// Applique une stanza de props.conf aux regles.
    fn apply_stanza(&mut self, conf: &ConfFile, stanza: &str) {
        let Some(kv) = conf.stanzas.get(stanza) else {
            return;
        };
        for (key, value) in kv {
            if key == "KV_MODE" {
                match value.trim().to_ascii_lowercase().as_str() {
                    "none" => self.kv_delims = None,
                    "delimited" | "auto" => {
                        self.kv_delims = Some(
                            conf.get(stanza, "FIELD_DELIMITERS")
                                .map(parse_field_delimiters)
                                .unwrap_or_else(|| vec![' ', '=', ';', ',']),
                        );
                    }
                    _ => {}
                }
            }
            if key.starts_with("EXTRACT-") {
                if let Ok(re) = regex::Regex::new(value) {
                    for (group, named) in re.capture_names().enumerate() {
                        if group == 0 {
                            continue;
                        }
                        // Groupe nomme si possible, sinon position (convention
                        // de Splunk : field1, field2, ...).
                        let name = named
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| format!("field{group}"));
                        self.extract.push((name, value.to_string(), group));
                    }
                }
            }
        }
    }
}

/// Analyse FIELD_DELIMITERS : un caractere par separateur, separes par des
/// espaces ou des virgules (convention Splunk). Un separateur peut etre
/// echappe : \\t, \\n, \\r.
fn parse_field_delimiters(spec: &str) -> Vec<char> {
    let mut out = Vec::new();
    for part in spec.split_whitespace() {
        let mut chars = part.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(match escaped {
                        't' => '\t',
                        'n' => '\n',
                        'r' => '\r',
                        's' => ' ',
                        c => c,
                    });
                }
            } else {
                out.push(c);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Destination dont les premieres ecritures echouent.
    #[derive(Default)]
    struct Capricieux {
        essais: std::sync::atomic::AtomicUsize,
        recus: std::sync::Mutex<Vec<String>>,
    }

    impl EventSink for Capricieux {
        fn write(&self, events: &[Event]) -> Result<()> {
            if events[0].raw == "invalide" {
                anyhow::bail!("evenement refuse");
            }
            if self
                .essais
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                < 2
            {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            self.recus.lock().unwrap().push(events[0].raw.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn une_erreur_d_ecriture_n_arrete_pas_le_pipeline() {
        let sink = Arc::new(Capricieux::default());
        let pipeline = IngestPipeline::start(sink.clone(), IngestConfig::default());
        for texte in ["un", "invalide", "deux"] {
            let raw = RawLine::new(texte, EventMeta::default());
            pipeline.submit(raw).await.unwrap();
        }
        pipeline.drain().await;
        assert_eq!(*sink.recus.lock().unwrap(), ["un", "deux"]);
    }

    #[test]
    fn les_champs_fournis_sont_indexes_tels_quels() {
        let cfg = IngestConfig::default();
        let mut champs = BTreeMap::new();
        champs.insert(
            "uri".to_string(),
            FieldValue::Str("/index.html".to_string()),
        );
        champs.insert("status".to_string(), FieldValue::Num(200.0));
        let raw = RawLine {
            text: "GET /index.html".to_string(),
            meta: EventMeta::default(),
            fields: champs,
        };
        let ev = build_event(&raw, &cfg);
        assert_eq!(ev.field_text("uri").as_deref(), Some("/index.html"));
        assert_eq!(ev.field_num("status"), Some(200.0));
    }

    #[test]
    fn le_champ_time_fourni_devient_l_horodatage() {
        let cfg = IngestConfig::default();
        let mut champs = BTreeMap::new();
        champs.insert("_time".to_string(), FieldValue::Num(1_700_000_000_000.0));
        let raw = RawLine {
            text: "ligne sans date".to_string(),
            meta: EventMeta::default(),
            fields: champs,
        };
        let ev = build_event(&raw, &cfg);
        assert_eq!(ev.time, 1_700_000_000_000);
        assert!(
            !ev.fields.contains_key("_time"),
            "_time est une metadonnee, pas un champ extrait"
        );
    }

    #[tokio::test]
    async fn une_ligne_multioctet_trop_longue_est_tronquee_sans_panique() {
        let sink = Arc::new(MemorySink::default());
        let cfg = IngestConfig {
            max_line_bytes: 5,
            ..Default::default()
        };
        let pipe = IngestPipeline::start(sink.clone(), cfg);
        // 4 x « e accent aigu » = 8 octets ; l'indice 5 coupe un caractere.
        pipe.submit(RawLine {
            text: "éééé".to_string(),
            meta: meta(),
            fields: BTreeMap::new(),
        })
        .await
        .unwrap();
        pipe.drain().await;
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].raw, "éé");
    }

    #[test]
    fn un_champ_fourni_prime_sur_l_extraction() {
        let conf = crate::config::parse_conf(
            "[sourcetype::test]\nEXTRACT-status = status=(?<status>\\d+)\n",
        );
        let rules = ExtractionRules::from_props(&conf, "test");
        let cfg = IngestConfig {
            rules_by_sourcetype: BTreeMap::from([("test".to_string(), rules)]),
            ..Default::default()
        };
        let mut champs = BTreeMap::new();
        champs.insert("status".to_string(), FieldValue::Num(500.0));
        let raw = RawLine {
            text: "status=200".to_string(),
            meta: EventMeta {
                sourcetype: "test".into(),
                ..Default::default()
            },
            fields: champs,
        };
        let ev = build_event(&raw, &cfg);
        assert_eq!(ev.field_num("status"), Some(500.0));
    }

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
            pipe.submit(RawLine {
                text: format!("event {i}"),
                meta: meta(),
                fields: BTreeMap::new(),
            })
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
        pipe.submit(RawLine {
            text: "ligne 1".into(),
            meta: meta(),
            fields: BTreeMap::new(),
        })
        .await
        .unwrap();
        pipe.submit(RawLine {
            text: "  suite".into(),
            meta: meta(),
            fields: BTreeMap::new(),
        })
        .await
        .unwrap();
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
        pipe.submit(RawLine {
            text: "status=200; level=error".into(),
            meta: meta(),
            fields: BTreeMap::new(),
        })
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
        use crate::backend::Backend;
        use crate::index::{BucketConfig, IndexStore};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-index")
            .join("pipeline-index");
        let _ = std::fs::remove_dir_all(&dir);
        let store = std::sync::Arc::new(IndexStore::open(&dir, BucketConfig::default()).unwrap());
        let pipe =
            IngestPipeline::start(store.clone() as Arc<dyn EventSink>, IngestConfig::default());
        pipe.submit(RawLine {
            text: "hello world".into(),
            meta: meta(),
            fields: BTreeMap::new(),
        })
        .await
        .unwrap();
        pipe.drain().await;
        assert_eq!(
            store.bucket_summary("main").len(),
            1,
            "le bucket doit exister"
        );
        let req = crate::backend::SearchRequest {
            indexes: vec!["main".into()],
            limit: 10,
            ..Default::default()
        };
        let events = store.search(&req).unwrap();
        assert_eq!(events.len(), 1, "evenement interrogeable");
        assert_eq!(events[0].raw, "hello world");
    }

    #[test]
    fn props_conf_extrait_les_champs_du_sourcetype() {
        let etc = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc");
        let tree = crate::config::ConfTree::load_etc(&etc).expect("configuration d'exemple");
        let props = tree.merged("props.conf");
        let rules = ExtractionRules::from_props(&props, "access_combined");
        assert_eq!(rules.extract.len(), 6, "six groupes captures");

        let cfg = IngestConfig {
            rules_by_sourcetype: BTreeMap::from([("access_combined".to_string(), rules)]),
            ..Default::default()
        };
        let raw = RawLine {
            text: "127.0.0.1 - - [24/Jun/2016:18:11:03 +0200] \"GET /index.html HTTP/1.1\" 200 1234 \"-\" \"curl/7.0\"".to_string(),
            meta: EventMeta {
                sourcetype: "access_combined".into(),
                ..Default::default()
            },
            fields: BTreeMap::new(),
        };
        let ev = build_event(&raw, &cfg);
        assert_eq!(ev.field_text("client_ip").as_deref(), Some("127.0.0.1"));
        assert_eq!(ev.field_text("method").as_deref(), Some("GET"));
        assert_eq!(ev.field_text("uri").as_deref(), Some("/index.html"));
        assert_eq!(ev.field_text("status").as_deref(), Some("200"));
        assert_eq!(ev.field_text("bytes").as_deref(), Some("1234"));
    }

    #[test]
    fn analyse_les_separateurs_de_champs() {
        // Un caractere par separateur ; les espaces separent les separateurs.
        assert_eq!(parse_field_delimiters(", ; ="), vec![',', ';', '=']);
        assert_eq!(parse_field_delimiters(";"), vec![';']);
        // Echappement des caracteres speciaux.
        let bs = char::from(92u8);
        assert_eq!(parse_field_delimiters(&format!("{bs}t")), vec!['\t']);
        assert_eq!(parse_field_delimiters(&format!("{bs}s")), vec![' ']);
    }

    #[tokio::test]
    async fn le_pipeline_applique_les_regles_du_sourcetype() {
        let etc = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc");
        let tree = crate::config::ConfTree::load_etc(&etc).expect("configuration d'exemple");
        let props = tree.merged("props.conf");
        let rules = ExtractionRules::from_props(&props, "access_combined");
        let cfg = IngestConfig {
            rules_by_sourcetype: BTreeMap::from([("access_combined".to_string(), rules)]),
            ..Default::default()
        };
        let sink = Arc::new(MemorySink::default());
        let pipe = IngestPipeline::start(sink.clone(), cfg);
        pipe.submit(RawLine {
            text: "127.0.0.1 - - [24/Jun/2016:18:11:03 +0200] \"GET /index.html HTTP/1.1\" 200 1234 \"-\" \"curl/7.0\"".into(),
            meta: EventMeta {
                sourcetype: "access_combined".into(),
                ..Default::default()
            },
            fields: BTreeMap::new(),
        })
        .await
        .unwrap();
        pipe.drain().await;
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].fields.get("client_ip").map(|v| v.to_text()),
            Some("127.0.0.1".to_string()),
            "le pipeline doit appliquer les regles du sourcetype"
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
        let cfg = IngestConfig {
            queue_capacity: 2,
            ..Default::default()
        };
        let pipe = IngestPipeline::start(Arc::new(SlowSink), cfg);
        let start = std::time::Instant::now();
        for i in 0..40 {
            pipe.submit(RawLine {
                text: format!("e{i}"),
                meta: meta(),
                fields: BTreeMap::new(),
            })
            .await
            .unwrap();
        }
        assert!(
            start.elapsed().as_millis() >= 20,
            "la contre-pression doit ralentir l'emetteur"
        );
    }
}

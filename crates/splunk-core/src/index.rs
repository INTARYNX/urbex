//! Couche d'index : un index Tantivy par bucket, cycle de vie a la Splunk.
//!
//! Splunk range les donnees dans des buckets (repertoires) qui vieillissent :
//! hot (ecriture), warm (roule depuis hot, encore interrogeable), cold
//! (deplace sur un stockage plus lent), frozen (supprime ou archive) puis
//! thawed (restaure depuis une archive). Chaque bucket contient son journal et
//! ses fichiers d'index.
//!
//! On reproduit cette organisation : un index Tantivy par bucket, donc un
//! index par repertoire, ce qui permet de router, comprimer ou deplacer les
//! buckets independamment l'un de l'autre.

use crate::event::{Event, FieldValue};
use crate::ingest::EventSink;
use crate::segment;
use crate::spl::{Backend, SearchRequest};
use anyhow::{Context, Result};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tantivy::collector::TopDocs;
use tantivy::query::{AllQuery, BooleanQuery, Occur, Query, TermQuery};
use tantivy::schema::{
    Field, IndexRecordOption, NumericOptions, Schema, TextFieldIndexing, TextOptions,
};
use tantivy::{doc, Index, IndexWriter, TantivyDocument, Term};

pub const F_TIME: &str = "_time";
pub const F_HOST: &str = "host";
pub const F_SOURCE: &str = "source";
pub const F_SOURCETYPE: &str = "sourcetype";
pub const F_ALL: &str = "_all";
pub const F_RAW: &str = "_raw";
pub const F_FIELDS: &str = "_fields";

/// Schema de l'index : metadonnees indexees exactement, texte plein pretokenise,
/// evenement brut et champs extraits stockes.
fn build_schema() -> Schema {
    let mut sb = Schema::builder();
    sb.add_i64_field(F_TIME, NumericOptions::default().set_stored().set_fast());
    for name in [F_HOST, F_SOURCE, F_SOURCETYPE] {
        sb.add_text_field(
            name,
            TextOptions::default().set_stored().set_indexing_options(
                TextFieldIndexing::default()
                    .set_tokenizer("raw")
                    .set_index_option(IndexRecordOption::Basic),
            ),
        );
    }
    // Le texte pretokenise par nos soins (segmentation Splunk) : chaque token
    // devient un terme de l'index inverse.
    sb.add_text_field(F_ALL, TextOptions::default());
    sb.add_text_field(F_RAW, TextOptions::default().set_stored());
    sb.add_text_field(F_FIELDS, TextOptions::default().set_stored());
    sb.build()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketKind {
    Hot,
    Warm,
    Cold,
    Thawed,
}

impl BucketKind {
    fn dir_name(self) -> &'static str {
        match self {
            BucketKind::Hot => "db",
            BucketKind::Warm => "db",
            BucketKind::Cold => "colddb",
            BucketKind::Thawed => "thaweddb",
        }
    }
}

/// Un bucket : un repertoire contenant un index Tantivy complet.
pub struct Bucket {
    pub id: String,
    pub kind: BucketKind,
    pub path: PathBuf,
    pub start_ms: i64,
    pub end_ms: i64,
    pub docs: u64,
    index: Index,
    writer: Option<IndexWriter>,
}

impl Bucket {
    fn open(path: &Path, kind: BucketKind, id: String, start_ms: i64, end_ms: i64, schema: &Schema) -> Result<Bucket> {
        let index = if path.join("meta.json").exists() {
            Index::open_in_dir(path).with_context(|| format!("ouverture de l'index {}", path.display()))?
        } else {
            Index::create_in_dir(path, schema.clone())
                .with_context(|| format!("creation de l'index {}", path.display()))?
        };
        Ok(Bucket {
            id,
            kind,
            path: path.to_path_buf(),
            start_ms,
            end_ms,
            docs: 0,
            index,
            writer: None,
        })
    }

    fn writer_mut(&mut self, mem_budget: u64) -> Result<&mut IndexWriter> {
        if self.writer.is_none() {
            self.writer = Some(self.index.writer_with_num_threads(1, mem_budget)?);
        }
        Ok(self.writer.as_mut().unwrap())
    }
}

/// Regles de gestion des buckets.
#[derive(Debug, Clone)]
pub struct BucketConfig {
    /// Seuil de rotation d'un bucket hot (nombre d'evenements).
    pub max_bucket_docs: u64,
    /// Seuil de rotation d'un bucket hot (octets).
    pub max_bucket_bytes: u64,
    /// Memoire allouee au writer tantivy.
    pub mem_budget_bytes: u64,
    /// Retention warm (secondes) avant bascule en cold.
    pub warm_retention_secs: i64,
    /// Retention cold (secondes) avant suppression (freeze).
    pub cold_retention_secs: i64,
}

impl Default for BucketConfig {
    fn default() -> Self {
        BucketConfig {
            max_bucket_docs: 50_000,
            max_bucket_bytes: 256 * 1024 * 1024,
            mem_budget_bytes: 50 * 1024 * 1024,
            warm_retention_secs: 7 * 24 * 3600,
            cold_retention_secs: 90 * 24 * 3600,
        }
    }
}

/// Magasin d'index : plusieurs index Splunk, chacun avec ses buckets.
pub struct IndexStore {
    root: PathBuf,
    config: BucketConfig,
    schema: Schema,
    state: Mutex<HashMap<String, Vec<Bucket>>>,
}

impl IndexStore {
    /// Ouvre (ou cree) la racine des index et relit l'etat sur disque.
    pub fn open(root: impl AsRef<Path>, config: BucketConfig) -> Result<IndexStore> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        let schema = build_schema();
        let store = IndexStore {
            root,
            config,
            schema,
            state: Mutex::new(HashMap::new()),
        };
        store.reload()?;
        Ok(store)
    }

    /// Relit l'arborescence et reconstruit la liste des buckets.
    pub fn reload(&self) -> Result<()> {
        let mut state: HashMap<String, Vec<Bucket>> = HashMap::new();
        let entries = match std::fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(_) => return Ok(()),
        };
        for entry in entries {
            let index_dir = entry?.path();
            if !index_dir.is_dir() {
                continue;
            }
            let name = index_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let mut buckets = Vec::new();
            for (kind, sub) in [
                (BucketKind::Hot, "db"),
                (BucketKind::Warm, "db"),
                (BucketKind::Cold, "colddb"),
                (BucketKind::Thawed, "thaweddb"),
            ] {
                let dir = index_dir.join(sub);
                if !dir.is_dir() {
                    continue;
                }
                let mut children: Vec<_> = std::fs::read_dir(&dir)?.filter_map(|e| e.ok()).collect();
                children.sort_by_key(|e| e.file_name());
                for child in children {
                    let path = child.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let fname = child.file_name().to_string_lossy().to_string();
                    let (id, start_ms, end_ms, kind) = if fname.starts_with("hot_v1_") {
                        (fname.clone(), i64::MIN, i64::MAX, BucketKind::Hot)
                    } else {
                        let parts: Vec<&str> = fname.split('_').collect();
                        let start = parts.first().and_then(|s| s.parse::<i64>().ok()).unwrap_or(i64::MIN);
                        let end = parts.get(1).and_then(|s| s.parse::<i64>().ok()).unwrap_or(i64::MAX);
                        let kind = match kind {
                            BucketKind::Cold => BucketKind::Cold,
                            BucketKind::Thawed => BucketKind::Thawed,
                            _ => BucketKind::Warm,
                        };
                        (fname.clone(), start, end, kind)
                    };
                    let bucket = Bucket::open(&path, kind, id, start_ms, end_ms, &self.schema)?;
                    buckets.push(bucket);
                }
            }
            if !buckets.is_empty() {
                state.insert(name, buckets);
            }
        }
        *self.state.lock().unwrap() = state;
        Ok(())
    }

    /// Noms des index presents sur disque.
    pub fn index_names(&self) -> Vec<String> {
        let state = self.state.lock().unwrap();
        let mut names: Vec<String> = state.keys().cloned().collect();
        names.sort();
        names
    }

    /// Crée un bucket hot pour un index et renvoie son chemin.
    fn ensure_hot(&self, name: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let buckets = state.entry(name.to_string()).or_default();
        if buckets.iter().any(|b| b.kind == BucketKind::Hot) {
            return Ok(());
        }
        let dir = self.root.join(name).join("db");
        std::fs::create_dir_all(&dir)?;
        let id = format!("hot_v1_{}", buckets.len() + 1);
        let path = dir.join(&id);
        let bucket = Bucket::open(&path, BucketKind::Hot, id, i64::MIN, i64::MAX, &self.schema)?;
        buckets.push(bucket);
        Ok(())
    }

    /// Ecrit un evenement dans le bucket hot de l'index ; fait rouler le
    /// bucket si les seuils sont atteints.
    pub fn write_event(&self, name: &str, event: &Event) -> Result<()> {
        self.ensure_hot(name)?;
        let mut state = self.state.lock().unwrap();
        let buckets = state.get_mut(name).unwrap();
        let idx = buckets
            .iter()
            .position(|b| b.kind == BucketKind::Hot)
            .ok_or_else(|| anyhow::anyhow!("bucket hot absent"))?;
        {
            let bucket = &mut buckets[idx];
            let writer = bucket.writer_mut(self.config.mem_budget_bytes)?;
            let doc = build_document(&self.schema, event)?;
            writer.add_document(doc)?;
            bucket.docs += 1;
            let should_roll = bucket.docs >= self.config.max_bucket_docs;
            let writer = bucket.writer.take();
            if should_roll {
                if let Some(w) = writer {
                    w.commit()?;
                }
                drop(state);
                self.roll(name)?;
            }
        }
        Ok(())
    }

    /// Fait rouler le bucket hot : il devient warm, un nouveau hot est cree.
    pub fn roll(&self, name: &str) -> Result<()> {
        let (old_path, new_id, start_ms, end_ms) = {
            let mut state = self.state.lock().unwrap();
            let buckets = state.get_mut(name).ok_or_else(|| anyhow::anyhow!("index inconnu : {name}"))?;
            let pos = buckets
                .iter()
                .position(|b| b.kind == BucketKind::Hot)
                .ok_or_else(|| anyhow::anyhow!("bucket hot absent"))?;
            let bucket = &mut buckets[pos];
            if let Some(w) = bucket.writer.take() {
                w.commit()?;
            }
            let path = bucket.path.clone();
            let id = bucket.id.clone();
            (path, id, bucket.start_ms, bucket.end_ms)
        };

        // Nommage a la Splunk : <debut>_<fin>_<guid>
        let stamp = crate::time::now_millis() / 1000;
        let new_name = format!("{}_{}_{}", stamp.max(start_ms), stamp, new_id);
        let target = old_path.with_file_name(new_name.clone());
        std::fs::rename(&old_path, &target)?;

        let mut state = self.state.lock().unwrap();
        let buckets = state.get_mut(name).unwrap();
        let pos = buckets
            .iter()
            .position(|b| b.kind == BucketKind::Hot)
            .unwrap();
        buckets[pos].path = target.clone();
        buckets[pos].id = new_name.clone();
        buckets[pos].kind = BucketKind::Warm;
        buckets[pos].start_ms = start_ms.max(stamp);
        buckets[pos].end_ms = end_ms.min(stamp);
        buckets[pos].writer = None;
        drop(state);

        // Nouveau bucket hot
        self.ensure_hot(name)?;
        Ok(())
    }

    /// Bascule les buckets warm trop vieux vers colddb, supprime les cold
    /// au-dela de la retention (freeze).
    pub fn age_buckets(&self, name: &str) -> Result<()> {
        let now = crate::time::now_millis() / 1000;
        let mut state = self.state.lock().unwrap();
        let buckets = state.get_mut(name).unwrap();
        let mut to_freeze: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut to_cold: Vec<(PathBuf, PathBuf, String, i64, i64)> = Vec::new();
        for b in buckets.iter_mut() {
            match b.kind {
                BucketKind::Warm => {
                    let age = now - b.end_ms / 1000;
                    if age > self.config.warm_retention_secs {
                        let target = self
                            .root
                            .join(name)
                            .join("colddb")
                            .join(&b.id);
                        to_cold.push((b.path.clone(), target, b.id.clone(), b.start_ms, b.end_ms));
                    }
                }
                BucketKind::Cold => {
                    let age = now - b.end_ms / 1000;
                    if age > self.config.cold_retention_secs {
                        to_freeze.push((b.path.clone(), b.path.clone()));
                    }
                }
                _ => {}
            }
        }
        drop(state);

        for (from, to, id, start, end) in to_cold {
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(&from, &to)?;
            let mut state = self.state.lock().unwrap();
            if let Some(buckets) = state.get_mut(name) {
                if let Some(b) = buckets.iter_mut().find(|b| b.id == id) {
                    b.kind = BucketKind::Cold;
                    b.path = to;
                    b.start_ms = start;
                    b.end_ms = end;
                }
            }
        }
        for (from, _) in to_freeze {
            let _ = std::fs::remove_dir_all(&from);
            let mut state = self.state.lock().unwrap();
            if let Some(buckets) = state.get_mut(name) {
                buckets.retain(|b| b.path != from);
            }
        }
        Ok(())
    }

    /// Commit de tous les writers en cours.
    pub fn commit(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for buckets in state.values_mut() {
            for b in buckets.iter_mut() {
                if let Some(w) = b.writer.as_mut() {
                    w.commit()?;
                }
            }
        }
        Ok(())
    }

    /// Liste des buckets d'un index (pour l'API de diagnostic).
    pub fn bucket_summary(&self, name: &str) -> Vec<(String, &'static str, i64, i64, u64)> {
        let state = self.state.lock().unwrap();
        state
            .get(name)
            .map(|buckets| {
                buckets
                    .iter()
                    .map(|b| {
                        (
                            b.id.clone(),
                            match b.kind {
                                BucketKind::Hot => "hot",
                                BucketKind::Warm => "warm",
                                BucketKind::Cold => "cold",
                                BucketKind::Thawed => "thawed",
                            },
                            b.start_ms,
                            b.end_ms,
                            b.docs,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl EventSink for IndexStore {
    fn write(&self, events: &[Event]) -> Result<()> {
        for e in events {
            self.write_event(&e.index, e)?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.commit()
    }
}

/// Construit le document tantivy a partir d'un evenement.
fn build_document(schema: &Schema, event: &Event) -> Result<TantivyDocument> {
    let time = schema.get_field(F_TIME);
    let host = schema.get_field(F_HOST);
    let source = schema.get_field(F_SOURCE);
    let sourcetype = schema.get_field(F_SOURCETYPE);
    let all = schema.get_field(F_ALL);
    let raw = schema.get_field(F_RAW);
    let fields = schema.get_field(F_FIELDS);

    // Segmentation Splunk : les tokens sont deja pretokenises, tantivy les
    // re-tokenise avec son tokenizer par defaut (minuscules).
    let tokens: Vec<String> = segment::tokenize(&event.raw)
        .into_iter()
        .map(|t| t.to_lowercase())
        .collect();

    let mut map = Map::new();
    for (k, v) in &event.fields {
        let value = match v {
            FieldValue::Str(s) => Value::String(s.clone()),
            FieldValue::Num(n) => serde_json::Number::from_f64(*n)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            FieldValue::Bool(b) => Value::Bool(*b),
        };
        map.insert(k.clone(), value);
    }

    let mut d = TantivyDocument::default();
    d.add_i64(time, event.time);
    d.add_text(host, &event.host);
    d.add_text(source, &event.source);
    d.add_text(sourcetype, &event.sourcetype);
    d.add_text(all, tokens.join(" "));
    d.add_text(raw, &event.raw);
    d.add_text(fields, serde_json::to_string(&Value::Object(map))?);
    Ok(d)
}

/// Reconstruit un evenement depuis un document tantivy.
fn event_from_document(schema: &Schema, doc: &TantivyDocument) -> Event {
    let get_text = |name: &str| -> String {
        schema
            .get_field(name)
            .ok()
            .and_then(|f| doc.get_first(f))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let time = schema
        .get_field(F_TIME)
        .ok()
        .and_then(|f| doc.get_first(f))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);

    let mut fields = BTreeMap::new();
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&get_text(F_FIELDS)) {
        for (k, v) in map {
            let fv = match v {
                Value::String(s) => FieldValue::Str(s),
                Value::Number(n) => FieldValue::Num(n.as_f64().unwrap_or(0.0)),
                Value::Bool(b) => FieldValue::Bool(b),
                _ => FieldValue::Null,
            };
            fields.insert(k, fv);
        }
    }

    Event {
        time,
        index: String::new(),
        host: get_text(F_HOST),
        source: get_text(F_SOURCE),
        sourcetype: get_text(F_SOURCETYPE),
        raw: get_text(F_RAW),
        fields,
    }
}

/// Construit la requete tantivy pour un ensemble de contraintes.
fn build_query(schema: &Schema, req: &SearchRequest) -> Box<dyn Query> {
    let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();

    for (field, value, negate) in &req.field_filters {
        let Some(f) = schema.get_field(field) else { continue };
        let term = Term::from_field_text(f, value);
        let q: Box<dyn Query> = Box::new(TermQuery::new(term, IndexRecordOption::Basic));
        clauses.push((
            if *negate { Occur::MustNot } else { Occur::Must },
            q,
        ));
    }

    for term in &req.terms {
        // AND de tokens : c'est le predicat « lispy » de Splunk.
        for token in segment::tokenize(term) {
            let Some(f) = schema.get_field(F_ALL) else { continue };
            let t = Term::from_field_text(f, &token.to_lowercase());
            clauses.push((
                Occur::Must,
                Box::new(TermQuery::new(t, IndexRecordOption::Basic)) as Box<dyn Query>,
            ));
        }
    }

    if clauses.is_empty() {
        Box::new(AllQuery)
    } else {
        Box::new(BooleanQuery::new(clauses))
    }
}

impl Backend for IndexStore {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        let names: Vec<String> = if req.indexes.is_empty() {
            self.index_names()
        } else {
            req.indexes.clone()
        };
        let query = build_query(&self.schema, req);
        let mut out: Vec<Event> = Vec::new();

        for name in names {
            let buckets: Vec<(PathBuf, String)> = {
                let state = self.state.lock().unwrap();
                state
                    .get(&name)
                    .map(|bs| bs.iter().map(|b| (b.path.clone(), b.id.clone())).collect())
                    .unwrap_or_default()
            };
            for (path, id) in buckets {
                let index = match Index::open_in_dir(&path) {
                    Ok(i) => i,
                    Err(_) => continue,
                };
                let reader = index.reader()?;
                let searcher = reader.searcher();
                let top = TopDocs::with_limit(req.limit.max(1));
                let hits = searcher.search(&query, &top)?;
                for (_score, addr) in hits {
                    if let Ok(doc) = searcher.doc::<TantivyDocument>(addr) {
                        let mut ev = event_from_document(&self.schema, &doc);
                        ev.index = name.clone();
                        out.push(ev);
                    }
                }
                let _ = id;
            }
        }

        // Filtre temporel applique cote moteur (la version 0 ne s'appuie pas
        // encore sur les fast fields pour les bornes de temps).
        if req.earliest.is_some() || req.latest.is_some() {
            out.retain(|e| {
                req.earliest.map(|t| e.time >= t).unwrap_or(true)
                    && req.latest.map(|t| e.time <= t).unwrap_or(true)
            });
        }
        out.sort_by(|a, b| b.time.cmp(&a.time));
        out.truncate(req.limit.max(1));
        Ok(out)
    }
}

/// Resultat de recherche agrege sur plusieurs index (utilise par l'API).
pub fn search_store(store: &IndexStore, req: &SearchRequest) -> Result<Vec<Event>> {
    store.search(req)
}

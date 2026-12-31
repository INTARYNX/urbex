//! Index layer: one Tantivy index per bucket, life cycle like Splunk.
//!
//! Splunk puts data into buckets (directories) that age: hot (writing), warm
//! (rolled from hot, still searchable), cold (moved to slower storage), frozen
//! (deleted or archived) then thawed (restored from an archive). Each bucket holds
//! its journal and its index files.
//!
//! This organisation is reproduced: one Tantivy index per bucket, hence one index
//! per directory, which allows routing, compressing or moving buckets
//! independently of one another.

mod comptes;
mod cycle;
mod gel;
mod journal;
mod resumes;

use crate::backend::{
    Backend, Compte, DemandeDeComptes, Genre, InfoBucket, Mots, ResumeDeBucket, SearchRequest,
};
use crate::config::{IndexConfig, Volume};
use crate::context::Contexte;
use crate::event::{Event, FieldValue};
use crate::ingest::{EventSink, Refuse};
use crate::segment;
use anyhow::{bail, Context, Result};
pub use gel::ScriptDeGel;
use journal::Journal;
pub(crate) use resumes::est_un_resume;
pub use resumes::{AResumer, Etendue as EtendueDesResumes};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tantivy::collector::{Collector, SegmentCollector};
use tantivy::indexer::UserOperation;
use tantivy::query::{BooleanQuery, FastFieldRangeQuery, Occur, Query, RegexQuery, TermQuery};
use tantivy::schema::{
    Field, IndexRecordOption, NumericOptions, Schema, TextFieldIndexing, TextOptions,
    Value as TantivyValue,
};
use tantivy::{
    DocAddress, DocId, Index, IndexMeta, IndexWriter, ReloadPolicy, Score, Searcher,
    SegmentOrdinal, SegmentReader, TantivyDocument, Term,
};

pub const F_TIME: &str = "_time";
pub const F_HOST: &str = "host";
pub const F_SOURCE: &str = "source";
pub const F_SOURCETYPE: &str = "sourcetype";
pub const F_ALL: &str = "_all";
pub const F_RAW: &str = "_raw";
pub const F_FIELDS: &str = "_fields";
/// Words of values the raw text does not write that way: indexed fields, escaped
/// JSON, numbers. Absent from buckets older than this field.
pub const F_VALEURS: &str = "_valeurs";
/// Arrival rank in the bucket: it breaks ties between events with the same date.
/// Absent from buckets older than this field.
pub const F_ORDRE: &str = "_ordre";

/// Schema of the index: metadata indexed exactly, pre-tokenised full text, raw
/// event and extracted fields stored.
fn build_schema() -> Schema {
    let mut sb = Schema::builder();
    sb.add_i64_field(F_TIME, NumericOptions::default().set_stored().set_fast());
    for name in [F_HOST, F_SOURCE, F_SOURCETYPE] {
        sb.add_text_field(
            name,
            TextOptions::default()
                .set_stored()
                .set_fast("raw")
                .set_indexing_options(
                    TextFieldIndexing::default()
                        .set_tokenizer("raw")
                        .set_index_option(IndexRecordOption::Basic),
                ),
        );
    }
    // Each run of letters and digits becomes a term, in lower case; see `segment`.
    sb.add_text_field(
        F_ALL,
        TextOptions::default().set_indexing_options(TextFieldIndexing::default()),
    );
    sb.add_text_field(F_RAW, TextOptions::default().set_stored());
    sb.add_text_field(F_FIELDS, TextOptions::default().set_stored());
    sb.add_text_field(
        F_VALEURS,
        TextOptions::default().set_indexing_options(
            TextFieldIndexing::default()
                .set_tokenizer("raw")
                .set_index_option(IndexRecordOption::Basic),
        ),
    );
    sb.add_u64_field(F_ORDRE, NumericOptions::default().set_fast());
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
    fn label(self) -> &'static str {
        match self {
            BucketKind::Hot => "hot",
            BucketKind::Warm => "warm",
            BucketKind::Cold => "cold",
            BucketKind::Thawed => "thawed",
        }
    }
}

/// A bucket: a directory holding a complete Tantivy index.
pub struct Bucket {
    pub id: String,
    pub kind: BucketKind,
    pub path: PathBuf,
    pub start_ms: i64,
    pub end_ms: i64,
    pub docs: u64,
    /// Approximate volume written into the bucket (bytes).
    pub bytes: u64,
    index: Index,
    writer: Option<IndexWriter>,
    /// Indexing threads of the writer: only one while the rate is low.
    fils: usize,
    /// Documents the writer has not received yet.
    lot: Vec<TantivyDocument>,
    /// Events written since the last commit; the journal keeps them.
    non_commites: u64,
    journal: Journal,
    /// The same all its life in this process, whatever its name.
    cle: u64,
    /// Date of the last write.
    ecrit_ms: i64,
    /// Events written into other hot buckets since.
    depuis: u64,
    /// Its schema is that of this version.
    courant: bool,
}

impl Bucket {
    fn open(path: &Path, kind: BucketKind, id: String, schema: &Schema) -> Result<Bucket> {
        static CLES: AtomicU64 = AtomicU64::new(0);
        let meta = path.join("meta.json");
        let index = if meta.exists() {
            Index::open_in_dir(path)
                .with_context(|| format!("ouverture de l'index {}", path.display()))?
        } else if kind != BucketKind::Hot {
            bail!("{} n'a pas de meta.json", path.display());
        } else {
            Index::create_in_dir(path, schema.clone())
                .with_context(|| format!("creation de l'index {}", path.display()))?
        };
        let mut b = Bucket {
            id,
            kind,
            courant: index.schema() == *schema,
            path: path.to_path_buf(),
            start_ms: i64::MAX,
            end_ms: i64::MIN,
            docs: 0,
            bytes: 0,
            index,
            writer: None,
            fils: 1,
            lot: Vec::new(),
            non_commites: 0,
            journal: Journal::new(path),
            cle: CLES.fetch_add(1, Ordering::Relaxed),
            ecrit_ms: 0,
            depuis: 0,
        };
        if kind == BucketKind::Hot && !journal::presents(path).is_empty() {
            b.reprendre();
        }
        // Number of documents already present: read again at opening.
        let lecteur = b
            .index
            .reader()
            .with_context(|| format!("lecture de l'index {}", path.display()))?;
        b.docs = lecteur.searcher().num_docs();
        (b.start_ms, b.end_ms) = bornes(&b.index).unwrap_or((i64::MAX, i64::MIN));
        b.bytes = taille(path);
        b.ecrit_ms = std::fs::metadata(&meta)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|d| d.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or_else(crate::time::now_millis, |d| d.as_millis() as i64);
        Ok(b)
    }

    /// Indexes what a brutal stop left in the journal. If another process writes into
    /// this bucket, the journal is its own.
    fn reprendre(&mut self) {
        let budget = BucketConfig::default().mem_budget_bytes;
        let repris = self.ouvrir_writer(budget).map(|_| ()).and_then(|_| {
            let n = self.non_commites;
            self.close_writer(budget)?;
            Ok(n)
        });
        match repris {
            Ok(0) => {}
            Ok(n) => tracing::info!("{} : {n} evenements repris du journal", self.path.display()),
            Err(e) => {
                self.abandonner_writer();
                tracing::debug!("journal de {} non repris : {e:#}", self.path.display());
            }
        }
    }

    /// Writer ready to write. When it opens, the journal events not yet committed are
    /// replayed first.
    fn ouvrir_writer(&mut self, mem_budget: u64) -> Result<&mut IndexWriter> {
        if self.writer.is_none() {
            let budget = mem_budget as usize * self.fils;
            let metas = self.index.load_metas()?;
            let writer: IndexWriter = self
                .index
                .writer_with_num_threads(self.fils, budget)
                .with_context(|| format!("ouverture du writer de {}", self.path.display()))?;
            self.journal.vider()?;
            // A commit may fail after being recorded, and another process may have written
            // here: only the disk says where the index stands. The end of a merge of the
            // previous writer may still write it: the new one must have started from what is
            // read here.
            anyhow::ensure!(
                memes_metas(&metas, &self.index.load_metas()?),
                "meta.json a change pendant l'ouverture du writer"
            );
            let segments = metas.segments.iter();
            let mut docs: u64 = segments.map(|s| u64::from(s.num_docs())).sum();
            let (numero, mut deja) = journal::reprise(metas.payload.as_deref(), &self.path, docs);
            self.journal.passer_a(numero);
            let mut repris = 0;
            let schema = self.index.schema();
            self.journal.rejouer(|e| {
                if deja > 0 {
                    deja -= 1;
                    return Ok(());
                }
                let mut doc = build_document(&schema, &e)?;
                if let Ok(f) = schema.get_field(F_ORDRE) {
                    doc.add_u64(f, docs);
                }
                writer.add_document(doc)?;
                docs += 1;
                repris += 1;
                Ok(())
            })?;
            (self.docs, self.non_commites) = (docs, repris);
            self.writer = Some(writer);
        }
        Ok(self.writer.as_mut().unwrap())
    }

    /// Abandons a failed writer; the next one will read the journal again.
    fn abandonner_writer(&mut self) {
        // Before releasing the lock: another process might commit.
        if let Err(e) = self.journal.vider() {
            tracing::warn!("journal de {} : {e:#}", self.path.display());
        }
        self.lot.clear();
        self.writer = None;
    }

    /// Adds a piece, entirely or not at all, with a retry if the writer went down.
    fn ajouter(&mut self, m: Morceau, mem_budget: u64) -> Result<()> {
        reessayer(|| {
            let ouvert = self.ouvrir_writer(mem_budget).map(|_| ());
            if ouvert.is_err() {
                self.abandonner_writer();
            }
            ouvert
        })?;
        self.journal.ajouter(&m.bloc)?;
        let n = m.docs.len() as u64;
        for mut doc in m.docs {
            if let Some(f) = m.ordre {
                doc.add_u64(f, self.docs);
            }
            self.docs += 1;
            self.lot.push(doc);
        }
        // The events are already taken in charge: a failure here will be caught up by the
        // journal, without submitting them twice.
        if let Err(e) = self.avancer(n, mem_budget) {
            tracing::warn!("commit differe : {e:#}");
        }
        Ok(())
    }

    /// Passes on the batch, and regularly puts the events in safety.
    fn avancer(&mut self, n: u64, mem_budget: u64) -> Result<()> {
        let tranche = |n: u64| n / (MAX_EN_ATTENTE / 2);
        let avant = tranche(self.non_commites);
        self.non_commites += n;
        if self.lot.len() >= LOT {
            self.envoyer_lot()?;
        }
        // A write to disk waits for the previous one: never more than two half-slices of
        // events are exposed.
        if tranche(self.non_commites) == avant {
            return Ok(());
        }
        if self.fils == 1 && fils_d_indexation() > 1 && self.non_commites >= MAX_EN_ATTENTE {
            // The rate is high: what follows is indexed with several threads.
            self.close_writer(mem_budget)?;
            self.fils = fils_d_indexation();
            return Ok(());
        }
        if self.non_commites >= MAX_NON_COMMITES {
            return self.commit(mem_budget);
        }
        self.journal.lancer_la_synchronisation()
    }

    fn envoyer_lot(&mut self) -> Result<()> {
        let Some(w) = &self.writer else {
            return Ok(());
        };
        let lot = std::mem::take(&mut self.lot);
        if let Err(e) = w.run(lot.into_iter().map(UserOperation::Add)) {
            self.abandonner_writer();
            return Err(e.into());
        }
        Ok(())
    }

    /// Commit of the waiting events. The writer stays open: closing it would leave its
    /// merges running without it, and the cleanup of the next writer would erase their
    /// files being written.
    fn commit(&mut self, mem_budget: u64) -> Result<()> {
        if self.non_commites == 0 {
            return Ok(());
        }
        reessayer(|| {
            let issue = self.essayer_commit(mem_budget);
            if issue.is_err() {
                self.abandonner_writer();
            }
            issue
        })
    }

    fn essayer_commit(&mut self, mem_budget: u64) -> Result<()> {
        self.ouvrir_writer(mem_budget)?;
        self.envoyer_lot()?;
        // The previous commit may have succeeded despite its error.
        if self.non_commites == 0 {
            return Ok(());
        }
        let (suivant, marque) = (self.journal.numero + 1, self.marque_suivante());
        let mut commit = self.ouvrir_writer(mem_budget)?.prepare_commit()?;
        commit.set_payload(&marque);
        commit.commit()?;
        self.journal.passer_a(suivant);
        self.non_commites = 0;
        Ok(())
    }

    /// What the next commit notes: the journal that will follow it, and the number of
    /// documents of the index.
    fn marque_suivante(&self) -> String {
        journal::marque(self.journal.numero + 1, self.docs)
    }

    /// Commit, then release of the lock on the directory once the merges are over.
    fn close_writer(&mut self, mem_budget: u64) -> Result<()> {
        self.commit(mem_budget)?;
        self.fermer_sans_commit();
        Ok(())
    }

    fn fermer_sans_commit(&mut self) {
        self.fils = 1;
        if let Some(w) = self.writer.take() {
            // A missed merge is only a lost optimisation.
            if let Err(e) = w.wait_merging_threads() {
                tracing::warn!("fusion abandonnee : {e}");
            }
        }
    }
}

/// True if the index did not change between two reads of `meta.json`.
fn memes_metas(a: &IndexMeta, b: &IndexMeta) -> bool {
    let segments = |m: &IndexMeta| -> HashSet<_> { m.segments.iter().map(|s| s.id()).collect() };
    a.payload == b.payload && a.opstamp == b.opstamp && segments(a) == segments(b)
}

/// Dates of the first and last event, read in the columns.
fn bornes(index: &Index) -> Option<(i64, i64)> {
    let lecteur = index.reader().ok()?;
    let mut b: Option<(i64, i64)> = None;
    for s in lecteur.searcher().segment_readers() {
        let c = s.fast_fields().i64(F_TIME).ok()?;
        if s.num_docs() == 0 {
            continue;
        }
        let (min, max) = b.unwrap_or((i64::MAX, i64::MIN));
        b = Some((min.min(c.min_value()), max.max(c.max_value())));
    }
    b
}

/// Size of the files of a directory, in bytes, without the summaries: they do not
/// count in the size of an index.
fn taille(dir: &Path) -> u64 {
    let Ok(entrees) = std::fs::read_dir(dir) else {
        return 0;
    };
    entrees
        .flatten()
        .filter(|e| !resumes::est_un_resume(&e.file_name().to_string_lossy()))
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// Number of distinct values of host, source and sourcetype.
fn distincts(index: &Index) -> Result<[u64; 3]> {
    let chercheur = index.reader()?.searcher();
    let mut n = [0; 3];
    for (n, champ) in n.iter_mut().zip([F_HOST, F_SOURCE, F_SOURCETYPE]) {
        let champ = index.schema().get_field(champ)?;
        let mut vues = HashSet::new();
        for s in chercheur.segment_readers() {
            let inverse = s.inverted_index(champ)?;
            let mut termes = inverse.terms().stream()?;
            while termes.advance() {
                vues.insert(termes.key().to_vec());
            }
        }
        *n = vues.len() as u64;
    }
    Ok(n)
}

/// Files of a bucket whose checksum is wrong.
fn degat(chemin: &Path) -> Option<String> {
    let examiner = || match Index::open_in_dir(chemin).and_then(|i| i.validate_checksum()) {
        Ok(l) if l.is_empty() => None,
        Ok(l) => {
            let l: BTreeSet<_> = l.iter().map(|f| f.display().to_string()).collect();
            let l: Vec<_> = l.into_iter().collect();
            Some(format!("Invalid checksum: {}", l.join(", ")))
        }
        Err(e) => Some(e.to_string()),
    };
    // A merge may remove a file while a hot bucket is being examined.
    examiner().and_then(|_| examiner())
}

/// Identifier of a bucket: its directory without `db_` (original) or `rb_` (copy),
/// the same on all peers.
fn identifiant(repertoire: &str) -> String {
    let sans = |p| repertoire.strip_prefix(p);
    sans("db_")
        .or(sans("rb_"))
        .unwrap_or(repertoire)
        .to_string()
}

/// Local number of a bucket: `hot_v1_<n>`, `hot_quar_v1_<n>` or
/// `<end>_<start>_<n>[_<guid>]`.
fn numero(id: &str) -> u64 {
    let n = if id.starts_with("hot_") {
        id.rsplit('_').next()
    } else {
        id.split('_').nth(2)
    };
    // An archived namesake also carries `-2`.
    n.and_then(|n| n.split('-').next()?.parse().ok())
        .unwrap_or(0)
}

/// Events a power cut may lose at most, per bucket.
const MAX_EN_ATTENTE: u64 = 50_000;

/// Events to read again from the journal at most after a brutal stop.
const MAX_NON_COMMITES: u64 = 10 * MAX_EN_ATTENTE;

/// Documents passed together to the writer.
const LOT: usize = 500;

/// Indexing threads of a bucket when the rate is high: half the cores, the rest
/// receives and searches.
fn fils_d_indexation() -> usize {
    let coeurs = std::thread::available_parallelism().map_or(1, |n| n.get());
    (coeurs / 2).clamp(1, 4)
}

/// Repeats a file operation: under Windows, an antivirus or an indexer may hold a
/// file for a few moments.
fn reessayer<T>(mut action: impl FnMut() -> Result<T>) -> Result<T> {
    let mut attente = std::time::Duration::from_millis(20);
    for _ in 0..6 {
        match action() {
            Ok(v) => return Ok(v),
            Err(e) => tracing::debug!("nouvel essai dans {attente:?} : {e:#}"),
        }
        std::thread::sleep(attente);
        attente *= 2;
    }
    action()
}

/// Settings common to all indexes.
#[derive(Debug, Clone)]
pub struct BucketConfig {
    /// Memory allotted to the tantivy writer.
    pub mem_budget_bytes: u64,
}

impl Default for BucketConfig {
    fn default() -> Self {
        BucketConfig {
            mem_budget_bytes: 50 * 1024 * 1024,
        }
    }
}

/// Index store: several Urbex indexes, each with its buckets.
pub struct IndexStore {
    root: PathBuf,
    config: BucketConfig,
    /// Configuration of each index (indexes.conf).
    per_index: HashMap<String, IndexConfig>,
    /// Settings the API changed since startup.
    regles: Mutex<HashMap<String, IndexConfig>>,
    /// Tells this store apart from itself, opened another time.
    instance: u64,
    /// Identifier of the peer, added to the name of the buckets of a cluster.
    guid: Option<String>,
    /// Copies of which another one is primary: they are not searched.
    secondaires: Mutex<HashSet<(String, String)>>,
    /// Side resources of the UPL engine (tables, data models, tags).
    context: Option<Arc<Contexte>>,
    schema: Schema,
    state: Mutex<HashMap<String, Vec<Bucket>>>,
    /// Bucket directories that do not open, and their index.
    illisibles: Mutex<BTreeMap<PathBuf, String>>,
    /// Taken for reading by whatever prepares a bucket under a temporary name.
    transferts: RwLock<()>,
    /// Buckets confies a `coldToFrozenScript`.
    gels: Mutex<HashMap<PathBuf, gel::Gel>>,
}

fn instance() -> u64 {
    static OUVERTS: AtomicU64 = AtomicU64::new(0);
    let n = OUVERTS.fetch_add(1, Ordering::Relaxed);
    let t = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
    let texte = format!("{} {} {n}", t.as_nanos(), std::process::id());
    crate::cluster::hash64(texte.as_bytes())
}

impl IndexStore {
    /// Opens (or creates) the root of the indexes and reads the state on disk again.
    pub fn open(root: impl AsRef<Path>, config: BucketConfig) -> Result<IndexStore> {
        IndexStore::open_with(root, config, HashMap::new())
    }

    /// Opens (or creates) the root of the indexes, with the per-index configuration
    /// from indexes.conf.
    pub fn open_with(
        root: impl AsRef<Path>,
        config: BucketConfig,
        per_index: HashMap<String, IndexConfig>,
    ) -> Result<IndexStore> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        let schema = build_schema();
        let store = IndexStore {
            root,
            config,
            per_index,
            regles: Mutex::new(HashMap::new()),
            instance: instance(),
            guid: None,
            secondaires: Mutex::new(HashSet::new()),
            context: None,
            schema,
            state: Mutex::new(HashMap::new()),
            illisibles: Mutex::default(),
            transferts: RwLock::default(),
            gels: Mutex::default(),
        };
        store.reload()?;
        Ok(store)
    }

    /// Attaches a UPL context (lookup tables, data models, tags).
    pub fn set_context(&mut self, context: Arc<Contexte>) {
        self.context = Some(context);
    }

    /// Marks the buckets of this cluster peer with its guid.
    pub fn set_guid(&mut self, guid: String) {
        self.guid = Some(guid);
    }

    /// Sets, among the buckets announced to the manager, those this peer must not
    /// search. A copy that arrived since the announcement waits for the next one.
    pub fn set_secondaires(
        &self,
        annonces: &[(String, String)],
        cles: impl IntoIterator<Item = (String, String)>,
    ) {
        let mut secondaires = self.secondaires.lock().unwrap();
        for c in annonces {
            secondaires.remove(c);
        }
        secondaires.extend(cles);
    }

    /// Configuration of an index, declared or not.
    pub fn config_for(&self, name: &str) -> IndexConfig {
        let regles = self.regles.lock().unwrap();
        regles
            .get(name)
            .or_else(|| self.per_index.get(name))
            .cloned()
            .unwrap_or_else(|| IndexConfig::defaut(name, &self.root))
    }

    /// Changes settings of a running index. Those of hot buckets wait for the restart.
    pub fn regler(&self, name: &str, changer: impl FnOnce(&mut IndexConfig)) {
        let mut c = self.config_for(name);
        changer(&mut c);
        self.regles.lock().unwrap().insert(name.to_string(), c);
    }

    /// Changes at each opening, like the bucket keys.
    pub fn instance(&self) -> u64 {
        self.instance
    }

    /// Folder of the indexes without a declared location (`$SPLUNK_DB`).
    pub fn racine(&self) -> &Path {
        &self.root
    }

    /// Folders that carry indexes: the root, then the volumes and the indexes placed
    /// elsewhere.
    pub fn emplacements(&self) -> Vec<PathBuf> {
        let mut l = vec![self.root.clone()];
        let ailleurs = self.per_index.values().flat_map(|c| {
            let volumes = [&c.home_volume, &c.cold_volume].into_iter().flatten();
            let dossiers = [&c.home_path, &c.cold_path].into_iter();
            volumes.map(|v| &v.path).chain(dossiers)
        });
        for d in ailleurs {
            if !l.iter().any(|x| d.starts_with(x)) {
                l.push(d.clone());
            }
        }
        l
    }

    /// Names of the indexes present on disk.
    pub fn index_names(&self) -> Vec<String> {
        let state = self.state.lock().unwrap();
        let mut names: Vec<String> = state.keys().cloned().collect();
        names.sort();
        names
    }

    /// Removes an index and all its buckets.
    ///
    /// Returns true if the index existed. The index is first removed from the
    /// in-memory state: a concurrent write will fail rather than write into an erased
    /// directory.
    pub fn delete_index(&self, name: &str) -> Result<bool> {
        // A name that is not a plain directory name (going up, separator, drive) cannot
        // designate any index: refused before any directory removal.
        if !nom_sur(name) {
            return Ok(false);
        }
        let existed = {
            let retire = self.state.lock().unwrap().remove(name);
            // Merges in progress hold files of the directory.
            retire
                .map(|mut buckets| buckets.iter_mut().for_each(Bucket::fermer_sans_commit))
                .is_some()
        };
        if !existed {
            return Ok(false);
        }
        let cfg = self.config_for(name);
        for dir in [&cfg.home_path, &cfg.cold_path, &cfg.thawed_path] {
            if dir.exists() {
                std::fs::remove_dir_all(dir)
                    .with_context(|| format!("suppression de {}", dir.display()))?;
            }
        }
        // An index created again under this name starts from the default values.
        self.regles.lock().unwrap().remove(name);
        // The index directory only goes if it is empty.
        if let Some(parent) = cfg.home_path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        Ok(true)
    }

    /// Writes an event into the hot bucket of the index; rolls the bucket if the
    /// thresholds are reached.
    pub fn write_event(&self, name: &str, event: &Event) -> Result<()> {
        self.ecrire(name, std::slice::from_ref(event))
            .map_err(|r| r.cause)
    }

    /// Writes the events of an index, in order. They are converted in parallel, before
    /// taking the lock.
    fn ecrire(&self, name: &str, events: &[Event]) -> std::result::Result<(), Refuse> {
        let mut ecrits = 0;
        // The name comes from the collection: it must not leave the root.
        if !nom_sur(name) {
            let cause = anyhow::anyhow!("nom d'index invalide : {name}");
            return Err(Refuse { ecrits, cause });
        }
        let ajoute;
        let c = match self.per_index.get(name) {
            Some(c) => c,
            None => {
                ajoute = self.config_for(name);
                &ajoute
            }
        };
        let mut morceaux = preparer(&self.schema, events);
        while let Some((n, morceau)) = morceaux.pop_front() {
            let refus = |cause| Refuse { ecrits, cause };
            let lot = &events[ecrits..ecrits + n];
            let e = Etendue::de(lot);
            let mut state = self.state.lock().unwrap();
            let buckets = state.entry(name.to_string()).or_default();
            // The bucket rolls right after the event that fills it, and a refused event does
            // not hold back the others.
            let place = match morceau.is_err() && n > 1 {
                true => None,
                false => self.placer(name, buckets, &e, c, n == 1).map_err(refus)?,
            };
            let dernier = Etendue::de(&lot[n - 1..]).octets;
            let entier =
                |p: &usize| n == 1 || buckets[*p].bytes + e.octets - dernier < c.max_data_bytes;
            let Some(pos) = place.filter(entier) else {
                drop(state);
                for e in lot.chunks(1).rev() {
                    morceaux.push_front((1, Morceau::de(&self.schema, e)));
                }
                continue;
            };
            let bucket = &mut buckets[pos];
            morceau
                .and_then(|m| bucket.ajouter(m, self.config.mem_budget_bytes))
                .map_err(refus)?;
            ecrits += n;
            bucket.bytes += e.octets;
            bucket.start_ms = bucket.start_ms.min(e.debut);
            bucket.end_ms = bucket.end_ms.max(e.fin);
            bucket.ecrit_ms = crate::time::now_millis();
            for (i, b) in buckets.iter_mut().enumerate() {
                b.depuis = if i == pos { 0 } else { b.depuis + n as u64 };
            }
            if buckets[pos].bytes >= c.max_data_bytes {
                // The events are written: returning an error would have them submitted again.
                if let Err(e) = self.rouler(name, buckets, pos) {
                    tracing::warn!("roulement de {name} remis a plus tard : {e:#}");
                }
            }
        }
        Ok(())
    }

    /// Receives the copy of a bucket from another peer.
    pub fn receive_bucket(&self, index: &str, bucket_id: &str, archive: &[u8]) -> Result<PathBuf> {
        // The index name and bucket identifier come from the URL: they must remain plain
        // names, otherwise the target directory could leave the root of the indexes (or
        // the destination).
        if !nom_sur(index) || !nom_sur(bucket_id) {
            anyhow::bail!("nom d'index ou de bucket invalide : {index}/{bucket_id}");
        }
        let cfg = self.config_for(index);
        // The name starts with the date of the last event: an already expired copy would
        // be frozen at once, then asked for endlessly.
        let fin = bucket_id
            .split('_')
            .next()
            .and_then(|s| s.parse::<i64>().ok());
        if fin.is_some_and(|f| crate::time::now_millis() / 1000 - f > cfg.frozen_secs) {
            anyhow::bail!("le bucket {bucket_id} a depasse la retention de l'index {index}");
        }
        let dir = cfg.home_path.join(format!("rb_{bucket_id}"));
        // As long as the manager said nothing, the original stays primary.
        let cle = (index.to_string(), bucket_id.to_string());
        self.secondaires.lock().unwrap().insert(cle);
        // The copy only has its name once whole, and the old one serves until then.
        let _garde = self.transferts.read().unwrap();
        let tmp = cfg.home_path.join(format!("tmp_rb_{bucket_id}"));
        let _ = std::fs::remove_dir_all(&tmp);
        crate::cluster::unpack_dir(archive, &tmp)
            .with_context(|| format!("decompression du bucket {bucket_id}"))?;
        let mut state = self.state.lock().unwrap();
        let buckets = state.entry(index.to_string()).or_default();
        // Windows refuses to delete files still open.
        buckets.retain(|b| b.id != bucket_id);
        reessayer(|| {
            if dir.exists() {
                std::fs::remove_dir_all(&dir)?;
            }
            Ok(std::fs::rename(&tmp, &dir)?)
        })?;
        let bucket = Bucket::open(&dir, BucketKind::Warm, bucket_id.to_string(), &self.schema)?;
        buckets.push(bucket);
        drop(state);
        Ok(dir)
    }

    /// Commit of all the writers in progress.
    pub fn commit(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for buckets in state.values_mut() {
            for b in buckets.iter_mut() {
                b.commit(self.config.mem_budget_bytes)?;
            }
        }
        Ok(())
    }

    /// Puts on disk everything that was written, without waiting for a commit: a
    /// brutal stop no longer loses it.
    pub fn mettre_a_l_abri(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for b in state.values_mut().flatten() {
            b.journal.synchroniser()?;
        }
        Ok(())
    }

    /// Commit, then release of the locks: another process (`urbex ingest` command) can
    /// then write into the same indexes.
    pub fn commit_et_liberer(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for buckets in state.values_mut() {
            for b in buckets.iter_mut() {
                b.close_writer(self.config.mem_budget_bytes)?;
            }
        }
        Ok(())
    }

    /// Lists the buckets of an index (for the diagnostic API).
    pub fn bucket_summary(&self, name: &str) -> Vec<(String, &'static str, i64, i64, u64)> {
        let state = self.state.lock().unwrap();
        state
            .get(name)
            .map(|buckets| {
                buckets
                    .iter()
                    .map(|b| (b.id.clone(), b.kind.label(), b.start_ms, b.end_ms, b.docs))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Bytes used by an index.
    pub fn taille(&self, name: &str) -> u64 {
        let state = self.state.lock().unwrap();
        state
            .get(name)
            .map_or(0, |l| l.iter().map(|b| b.bytes).sum())
    }

    /// Immutable buckets (warm, cold or thawed): index, identifier and directory. Used
    /// for cluster distribution and for a peer's inventory.
    pub fn immutable_buckets(&self) -> Vec<(String, String, PathBuf)> {
        let state = self.state.lock().unwrap();
        let mut out = Vec::new();
        for (index, buckets) in state.iter() {
            for b in buckets {
                if b.kind != BucketKind::Hot {
                    out.push((index.clone(), b.id.clone(), b.path.clone()));
                }
            }
        }
        out.sort();
        out
    }

    /// Identifiers of the immutable buckets, per index.
    pub fn bucket_ids(&self) -> Vec<(String, String)> {
        self.immutable_buckets()
            .into_iter()
            .map(|(index, id, _)| (index, id))
            .collect()
    }

    /// Removes a bucket copy (cluster distribution).
    ///
    /// Refuses a hot bucket and returns false if the bucket is unknown.
    pub fn remove_bucket(&self, index: &str, bucket_id: &str) -> Result<bool> {
        if !nom_sur(index) || !nom_sur(bucket_id) {
            bail!("nom d'index ou de bucket invalide : {index}/{bucket_id}");
        }
        let bucket = {
            let mut state = self.state.lock().unwrap();
            let Some(buckets) = state.get_mut(index) else {
                return Ok(false);
            };
            let Some(pos) = buckets.iter().position(|b| b.id == bucket_id) else {
                return Ok(false);
            };
            if buckets[pos].kind == BucketKind::Hot {
                bail!("un bucket chaud ne peut pas etre supprime : {bucket_id}");
            }
            buckets.remove(pos)
        };
        let path = bucket.path.clone();
        drop(bucket);
        cycle::enlever(&path)?;
        Ok(true)
    }
}

impl EventSink for IndexStore {
    fn write(&self, events: &[Event]) -> std::result::Result<(), Refuse> {
        let mut avant = 0;
        for lot in events.chunk_by(|a, b| a.index == b.index) {
            self.ecrire(&lot[0].index, lot).map_err(|r| Refuse {
                ecrits: avant + r.ecrits,
                ..r
            })?;
            avant += lot.len();
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.commit()
    }

    fn mettre_a_l_abri(&self) -> Result<()> {
        IndexStore::mettre_a_l_abri(self)
    }
}

/// Is an index or bucket name a plain directory name?
///
/// Refused: the empty one, ".", "..", any path containing a way up or a separator,
/// and characters outside [A-Za-z0-9_.-].
fn nom_sur(nom: &str) -> bool {
    !nom.is_empty()
        && nom != "."
        && nom != ".."
        && !nom.contains("..")
        && nom
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// Builds the tantivy document from an event; `ordre` is its arrival rank in the
/// bucket.
/// Events converted for the index and for the journal; they only lack their arrival
/// rank in the bucket.
struct Morceau {
    docs: Vec<TantivyDocument>,
    bloc: Vec<u8>,
    ordre: Option<Field>,
}

impl Morceau {
    fn de(schema: &Schema, events: &[Event]) -> Result<Morceau> {
        let docs = events.iter().map(|e| build_document(schema, e));
        Ok(Morceau {
            docs: docs.collect::<Result<_>>()?,
            bloc: journal::bloc(events)?,
            ordre: schema.get_field(F_ORDRE).ok(),
        })
    }
}

/// Volume and extreme dates of a series of events.
struct Etendue {
    octets: u64,
    debut: i64,
    fin: i64,
}

impl Etendue {
    fn de(events: &[Event]) -> Etendue {
        let dates = events.iter().map(|e| e.time);
        Etendue {
            octets: events.iter().map(|e| e.raw.len() as u64 + 64).sum(),
            debut: dates.clone().min().unwrap_or(i64::MAX),
            fin: dates.max().unwrap_or(i64::MIN),
        }
    }
}

/// Events of a piece at least: fewer is not worth starting a thread.
const PAR_FIL: usize = if cfg!(test) { 3 } else { 200 };

/// Converts events, in parallel; each piece with their number.
fn preparer(schema: &Schema, events: &[Event]) -> VecDeque<(usize, Result<Morceau>)> {
    let convertir = |lot: &[Event]| (lot.len(), Morceau::de(schema, lot));
    crate::parallele::sur_les_lots(events, PAR_FIL, convertir).into()
}

/// Document of an event, without its arrival rank.
fn build_document(schema: &Schema, event: &Event) -> Result<TantivyDocument> {
    let time = schema.get_field(F_TIME)?;
    let host = schema.get_field(F_HOST)?;
    let source = schema.get_field(F_SOURCE)?;
    let sourcetype = schema.get_field(F_SOURCETYPE)?;
    let all = schema.get_field(F_ALL)?;
    let raw = schema.get_field(F_RAW)?;
    let fields = schema.get_field(F_FIELDS)?;

    let mut map = Map::new();
    for (k, v) in &event.fields {
        map.insert(k.clone(), v.to_json());
    }

    let mut d = TantivyDocument::default();
    d.add_i64(time, event.time);
    d.add_text(host, &event.host);
    d.add_text(source, &event.source);
    d.add_text(sourcetype, &event.sourcetype);
    d.add_text(all, &event.raw);
    d.add_text(raw, &event.raw);
    d.add_text(fields, serde_json::to_string(&Value::Object(map))?);
    if let Ok(valeurs) = schema.get_field(F_VALEURS) {
        for mot in valeurs_hors_texte(event) {
            d.add_text(valeurs, mot);
        }
    }
    Ok(d)
}

/// Words and numbers of the values a `field=value` search would not find in the
/// words of the raw text.
fn valeurs_hors_texte(event: &Event) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = segment::nombres(&event.raw).collect();
    let mut ajouter = |texte: &str| {
        out.extend(segment::jetons(texte));
        out.extend(segment::nombres(texte));
    };
    for v in event.fields.values() {
        match v {
            FieldValue::Multi(l) => l.iter().for_each(|v| ajouter(&v.to_text())),
            v => ajouter(&v.to_text()),
        }
    }
    // A JSON may write "\\u00e9" for "e acute accent".
    if event.raw.contains('\\') && event.raw.trim_start().starts_with(['{', '[']) {
        for v in crate::langage::extraire(&event.raw).values() {
            v.valeurs().iter().for_each(|v| ajouter(v));
        }
    }
    out
}

/// Rebuilds an event from a tantivy document.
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
    let texte = get_text(F_FIELDS);
    if texte.len() > 2 {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&texte) {
            for (k, v) in map {
                fields.insert(k, FieldValue::from_json(&v));
            }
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

/// Regular expression that accepts `v` in all cases; `*` stands there for any run.
fn motif_sans_casse(v: &str) -> String {
    let mut out = String::new();
    for c in v.chars() {
        let (bas, haut) = (c.to_lowercase().to_string(), c.to_uppercase().to_string());
        if c == '*' {
            out += ".*";
        } else if bas == haut {
            out += &regex::escape(&bas);
        } else {
            out += &format!("({bas}|{haut})");
        }
    }
    format!("({out})")
}

/// Builds the tantivy query for a set of constraints.
fn build_query(schema: &Schema, req: &SearchRequest, rangs: (u64, u64)) -> Box<dyn Query> {
    let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();
    for (field, valeurs) in &req.metadata_any {
        let Ok(f) = schema.get_field(field) else {
            continue;
        };
        let motifs: Vec<String> = valeurs.iter().map(|v| motif_sans_casse(v)).collect();
        // A refused pattern restricts nothing: the caller filters again.
        if let Ok(q) = RegexQuery::from_pattern(&motifs.join("|"), f) {
            clauses.push((Occur::Must, Box::new(q)));
        }
    }
    clauses.extend(requete_de_mots(schema, &req.mots).map(|q| (Occur::Must, q)));
    if let Ok(f) = schema.get_field(F_TIME) {
        let borne = |t: Option<i64>| {
            t.map_or(Bound::Unbounded, |t| {
                Bound::Included(Term::from_field_i64(f, t))
            })
        };
        clauses.push((
            Occur::Must,
            Box::new(FastFieldRangeQuery::new(
                borne(req.earliest),
                borne(req.latest),
            )),
        ));
    }
    if let (Ok(f), true) = (schema.get_field(F_ORDRE), rangs != (0, u64::MAX)) {
        clauses.push((
            Occur::Must,
            Box::new(FastFieldRangeQuery::new(
                Bound::Included(Term::from_field_u64(f, rangs.0)),
                Bound::Excluded(Term::from_field_u64(f, rangs.1)),
            )),
        ));
    }
    Box::new(BooleanQuery::new(clauses))
}

/// Translates a condition on words; `None` if it discards nothing.
fn requete_de_mots(schema: &Schema, mots: &Mots) -> Option<Box<dyn Query>> {
    let tous = |champ: &str, l: &[String]| -> Option<Box<dyn Query>> {
        let f = schema.get_field(champ).ok()?;
        let termes = l.iter().map(|m| {
            let t = Term::from_field_text(f, m);
            let q: Box<dyn Query> = Box::new(TermQuery::new(t, IndexRecordOption::Basic));
            (Occur::Must, q)
        });
        (!l.is_empty()).then(|| Box::new(BooleanQuery::new(termes.collect())) as _)
    };
    match mots {
        Mots::Tout => None,
        Mots::Texte(l) => tous(F_ALL, l),
        // A bucket without this field cannot discard a value.
        Mots::Valeur(l) => {
            let q = [tous(F_VALEURS, l)?, tous(F_ALL, l)?];
            Some(Box::new(BooleanQuery::union(q.into())))
        }
        Mots::Nombre(n) => tous(F_VALEURS, std::slice::from_ref(n)),
        Mots::Meta(champ, motif) => {
            let f = schema.get_field(champ).ok()?;
            let q = RegexQuery::from_pattern(&motif_sans_casse(motif), f).ok()?;
            Some(Box::new(q))
        }
        Mots::Et(l) => {
            let q: Vec<_> = l
                .iter()
                .filter_map(|m| requete_de_mots(schema, m))
                .collect();
            (!q.is_empty()).then(|| Box::new(BooleanQuery::intersection(q)) as _)
        }
        Mots::Ou(l) => {
            let q: Option<Vec<_>> = l.iter().map(|m| requete_de_mots(schema, m)).collect();
            q.map(|q| Box::new(BooleanQuery::union(q)) as _)
        }
    }
}

/// Records the date and address of each document found.
struct Dates;

struct DatesDuSegment {
    segment: SegmentOrdinal,
    dates: tantivy::columnar::Column<i64>,
    trouves: Vec<(i64, DocAddress)>,
}

impl Collector for Dates {
    type Fruit = Vec<(i64, DocAddress)>;
    type Child = DatesDuSegment;

    fn for_segment(
        &self,
        segment: SegmentOrdinal,
        lecteur: &SegmentReader,
    ) -> tantivy::Result<DatesDuSegment> {
        Ok(DatesDuSegment {
            segment,
            dates: lecteur.fast_fields().i64(F_TIME)?,
            trouves: Vec::new(),
        })
    }

    fn requires_scoring(&self) -> bool {
        false
    }

    fn merge_fruits(&self, l: Vec<Self::Fruit>) -> tantivy::Result<Self::Fruit> {
        Ok(l.concat())
    }
}

impl SegmentCollector for DatesDuSegment {
    type Fruit = Vec<(i64, DocAddress)>;

    fn collect(&mut self, doc: DocId, _: Score) {
        let t = self.dates.first(doc).unwrap_or(0);
        self.trouves.push((t, DocAddress::new(self.segment, doc)));
    }

    fn harvest(self) -> Self::Fruit {
        self.trouves
    }
}

/// An event found, not read yet.
struct Repere {
    time: i64,
    /// Rank of the bucket in the list, then place in the bucket: the order of two
    /// events with the same date.
    bucket: usize,
    ordre: u64,
    adresse: DocAddress,
}

/// Keeps the `limite` newest ones, and those with the same date as the last.
fn garder_recents(l: &mut Vec<Repere>, limite: usize) {
    if l.len() > limite {
        let (_, dernier, _) =
            l.select_nth_unstable_by_key(limite - 1, |r| std::cmp::Reverse(r.time));
        let seuil = dernier.time;
        l.retain(|r| r.time >= seuil);
    }
}

/// Sorts the marks from newest to oldest, then by arrival order.
fn ordonner(ouverts: &BTreeMap<usize, (String, Searcher)>, l: &mut [Repere]) {
    let mut ordres: Vec<Vec<Option<tantivy::columnar::Column<u64>>>> = Vec::new();
    for (bucket, (_, chercheur)) in ouverts {
        ordres.resize(*bucket, Vec::new());
        let segments = chercheur.segment_readers().iter();
        ordres.push(
            segments
                .map(|s| s.fast_fields().u64(F_ORDRE).ok())
                .collect(),
        );
    }
    for r in l.iter_mut() {
        let colonne = &ordres[r.bucket][r.adresse.segment_ord as usize];
        let ordre = colonne.as_ref().and_then(|c| c.first(r.adresse.doc_id));
        r.ordre = ordre.unwrap_or(0);
    }
    l.sort_unstable_by_key(|r| (std::cmp::Reverse(r.time), r.bucket, r.ordre, r.adresse));
}

/// Reads events in the order of the marks. `leger`: without their text.
fn lire_reperes(
    ouverts: &BTreeMap<usize, (String, Searcher)>,
    reperes: &[Repere],
    leger: bool,
) -> Result<Vec<Event>> {
    /// Metadata of a segment, if they are there as columns.
    type Colonnes = [Option<(tantivy::columnar::StrColumn, HashMap<u64, String>)>; 3];
    let mut colonnes: HashMap<(usize, SegmentOrdinal), Colonnes> = HashMap::new();
    let mut textes = HashMap::new();
    let mut out = Vec::with_capacity(reperes.len());
    for r in reperes {
        let (index, chercheur) = &ouverts[&r.bucket];
        let cle = (r.bucket, r.adresse.segment_ord);
        let segment = chercheur.segment_reader(r.adresse.segment_ord);
        if leger {
            let c = colonnes.entry(cle).or_insert_with(|| {
                [F_HOST, F_SOURCE, F_SOURCETYPE].map(|n| {
                    let c = segment.fast_fields().str(n).ok()??;
                    Some((c, HashMap::new()))
                })
            });
            let mut lire = |i: usize| -> Option<String> {
                let (c, connus) = c[i].as_mut()?;
                let Some(ord) = c.term_ords(r.adresse.doc_id).next() else {
                    return Some(String::new());
                };
                if let Some(t) = connus.get(&ord) {
                    return Some(t.clone());
                }
                let mut t = String::new();
                c.ord_to_str(ord, &mut t).ok()?;
                connus.insert(ord, t.clone());
                Some(t)
            };
            if let (Some(host), Some(source), Some(sourcetype)) = (lire(0), lire(1), lire(2)) {
                out.push(Event {
                    time: r.time,
                    index: index.clone(),
                    host,
                    source,
                    sourcetype,
                    raw: String::new(),
                    fields: BTreeMap::new(),
                });
                continue;
            }
        }
        let lecteur = match textes.entry(cle) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(segment.get_store_reader(BLOCS_EN_CACHE)?)
            }
        };
        let doc: TantivyDocument = lecteur.get(r.adresse.doc_id)?;
        let mut ev = event_from_document(chercheur.schema(), &doc);
        ev.index = index.clone();
        out.push(ev);
    }
    Ok(out)
}

/// Blocks of texts kept decompressed, per segment and per thread.
const BLOCS_EN_CACHE: usize = 20;

/// The open buckets, and the events found in them.
type Trouves = (BTreeMap<usize, (String, Searcher)>, Vec<Repere>);

impl IndexStore {
    /// The events of a page, in order, without reading them.
    fn reperer(&self, req: &SearchRequest) -> Result<Trouves> {
        let limite = req.limit.max(1);
        let buckets = self.a_chercher(req)?;
        // From newest to oldest: the page fills up without opening the buckets that all
        // precede it.
        let mut ordre: Vec<usize> = (0..buckets.len()).collect();
        ordre.sort_by_key(|i| std::cmp::Reverse(buckets[*i].fin));
        let mut ouverts: BTreeMap<usize, (String, Searcher)> = BTreeMap::new();
        let mut reperes: Vec<Repere> = Vec::new();
        for i in ordre {
            let vise = &buckets[i];
            if reperes.len() >= limite && reperes.iter().all(|r| r.time > vise.fin) {
                break;
            }
            let Some(chercheur) = self.ouvrir_vise(vise) else {
                continue;
            };
            let requete = build_query(chercheur.schema(), req, vise.rangs);
            let trouves = chercheur.search(&requete, &Dates)?;
            reperes.extend(trouves.into_iter().map(|(time, adresse)| Repere {
                time,
                bucket: i,
                ordre: 0,
                adresse,
            }));
            garder_recents(&mut reperes, limite);
            ouverts.insert(i, (vise.index.clone(), chercheur));
        }
        ordonner(&ouverts, &mut reperes);
        Ok((ouverts, reperes))
    }
}

fn lire_en_parallele(
    ouverts: &BTreeMap<usize, (String, Searcher)>,
    reperes: &[Repere],
    leger: bool,
) -> Result<Vec<Event>> {
    let lots =
        crate::parallele::sur_les_lots(reperes, 2_000, |lot| lire_reperes(ouverts, lot, leger));
    let mut out = Vec::with_capacity(reperes.len());
    for lot in lots {
        out.append(&mut lot?);
    }
    Ok(out)
}

impl Backend for IndexStore {
    fn context(&self) -> Option<Arc<Contexte>> {
        self.context.clone()
    }

    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        let (ouverts, reperes) = self.reperer(req)?;
        lire_en_parallele(&ouverts, &reperes, req.leger)
    }

    fn search_par_tranches(
        &self,
        req: &SearchRequest,
        tranche: usize,
        recevoir: &mut dyn FnMut(Vec<Event>) -> Result<bool>,
    ) -> Result<()> {
        let (ouverts, reperes) = self.reperer(req)?;
        if reperes.is_empty() {
            recevoir(Vec::new())?;
        }
        for lot in reperes.chunks(tranche.max(1)) {
            if !recevoir(lire_en_parallele(&ouverts, lot, req.leger)?)? {
                break;
            }
        }
        Ok(())
    }

    fn buckets(&self, req: &SearchRequest, examiner: bool) -> Result<Vec<InfoBucket>> {
        self.commit()?;
        let ens = |l: &[String]| l.iter().cloned().collect::<BTreeSet<_>>();
        let (demandes, permis, interdits) =
            (ens(&req.indexes), ens(&req.permis), ens(&req.interdits));
        let permis = |n: &str| {
            crate::auth::index_permis(&demandes, n)
                && (permis.is_empty() || crate::auth::index_permis(&permis, n))
                && !crate::auth::index_permis(&interdits, n)
        };
        let mut out = Vec::new();
        for (nom, buckets) in self.state.lock().unwrap().iter().filter(|e| permis(e.0)) {
            for b in buckets.iter().filter(|b| {
                b.docs == 0
                    || (req.earliest.is_none_or(|t| b.end_ms >= t)
                        && req.latest.is_none_or(|t| b.start_ms <= t))
            }) {
                out.push(InfoBucket {
                    index: nom.clone(),
                    serveur: "urbex".into(),
                    numero: numero(&b.id),
                    guid: match (b.kind, b.id.splitn(4, '_').nth(3)) {
                        (BucketKind::Hot, _) => self.guid.clone(),
                        (_, g) => g.map(String::from),
                    }
                    .unwrap_or_default(),
                    etat: b.kind.label().into(),
                    chemin: b.path.display().to_string(),
                    debut: b.start_ms,
                    fin: b.end_ms,
                    evenements: b.docs,
                    ..Default::default()
                });
            }
        }
        for b in out.iter_mut().filter(|b| b.evenements > 0) {
            let chemin = Path::new(&b.chemin);
            b.octets = taille(chemin);
            let date = std::fs::metadata(chemin).and_then(|m| m.modified()).ok();
            b.modifie = date
                .and_then(|d| d.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            if let Ok(n) = Index::open_in_dir(chemin)
                .map_err(Into::into)
                .and_then(|i| distincts(&i))
            {
                b.distincts = n;
            }
            if examiner {
                b.degat = degat(chemin);
            }
        }
        Ok(out)
    }

    fn compter(&self, d: &DemandeDeComptes) -> Result<Option<Vec<Compte>>> {
        self.comptes(d)
    }

    fn resumes(&self, req: &SearchRequest, empreinte: &str) -> Result<Vec<ResumeDeBucket>> {
        self.resumes_des_buckets(req, empreinte)
    }

    /// Adds events to a summary index (collect command).
    fn collect(&self, index: &str, events: &[Event]) -> Result<()> {
        if !nom_sur(index) {
            return Err(anyhow::anyhow!("nom d index invalide : {index}"));
        }
        for e in events {
            let mut copie = e.clone();
            copie.index = index.to_string();
            if copie.raw.is_empty() {
                // An aggregation result has no raw text: a readable text is composed for full-text
                // search.
                copie.raw = copie
                    .fields
                    .iter()
                    .filter(|(nom, _)| !nom.starts_with('_'))
                    .map(|(nom, v)| format!("{nom}={}", v.to_text()))
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            self.write_event(index, &copie)?;
        }
        self.commit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test directory, under the build directory (never /tmp).
    pub(super) fn test_dir(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-index")
            .join(name)
    }

    fn sample_event() -> Event {
        Event {
            time: 1_466_784_663_404,
            index: "main".into(),
            host: "web01".into(),
            source: "access.log".into(),
            sourcetype: "access".into(),
            raw: "127.0.0.1 - mm GET /index.html 200".into(),
            fields: BTreeMap::new(),
        }
    }

    pub(super) fn compter(store: &IndexStore) -> usize {
        let req = SearchRequest {
            indexes: vec!["main".into()],
            limit: 100_000,
            ..Default::default()
        };
        store.search(&req).unwrap().len()
    }

    #[test]
    fn un_writer_tombe_ne_perd_aucun_evenement() {
        let dir = test_dir("writer-tombe");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        for _ in 0..5 {
            store.write_event("main", &sample_event()).unwrap();
        }
        // The writer disappears with its five uncommitted events.
        store.state.lock().unwrap().get_mut("main").unwrap()[0].abandonner_writer();
        store.write_event("main", &sample_event()).unwrap();
        assert_eq!(compter(&store), 6);
        // Goes down right after a commit: nothing is written twice.
        store.state.lock().unwrap().get_mut("main").unwrap()[0].abandonner_writer();
        store.write_event("main", &sample_event()).unwrap();
        assert_eq!(compter(&store), 7);
        // Goes down with an event received after the last successful commit.
        store.write_event("main", &sample_event()).unwrap();
        store.state.lock().unwrap().get_mut("main").unwrap()[0].abandonner_writer();
        assert_eq!(compter(&store), 8);
    }

    #[test]
    fn la_lecture_par_tranches_rend_la_meme_page() {
        let dir = test_dir("tranches");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        for i in 0..25 {
            let mut e = sample_event();
            // Several events share a millisecond, across the edge of the page.
            e.time += i / 4;
            e.raw = format!("evenement {i}");
            store.write_event("main", &e).unwrap();
        }
        store.commit().unwrap();
        let req = SearchRequest {
            limit: 10,
            ..Default::default()
        };
        let textes = |l: &[Event]| l.iter().map(|e| e.raw.clone()).collect::<Vec<_>>();
        let page = textes(&store.search(&req).unwrap());
        let mut tranches = Vec::new();
        store
            .search_par_tranches(&req, 3, &mut |l| {
                assert!(l.len() <= 3);
                tranches.extend(textes(&l));
                Ok(true)
            })
            .unwrap();
        assert_eq!(tranches, page);
        // Stops when told to.
        let mut recues = 0;
        store
            .search_par_tranches(&req, 3, &mut |_| {
                recues += 1;
                Ok(false)
            })
            .unwrap();
        assert_eq!(recues, 1);
    }

    /// Hot bucket of `main`.
    fn hot(state: &mut HashMap<String, Vec<Bucket>>) -> &mut Bucket {
        let l = state.get_mut("main").unwrap();
        l.iter_mut().find(|b| b.kind == BucketKind::Hot).unwrap()
    }

    #[test]
    fn un_commit_enregistre_malgre_l_erreur_n_est_pas_rejoue() {
        let dir = test_dir("commit-ambigu");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &sample_event()).unwrap();
        {
            let mut state = store.state.lock().unwrap();
            let bucket = hot(&mut state);
            bucket.envoyer_lot().unwrap();
            let suivant = bucket.marque_suivante();
            let mut commit = bucket.writer.as_mut().unwrap().prepare_commit().unwrap();
            commit.set_payload(&suivant);
            commit.commit().unwrap();
            // The error occurs after the commit is written.
            bucket.abandonner_writer();
        }
        assert_eq!(compter(&store), 1);
        store.write_event("main", &sample_event()).unwrap();
        assert_eq!(compter(&store), 2);
    }

    /// Copies the directory as a brutal stop would leave it.
    fn photographier(dir: &Path, vers: &Path) {
        std::fs::create_dir_all(vers).unwrap();
        for f in std::fs::read_dir(dir).unwrap().flatten() {
            let cible = vers.join(f.file_name());
            if f.path().is_dir() {
                photographier(&f.path(), &cible);
            } else if !f.file_name().to_string_lossy().ends_with(".lock") {
                std::fs::copy(f.path(), cible).unwrap();
            }
        }
    }

    #[test]
    fn un_arret_brutal_se_rattrape_par_le_journal() {
        let dir = test_dir("journal");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(dir.join("a"), BucketConfig::default()).unwrap();
        let mut e = sample_event();
        e.fields.insert("n".into(), FieldValue::Num(1.5));
        for i in 0..3 {
            e.raw = format!("n{i}");
            store.write_event("main", &e).unwrap();
        }
        store.commit().unwrap();
        for i in 3..10 {
            e.raw = format!("n{i}");
            store.write_event("main", &e).unwrap();
        }
        store.mettre_a_l_abri().unwrap();
        // Lost with the memory of the process.
        e.raw = "n10".into();
        store.write_event("main", &e).unwrap();
        photographier(&dir.join("a"), &dir.join("b"));
        // A write cut short leaves an unreadable end.
        let journal = dir.join("b/main/db/hot_quar_v1_1/journal.2");
        let mut octets = std::fs::read(&journal).unwrap();
        let entier = octets.clone();
        octets.extend_from_slice(&entier[..50]);
        std::fs::write(&journal, octets).unwrap();

        let lire = |store: &IndexStore| -> Vec<Event> {
            let limit = 100;
            let req = SearchRequest {
                limit,
                ..Default::default()
            };
            store.search(&req).unwrap()
        };
        for _ in 0..2 {
            let copie = IndexStore::open(dir.join("b"), BucketConfig::default()).unwrap();
            let l = lire(&copie);
            let bruts: Vec<&str> = l.iter().map(|e| e.raw.as_str()).collect();
            let attendus: Vec<String> = (0..10).map(|i| format!("n{i}")).collect();
            assert_eq!(bruts, attendus, "tout, une fois, dans l'ordre d'arrivee");
            assert_eq!(l[9].fields["n"], FieldValue::Num(1.5));
            assert_eq!(copie.bucket_summary("main")[0].4, 10);
            assert!(!journal.exists());
        }
        // A second process does not touch the journal of the first.
        let autre = IndexStore::open(dir.join("a"), BucketConfig::default()).unwrap();
        assert_eq!(lire(&autre).len(), 3);
        assert_eq!(lire(&store).len(), 11);
        assert_eq!(lire(&autre).len(), 11);
        // The lock released, it writes after, and the first sees it.
        store.commit_et_liberer().unwrap();
        autre.write_event("main", &e).unwrap();
        autre.commit_et_liberer().unwrap();
        store.write_event("main", &e).unwrap();
        assert_eq!(lire(&store).len(), 13);
        assert_eq!(store.bucket_summary("main")[0].4, 13);
    }

    #[test]
    fn un_index_d_avant_le_journal_repond_pareil() {
        let dir = test_dir("avant-journal");
        let _ = std::fs::remove_dir_all(&dir);
        let chemin = dir.join("main/db/hot_v1_1");
        std::fs::create_dir_all(&chemin).unwrap();
        // As the previous version wrote it: no arrival rank, and some token in the index
        // metadata.
        let mut champs = serde_json::to_value(build_schema()).unwrap();
        champs
            .as_array_mut()
            .unwrap()
            .retain(|c| c["name"] != F_ORDRE);
        let schema: Schema = serde_json::from_value(champs).unwrap();
        let index = Index::create_in_dir(&chemin, schema.clone()).unwrap();
        let mut w: IndexWriter = index.writer_with_num_threads(1, 50_000_000).unwrap();
        for i in 0..5 {
            let e = event_at(&format!("n{i}"), 1_000);
            w.add_document(build_document(&schema, &e).unwrap())
                .unwrap();
        }
        let mut commit = w.prepare_commit().unwrap();
        commit.set_payload("18c2f3a9b7d4e610");
        commit.commit().unwrap();
        w.wait_merging_threads().unwrap();

        let bruts = |store: &IndexStore| -> Vec<String> {
            let req = SearchRequest {
                limit: 100,
                ..Default::default()
            };
            let l = store.search(&req).unwrap();
            l.into_iter().map(|e| e.raw).collect()
        };
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        assert_eq!(bruts(&store), ["n0", "n1", "n2", "n3", "n4"]);
        assert_eq!(store.bucket_summary("main")[0].4, 5);
        // It goes on receiving, with a journal, then rolls.
        store.write_event("main", &event_at("n5", 2_000)).unwrap();
        store.mettre_a_l_abri().unwrap();
        drop(store);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &event_at("n6", 3_000)).unwrap();
        store.roll("main").unwrap();
        let attendu = ["n6", "n5", "n0", "n1", "n2", "n3", "n4"];
        assert_eq!(bruts(&store), attendu);
    }

    /// Raw texts of an index, from oldest to newest, and its buckets.
    fn contenu(store: &IndexStore, index: &str) -> (Vec<String>, Vec<(i64, i64, u64)>) {
        let req = SearchRequest {
            indexes: vec![index.into()],
            limit: 100_000,
            ..Default::default()
        };
        let mut l = store.search(&req).unwrap();
        l.sort_by_key(|e| e.time);
        let req = SearchRequest { limit: 0, ..req };
        let b = store.buckets(&req, false).unwrap();
        let mut b: Vec<_> = b.iter().map(|b| (b.debut, b.fin, b.evenements)).collect();
        b.sort_unstable();
        (l.into_iter().map(|e| e.raw).collect(), b)
    }

    #[test]
    fn un_lot_s_ecrit_comme_ses_evenements_un_par_un() {
        // Sawtooth dates, gaps that make the bucket roll.
        let jour = 86_400_000;
        let debut = crate::time::now_millis() - 450 * jour;
        let mut l: Vec<Event> = (0..400)
            .map(|i| {
                event_at(
                    &format!("n{i}"),
                    debut + (i % 7) * 1_000 + i / 90 * 100 * jour,
                )
            })
            .collect();
        for e in l.iter_mut().skip(150).step_by(3) {
            e.index = "autre".into();
        }
        let ouvrir = |nom: &str| {
            let dir = test_dir(nom);
            let _ = std::fs::remove_dir_all(&dir);
            IndexStore::open(dir, BucketConfig::default()).unwrap()
        };
        let (seuls, lots) = (ouvrir("seuls"), ouvrir("lots"));
        for e in &l {
            seuls.write_event(&e.index, e).unwrap();
        }
        for lot in l.chunks(130) {
            lots.write(lot).unwrap();
        }
        for index in ["main", "autre"] {
            let attendu = contenu(&seuls, index);
            assert!(
                attendu.1.len() > 2,
                "le bucket doit rouler : {:?}",
                attendu.1
            );
            assert_eq!(contenu(&lots, index), attendu, "{index}");
        }
        // A refusal says where to resume.
        let mut faux = l[..10].to_vec();
        faux[7].index = "../x".into();
        assert_eq!(lots.write(&faux).unwrap_err().ecrits, 7);
    }

    #[test]
    fn un_bloc_du_journal_se_relit_en_entier_ou_pas_du_tout() {
        let dir = test_dir("blocs");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(dir.join("a"), BucketConfig::default()).unwrap();
        let l: Vec<Event> = (0..100).map(|i| event_at(&format!("n{i}"), i)).collect();
        store.write(&l[..99]).unwrap();
        store.write(&l[99..]).unwrap();
        store.mettre_a_l_abri().unwrap();
        photographier(&dir.join("a"), &dir.join("b"));
        photographier(&dir.join("a"), &dir.join("c"));
        let bruts: Vec<&str> = l.iter().map(|e| e.raw.as_str()).collect();
        let copie = IndexStore::open(dir.join("b"), BucketConfig::default()).unwrap();
        assert_eq!(contenu(&copie, "main").0, bruts);
        // A damaged byte discards its block and what follows, without inventing anything.
        let hot = dir.join("c/main/db/hot_quar_v1_1");
        let journal = hot.join(format!("journal.{}", journal::presents(&hot)[0]));
        let mut octets = std::fs::read(&journal).unwrap();
        let milieu = octets.len() / 2;
        octets[milieu] ^= 0x55;
        std::fs::write(&journal, octets).unwrap();
        let copie = IndexStore::open(dir.join("c"), BucketConfig::default()).unwrap();
        let lus = contenu(&copie, "main").0;
        assert!(!lus.is_empty() && lus.len() < 100, "{}", lus.len());
        assert_eq!(lus, bruts[..lus.len()]);
    }

    #[test]
    fn un_fort_debit_garde_tout_et_l_ordre_d_arrivee() {
        let dir = test_dir("debit");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        // Enough to go to several threads; the writer goes down there once.
        let total = 2 * MAX_EN_ATTENTE as usize + 1_234;
        for i in 0..total {
            let e = event_at(&format!("n{i}"), 1_000 + i as i64 / 1_000);
            store.write_event("main", &e).unwrap();
            if i == total - 20_000 {
                hot(&mut store.state.lock().unwrap()).abandonner_writer();
            }
        }
        let attendu = fils_d_indexation();
        assert_eq!(hot(&mut store.state.lock().unwrap()).fils, attendu);
        let req = SearchRequest {
            limit: total,
            ..Default::default()
        };
        let mut l = store.search(&req).unwrap();
        assert_eq!(l.len(), total);
        l.sort_by_key(|e| e.time);
        assert!(l.iter().enumerate().all(|(i, e)| e.raw == format!("n{i}")));
    }

    /// A missed commit puts its segments into tantivy's memory; a merge that ends
    /// afterwards records them, under the old journal number.
    #[test]
    fn un_commit_manque_puis_enregistre_par_une_fusion_n_est_pas_rejoue() {
        // From the first commit of the bucket, then with commits before it.
        for avant in [0, 1, 3] {
            let dir = test_dir(&format!("commit-par-fusion-{avant}"));
            let _ = std::fs::remove_dir_all(&dir);
            let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
            for _ in 0..avant {
                store.write_event("main", &sample_event()).unwrap();
                store.commit().unwrap();
            }
            for _ in 0..5 {
                store.write_event("main", &sample_event()).unwrap();
            }
            {
                let mut state = store.state.lock().unwrap();
                let b = hot(&mut state);
                let ancien = b.index.load_metas().unwrap().payload;
                let marque = b.marque_suivante();
                let (meta, copie) = (b.path.join("meta.json"), b.path.join("meta.copie"));
                // A folder in its place: `meta.json` cannot be replaced.
                std::fs::rename(&meta, &copie).unwrap();
                std::fs::create_dir(&meta).unwrap();
                b.envoyer_lot().unwrap();
                let w = b.writer.as_mut().unwrap();
                let mut commit = w.prepare_commit().unwrap();
                commit.set_payload(&marque);
                assert!(commit.commit().is_err());
                std::fs::remove_dir(&meta).unwrap();
                std::fs::rename(&copie, &meta).unwrap();
                if avant > 0 {
                    let l = b.index.searchable_segment_ids().unwrap();
                    b.writer.as_mut().unwrap().merge(&l).wait().unwrap();
                    let metas = b.index.load_metas().unwrap();
                    assert_eq!(metas.payload, ancien);
                    let n: u32 = metas.segments.iter().map(|s| s.num_docs()).sum();
                    assert_eq!(n, avant + 5);
                } else {
                    // Nothing is noted yet: the effect of the merge, without it.
                    let w = b.writer.as_mut().unwrap();
                    w.prepare_commit().unwrap().commit().unwrap();
                    assert_eq!(b.index.load_metas().unwrap().payload, None);
                }
                b.abandonner_writer();
            }
            // Even after a brutal stop: only the disk counts.
            let photo = test_dir(&format!("commit-par-fusion-{avant}-photo"));
            let _ = std::fs::remove_dir_all(&photo);
            photographier(&dir, &photo);
            let releve = IndexStore::open(&photo, BucketConfig::default()).unwrap();
            for s in [&store, &releve] {
                assert_eq!(compter(s), avant as usize + 5);
                s.write_event("main", &sample_event()).unwrap();
                assert_eq!(compter(s), avant as usize + 6);
            }
        }
    }

    #[test]
    fn la_reprise_lit_les_marques_de_chaque_version() {
        let dir = test_dir("marques");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lire = |m: Option<&str>, docs| journal::reprise(m, &dir, docs);
        assert_eq!(lire(Some(&journal::marque(7, 40)), 40), (7, 0));
        assert_eq!(lire(Some(&journal::marque(7, 40)), 45), (7, 5));
        // Before the number of documents, then before the journal.
        assert_eq!(lire(Some("journal 7"), 45), (7, 0));
        assert_eq!(lire(Some("jeton 7"), 45), (0, 0));
        assert_eq!(lire(None, 45), (0, 0));
        assert_eq!(lire(None, 0), (1, 0));
        // A journal 0 left by a previous version is read entirely.
        std::fs::write(dir.join("journal.0"), "").unwrap();
        assert_eq!(lire(None, 0), (0, 0));
        assert_eq!(lire(None, 45), (0, 0));
        std::fs::rename(dir.join("journal.0"), dir.join("journal.1")).unwrap();
        assert_eq!(lire(None, 5), (1, 5));
    }

    #[test]
    fn des_commits_rapproches_ne_tuent_pas_le_writer() {
        let dir = test_dir("commits-rapproches");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        for i in 0..2_000 {
            store.write_event("main", &sample_event()).unwrap();
            if i % 50 == 0 {
                store.commit().unwrap();
            }
        }
        assert_eq!(compter(&store), 2_000);
    }

    #[test]
    fn un_nom_d_index_ne_sort_pas_de_la_racine() {
        let dir = test_dir("nom-invalide");
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        assert!(store.write_event("../ailleurs", &sample_event()).is_err());
    }

    #[test]
    fn ecrit_puis_relit_un_evenement() {
        let dir = test_dir("ecriture");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &sample_event()).unwrap();
        store.commit().unwrap();

        let req = SearchRequest {
            indexes: vec!["main".into()],
            mots: Mots::Texte(vec!["index".into()]),
            limit: 10,
            ..Default::default()
        };
        let out = store.search(&req).unwrap();
        assert_eq!(out.len(), 1, "un evenement doit etre relu");
        assert_eq!(out[0].host, "web01");
        assert_eq!(out[0].time, 1_466_784_663_404);
    }

    /// Reads an index page by page.
    fn tout_lire(store: &IndexStore, mut req: SearchRequest) -> Vec<Event> {
        let mut out: Vec<Event> = Vec::new();
        loop {
            let page = store.search(&req).unwrap();
            let Some(dernier) = page.last() else {
                return out;
            };
            req.latest = Some(dernier.time - 1);
            out.extend(page);
        }
    }

    #[test]
    fn les_pages_se_suivent_du_plus_recent_au_plus_ancien() {
        let dir = test_dir("pages");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        // Three overlapping buckets, and shared dates.
        for b in 0..3 {
            for i in 0..40 {
                let e = event_at(&format!("n{b}x{i}"), 1_000 * b + i / 4 * 100);
                store.write_event("main", &e).unwrap();
            }
            store.commit().unwrap();
            if b < 2 {
                store.roll("main").unwrap();
            }
        }
        for limit in [1, 7, 50, 120, 500] {
            let req = SearchRequest {
                limit,
                ..Default::default()
            };
            let premiere = store.search(&req).unwrap();
            assert!(premiere.len() >= limit.min(120));
            assert_eq!(premiere[0].time, 2_900);
            let tous = tout_lire(&store, req);
            assert!(tous.is_sorted_by_key(|e| std::cmp::Reverse(e.time)));
            let distincts: HashSet<&String> = tous.iter().map(|e| &e.raw).collect();
            assert_eq!((tous.len(), distincts.len()), (120, 120), "limite {limit}");
        }
        // Without the text, the same events.
        let leger = SearchRequest {
            limit: 7,
            leger: true,
            ..Default::default()
        };
        let l = tout_lire(&store, leger);
        assert_eq!(l.len(), 120);
        assert!(l.iter().all(|e| e.host == "web01" && e.index == "main"));
    }

    #[test]
    fn une_valeur_se_cherche_sous_toutes_ses_ecritures() {
        let dir = test_dir("valeurs");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        let mut indexe = event_at("texte", 1);
        let region = FieldValue::Str("eu-ouest".into());
        indexe.fields.insert("region".into(), region);
        store.write_event("main", &indexe).unwrap();
        for raw in [
            "a=200.0",
            "a=200",
            "a=2e2",
            r#"{"nom":"caf\u00e9 noir"}"#,
            "a=2000",
        ] {
            store.write_event("main", &event_at(raw, 2)).unwrap();
        }
        store.commit().unwrap();
        let n = |mots: Mots| {
            let req = SearchRequest {
                mots,
                limit: 100,
                ..Default::default()
            };
            store.search(&req).unwrap().len()
        };
        let mots = |l: &[&str]| l.iter().map(|m| m.to_string()).collect::<Vec<_>>();
        assert_eq!(n(Mots::Valeur(mots(&["eu", "ouest"]))), 1);
        assert_eq!(n(Mots::Texte(mots(&["eu"]))), 0);
        assert_eq!(n(Mots::Valeur(mots(&["café", "noir"]))), 1);
        let deux_cents = [Mots::Valeur(mots(&["200"])), Mots::Nombre("200".into())];
        assert_eq!(n(Mots::Ou(deux_cents.into())), 3);
        let meta = |m: &str| Mots::Meta("sourcetype".into(), m.into());
        assert_eq!(n(meta("S*")), 6);
        assert_eq!(n(meta("autre")), 0);
        // A branch that discards nothing cancels the others.
        assert_eq!(n(Mots::Ou(vec![Mots::Tout, Mots::Texte(mots(&["eu"]))])), 6);
    }

    /// Creates a bucket as a previous version wrote it.
    pub(super) fn remplir(dir: &Path, schema: Schema, events: &[Event]) {
        let index = Index::create_in_dir(dir, schema.clone()).unwrap();
        let mut w: IndexWriter = index.writer_with_num_threads(1, 50_000_000).unwrap();
        for e in events {
            w.add_document(build_document(&schema, e).unwrap()).unwrap();
        }
        w.commit().unwrap();
        w.wait_merging_threads().unwrap();
    }

    #[test]
    fn un_bucket_d_avant_les_valeurs_reste_lisible() {
        let dir = test_dir("ancien-schema");
        let _ = std::fs::remove_dir_all(&dir);
        let hot = dir.join("main/db/hot_v1_1");
        std::fs::create_dir_all(&hot).unwrap();
        // The schema of then: neither values, nor metadata as columns.
        let mut sb = Schema::builder();
        sb.add_i64_field(F_TIME, NumericOptions::default().set_stored().set_fast());
        for nom in [F_HOST, F_SOURCE, F_SOURCETYPE] {
            sb.add_text_field(nom, tantivy::schema::STRING | tantivy::schema::STORED);
        }
        sb.add_text_field(F_ALL, tantivy::schema::TEXT);
        sb.add_text_field(F_RAW, tantivy::schema::STORED);
        sb.add_text_field(F_FIELDS, tantivy::schema::STORED);
        let l = ["a=200.0", "a=300"].map(|raw| event_at(raw, 1));
        remplir(&hot, sb.build(), &l);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        let req = SearchRequest {
            mots: Mots::Valeur(vec!["200".into()]),
            leger: true,
            limit: 10,
            ..Default::default()
        };
        let l = store.search(&req).unwrap();
        assert_eq!(l.len(), 2, "rien n'est ecarte a tort");
        assert_eq!(l[0].host, "web01");
    }

    #[test]
    fn filtre_par_metadonnee() {
        let dir = test_dir("metadonnee");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &sample_event()).unwrap();
        store.commit().unwrap();

        let req = SearchRequest {
            indexes: vec!["main".into()],
            metadata_any: vec![("host".into(), vec!["web01".into()])],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 1);

        let req = SearchRequest {
            indexes: vec!["main".into()],
            metadata_any: vec![("host".into(), vec!["autre".into()])],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 0);
    }

    pub(super) fn event_at(raw: &str, time: i64) -> Event {
        Event {
            time,
            index: "main".into(),
            host: "web01".into(),
            source: "src".into(),
            sourcetype: "st".into(),
            raw: raw.into(),
            fields: BTreeMap::new(),
        }
    }

    #[test]
    fn le_or_elargit_la_recherche() {
        let dir = test_dir("or");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store
            .write_event("main", &event_at("alpha", 1_000))
            .unwrap();
        store.write_event("main", &event_at("beta", 2_000)).unwrap();
        store
            .write_event("main", &event_at("gamma", 3_000))
            .unwrap();
        store.commit().unwrap();

        // Two groups: one OR the other.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            mots: Mots::Ou(vec![
                Mots::Texte(vec!["alpha".into()]),
                Mots::Texte(vec!["beta".into()]),
            ]),
            limit: 10,
            ..Default::default()
        };
        let out = store.search(&req).unwrap();
        assert_eq!(out.len(), 2, "alpha ou beta");

        // A single group: both terms accumulate.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            mots: Mots::Texte(vec!["alpha".into(), "beta".into()]),
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 0, "alpha ET beta");
    }

    #[test]
    fn le_filtre_temporel_ecarte_les_evenements_hors_bornes() {
        let dir = test_dir("temps");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store
            .write_event("main", &event_at("ancien", 1_000))
            .unwrap();
        store
            .write_event("main", &event_at("recent", 9_000))
            .unwrap();
        store.commit().unwrap();

        let req = SearchRequest {
            indexes: vec!["main".into()],
            earliest: Some(5_000),
            limit: 10,
            ..Default::default()
        };
        let out = store.search(&req).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].raw, "recent");
    }

    #[test]
    fn roulement_cree_un_bucket_chaud_et_un_chaud_archives() {
        let dir = test_dir("roulement");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &sample_event()).unwrap();
        store.roll("main").unwrap();
        store.commit().unwrap();

        let buckets = store.bucket_summary("main");
        assert_eq!(buckets.len(), 2, "un bucket warm et un bucket hot");
        let hot = buckets.iter().filter(|b| b.1 == "hot").count();
        let warm = buckets.iter().filter(|b| b.1 == "warm").count();
        assert_eq!(hot, 1);
        assert_eq!(warm, 1);

        // The event remains searchable after rolling.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 1);
    }

    #[test]
    fn dbinspect_decrit_les_buckets() {
        use crate::langage::{executer, Periode};
        let dir = test_dir("dbinspect");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        // 1970-01-02: a warm bucket on the day, then a hot bucket.
        let mut e = sample_event();
        for (i, t) in [90_000_000, 93_600_000].into_iter().enumerate() {
            e.time = t;
            e.host = format!("h{i}");
            store.write_event("main", &e).unwrap();
        }
        store.roll("main").unwrap();
        e.time = 172_800_000;
        store.write_event("main", &e).unwrap();
        store.write_event("_internal", &e).unwrap();
        store.ensure_index("vide").unwrap();
        let entre = |q: &str, earliest, latest| {
            let r = executer(&store, q, Periode { earliest, latest }, 1000).unwrap();
            let ligne = |l| {
                let v = r.champs.iter().map(|c| match r.json(l, c) {
                    Value::Null => "-".to_string(),
                    v => v.as_str().map_or(v.to_string(), String::from),
                });
                v.collect::<Vec<_>>().join("|")
            };
            r.lignes.iter().map(ligne).collect::<Vec<_>>()
        };
        let jouer = |q: &str| entre(q, None, None);
        let champs =
            "table index id state startEpoch endEpoch eventCount hostCount bucketId tsidxState";
        assert_eq!(
            jouer(&format!("| dbinspect index=* | {champs}")),
            [
                "_internal|1|hot|172800|172800|1|1|_internal~1~|full",
                "main|1|warm|90000|93600|2|2|main~1~|full",
                "main|2|hot|172800|172800|1|1|main~2~|full",
            ]
        );
        assert_eq!(jouer("| dbinspect | stats count by index"), ["main|2"]);
        assert_eq!(
            jouer("| dbinspect index=MA* timeformat=x | stats count by modTime"),
            ["x|2"]
        );
        assert_eq!(jouer("| dbinspect index=main | where sizeOnDiskMB>0 AND match(path, \"main\") | stats count"), ["2"]);
        assert_eq!(jouer("| dbinspect index=absent"), [""; 0]);
        assert_eq!(jouer("| dbinspect index=vide"), [""; 0]);
        // Both bounds are included.
        assert_eq!(
            entre("| dbinspect | table id", Some(0.0), Some(172_799.0)),
            ["1"]
        );
        assert_eq!(
            entre("| dbinspect span=1d", Some(100.0), Some(172_800.0)),
            [
                "86400|1|1970-01-01T00:00:00.000+00:00|-",
                "86400|1|1970-01-01T00:01:40.000+00:00|-",
                "86400|1|1970-01-03T00:00:00.000+00:00|1",
            ]
        );
        assert_eq!(
            entre("| dbinspect span=12h", Some(43_200.0), Some(180_000.0)),
            [
                "43200|1970-01-01T12:00:00.000+00:00|-|-",
                "43200|1970-01-02T00:00:00.000+00:00|-|1",
                "43200|1970-01-02T12:00:00.000+00:00|-|-",
                "43200|1970-01-03T00:00:00.000+00:00|2|-",
                "-|1970-01-03T02:00:00.000+00:00|-|-",
            ]
        );
        assert_eq!(jouer("| dbinspect corruptonly=t"), [""; 0]);
        // A modified file no longer has the right checksum.
        let warm = &store.immutable_buckets()[0].2;
        let f = std::fs::read_dir(warm).unwrap().flatten();
        let f = f
            .map(|f| f.path())
            .find(|f| f.extension().is_some_and(|x| x == "store"));
        let f = f.unwrap();
        let mut octets = std::fs::read(&f).unwrap();
        octets[0] ^= 0xff;
        std::fs::write(&f, octets).unwrap();
        let l = jouer("| dbinspect corruptonly=t | table id corruptReason");
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].starts_with("1|Invalid checksum: "), "{l:?}");
    }

    #[test]
    fn les_noms_qui_sortent_de_la_racine_sont_refuses() {
        assert!(nom_sur("main"));
        assert!(nom_sur("web_2026-01"));
        assert!(!nom_sur(".."));
        assert!(!nom_sur("."));
        assert!(!nom_sur("a/b"));
        assert!(!nom_sur("a\\b"));
        assert!(!nom_sur(""));

        let dir = test_dir("noms-surs");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        // A trapped archive or a bucket identifier that goes up must not touch any
        // directory.
        assert!(store
            .receive_bucket("main", "..", b"UPAK1\0\0\0\0")
            .is_err());
        assert!(store.receive_bucket("../evade", "b", b"x").is_err());
        assert!(!store.delete_index("..").unwrap());
        assert!(dir.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn un_champ_multi_valeur_survit_a_l_index() {
        let dir = test_dir("multi");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        let mut e = sample_event();
        e.fields.insert(
            "tags".to_string(),
            FieldValue::Multi(vec![
                FieldValue::Str("alpha".into()),
                FieldValue::Str("beta".into()),
            ]),
        );
        store.write_event("main", &e).unwrap();
        store.commit().unwrap();

        let req = SearchRequest {
            indexes: vec!["main".into()],
            mots: Mots::Texte(vec!["index".into()]),
            limit: 10,
            ..Default::default()
        };
        let out = store.search(&req).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field("tags"), Some(e.fields["tags"].clone()));
        assert_eq!(out[0].field_text("tags").as_deref(), Some("alpha\nbeta"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_ecrit_dans_un_index_de_resume() {
        let dir = test_dir("collect");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &sample_event()).unwrap();
        store.commit().unwrap();

        let jouer = |q: &str| {
            crate::langage::executer(&store, q, crate::langage::Periode::lire("", ""), 10)
        };
        let out = jouer("search index=main | eval total=42 | collect index=resume").unwrap();
        // The flow goes through collect unchanged.
        assert_eq!(out.lignes.len(), 1);

        let req = SearchRequest {
            indexes: vec!["resume".into()],
            mots: Mots::Texte(vec!["index".into()]),
            limit: 10,
            ..Default::default()
        };
        let resume = store.search(&req).unwrap();
        assert_eq!(resume.len(), 1);
        assert_eq!(resume[0].index, "resume");
        assert_eq!(resume[0].field_num("total"), Some(42.0));
        assert_eq!(resume[0].raw, sample_event().raw);

        // A dangerous index name is refused.
        let err = jouer("search index=main | collect index=\"../evade\"").unwrap_err();
        assert!(err.to_string().contains("invalide"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn un_bucket_replique_peut_etre_remplace_puis_supprime() {
        let dir = test_dir("replique");
        let _ = std::fs::remove_dir_all(&dir);
        let source = IndexStore::open(dir.join("source"), BucketConfig::default()).unwrap();
        let recent = event_at("x", crate::time::now_millis());
        source.write_event("main", &recent).unwrap();
        source.roll("main").unwrap();
        source.commit().unwrap();
        let buckets = source.immutable_buckets();
        assert_eq!(buckets.len(), 1);
        let (index, id, path) = &buckets[0];
        let archive = crate::cluster::pack_dir(path).unwrap();

        let dest = IndexStore::open(dir.join("dest"), BucketConfig::default()).unwrap();
        dest.receive_bucket(index, id, &archive).unwrap();
        // A copy is only searched if the manager says it is primary.
        assert_eq!(compter(&dest), 0);
        // The manager knew nothing of it: it still waits.
        dest.set_secondaires(&[], []);
        assert_eq!(compter(&dest), 0);
        dest.set_secondaires(&dest.bucket_ids(), []);
        assert_eq!(compter(&dest), 1);
        drop(dest);
        let dest = IndexStore::open(dir.join("dest"), BucketConfig::default()).unwrap();
        assert_eq!(compter(&dest), 0);
        assert_eq!(dest.bucket_ids(), vec![(index.clone(), id.clone())]);
        // A second send replaces the copy without error or duplicate.
        dest.receive_bucket(index, id, &archive).unwrap();
        assert_eq!(dest.bucket_ids().len(), 1);
        assert_eq!(dest.immutable_buckets().len(), 1);

        // A local hot bucket cannot be removed; the copy can.
        dest.write_event("main", &sample_event()).unwrap();
        let hot = dest
            .bucket_summary("main")
            .into_iter()
            .find(|b| b.1 == "hot")
            .unwrap()
            .0;
        assert!(dest.remove_bucket("main", &hot).is_err());
        assert!(dest.remove_bucket(index, id).unwrap());
        assert!(!dest.remove_bucket(index, id).unwrap());
        assert!(dest.immutable_buckets().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn la_retention_suit_indexes_conf() {
        let dir = test_dir("retention");
        let _ = std::fs::remove_dir_all(&dir);
        let gel = dir.join("gel");
        let cfg = IndexConfig {
            max_warm: 1,
            frozen_secs: 1000,
            frozen_dir: Some(gel.clone()),
            ..IndexConfig::defaut("main", &dir)
        };
        let mut store = IndexStore::open_with(
            &dir,
            BucketConfig::default(),
            HashMap::from([("main".to_string(), cfg)]),
        )
        .unwrap();
        store.set_guid("G".into());
        let s = crate::time::now_millis() / 1000;
        for age in [5000, 300, 200] {
            store
                .write_event("main", &event_at("x", (s - age) * 1000))
                .unwrap();
            store
                .write_event("main", &event_at("y", (s - age - 10) * 1000))
                .unwrap();
            store.roll("main").unwrap();
        }
        // Rolling an empty bucket does nothing.
        store.roll("main").unwrap();
        store.age_buckets("main").unwrap();
        let mut l: Vec<_> = store
            .bucket_summary("main")
            .into_iter()
            .map(|b| (b.1, b.0))
            .collect();
        l.sort();
        assert_eq!(
            l,
            [
                ("cold", format!("{}_{}_2_G", s - 300, s - 310)),
                ("hot", "hot_v1_4".to_string()),
                ("warm", format!("{}_{}_3_G", s - 200, s - 210)),
            ]
        );
        assert!(gel
            .join(format!("db_{}_{}_1_G", s - 5000, s - 5010))
            .is_dir());
        assert_eq!(compter(&store), 4);
        drop(store);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        assert_eq!(compter(&store), 4);
    }

    #[test]
    fn un_volume_plein_ecarte_ses_plus_vieux_buckets() {
        let dir = test_dir("volumes");
        let _ = std::fs::remove_dir_all(&dir);
        let volume = |nom: &str, max: Option<u64>| {
            Some(Volume {
                nom: nom.into(),
                path: dir.join(nom),
                max_bytes: max,
            })
        };
        let ranger = |vif: Option<u64>, lent: Option<u64>| {
            let index = |nom: &str, cold: &str, max: Option<u64>| IndexConfig {
                home_path: dir.join("vif").join(nom).join("db"),
                home_volume: volume("vif", vif),
                cold_path: dir.join(cold).join(nom).join("colddb"),
                cold_volume: volume(cold, max),
                ..IndexConfig::defaut(nom, &dir)
            };
            // `a` has its cold elsewhere, `b` on the same volume.
            let l = [index("a", "lent", lent), index("b", "vif", vif)];
            let l = l.map(|c| (c.name.clone(), c));
            IndexStore::open_with(&dir, BucketConfig::default(), l.into()).unwrap()
        };
        let etats = |store: &IndexStore| {
            let mut l = Vec::new();
            for nom in ["a", "b"] {
                for b in store.bucket_summary(nom).iter().filter(|b| b.1 != "hot") {
                    l.push((nom, b.2, b.1));
                }
            }
            l.sort();
            l
        };
        let store = ranger(None, None);
        for (i, nom) in [(1, "a"), (2, "b"), (3, "a"), (4, "b")] {
            store.write_event(nom, &event_at("x", i * 1000)).unwrap();
            store.roll(nom).unwrap();
        }
        store.age_volumes().unwrap();
        assert!(etats(&store).iter().all(|b| b.2 == "warm"), "sans limite");
        let gros: u64 = ["a", "b"].iter().map(|n| store.taille(n)).sum();
        drop(store);
        // Room for two buckets is missing: the two oldest go.
        let store = ranger(Some(gros - gros / 4 - 1), Some(1 << 30));
        store.age_volumes().unwrap();
        assert_eq!(
            etats(&store),
            [
                ("a", 1000, "cold"),
                ("a", 3000, "warm"),
                ("b", 4000, "warm")
            ]
        );
        assert!(dir.join("lent/a/colddb/db_1_1_1").is_dir());
        drop(store);
        // The cold volume empties in its turn, without touching the first.
        let store = ranger(None, Some(1));
        store.age_volumes().unwrap();
        assert_eq!(etats(&store), [("a", 3000, "warm"), ("b", 4000, "warm")]);
    }

    #[test]
    fn un_bucket_hot_couvre_une_etendue_de_temps_bornee() {
        let dir = test_dir("etendue");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        let t = crate::time::now_millis();
        for (raw, t) in [("a", t - 100 * 86_400_000), ("b", t), ("c", t)] {
            store.write_event("main", &event_at(raw, t)).unwrap();
        }
        assert_eq!(store.bucket_summary("main").len(), 2);
        assert_eq!(compter(&store), 3);
    }
}

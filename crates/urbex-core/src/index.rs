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

use crate::cluster::ClusterConfig;
use crate::config::IndexConfig;
use crate::context::SplContext;
use crate::event::{Event, FieldValue};
use crate::ingest::EventSink;
use crate::segment;
use crate::spl::{Backend, SearchRequest};
use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tantivy::collector::TopDocs;
use tantivy::query::{
    AllQuery, BooleanQuery, FastFieldRangeQuery, Occur, Query, RegexQuery, TermQuery,
};
use tantivy::schema::{
    IndexRecordOption, NumericOptions, Schema, TextFieldIndexing, TextOptions,
    Value as TantivyValue,
};
use tantivy::{Index, IndexWriter, TantivyDocument, Term};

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
    // devient un terme de l'index inverse. Depuis tantivy 0.27, un champ texte
    // n'est plus indexe par defaut : il faut le demander explicitement.
    sb.add_text_field(
        F_ALL,
        TextOptions::default().set_indexing_options(TextFieldIndexing::default()),
    );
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
    /// Repertoire de stockage de l'etat du bucket.
    fn dir_name(self) -> &'static str {
        match self {
            BucketKind::Hot | BucketKind::Warm => "db",
            BucketKind::Cold => "colddb",
            BucketKind::Thawed => "thaweddb",
        }
    }

    fn label(self) -> &'static str {
        match self {
            BucketKind::Hot => "hot",
            BucketKind::Warm => "warm",
            BucketKind::Cold => "cold",
            BucketKind::Thawed => "thawed",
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
    /// Volume approxime ecrit dans le bucket (octets).
    pub bytes: u64,
    index: Index,
    writer: Option<IndexWriter>,
    /// Documents confies au writer mais pas encore commites.
    en_attente: Vec<TantivyDocument>,
    /// Vrai si le writer est tombe avec des documents en attente.
    a_rejouer: bool,
    /// Jeton du dernier commit tente.
    jeton: Option<String>,
}

impl Bucket {
    fn open(
        path: &Path,
        kind: BucketKind,
        id: String,
        start_ms: i64,
        end_ms: i64,
        schema: &Schema,
    ) -> Result<Bucket> {
        let index = if path.join("meta.json").exists() {
            Index::open_in_dir(path)
                .with_context(|| format!("ouverture de l'index {}", path.display()))?
        } else {
            Index::create_in_dir(path, schema.clone())
                .with_context(|| format!("creation de l'index {}", path.display()))?
        };
        // Nombre de documents deja presents : on le relit a l'ouverture.
        let docs = match index.reader() {
            Ok(reader) => reader.searcher().num_docs(),
            Err(_) => 0,
        };
        Ok(Bucket {
            id,
            kind,
            path: path.to_path_buf(),
            start_ms,
            end_ms,
            docs,
            bytes: 0,
            index,
            writer: None,
            en_attente: Vec::new(),
            a_rejouer: false,
            jeton: None,
        })
    }

    /// Writer pret a ecrire. Apres un echec, les evenements qui n'etaient
    /// pas encore commites sont d'abord rejoues.
    fn writer_mut(&mut self, mem_budget: u64) -> Result<&mut IndexWriter> {
        if self.writer.is_none() {
            let writer: IndexWriter = self
                .index
                .writer_with_num_threads(1, mem_budget as usize)
                .with_context(|| format!("ouverture du writer de {}", self.path.display()))?;
            if self.a_rejouer {
                // Un commit peut echouer apres avoir ete enregistre : son
                // jeton, relu sur disque, evite alors un doublon.
                let enregistre = self.index.load_metas()?.payload;
                if self.jeton.is_some() && enregistre == self.jeton {
                    self.en_attente.clear();
                }
                self.jeton = None;
                for doc in &self.en_attente {
                    writer.add_document(doc.clone())?;
                }
                self.a_rejouer = false;
            }
            self.writer = Some(writer);
        }
        Ok(self.writer.as_mut().unwrap())
    }

    /// Abandonne un writer en echec ; le suivant rejouera l'attente.
    fn abandonner_writer(&mut self) {
        self.writer = None;
        self.a_rejouer = true;
    }

    /// Ajoute un document, avec reprise si le writer est tombe.
    fn ajouter(&mut self, doc: TantivyDocument, mem_budget: u64) -> Result<()> {
        reessayer(|| {
            let ajout = self
                .writer_mut(mem_budget)
                .and_then(|w| Ok(w.add_document(doc.clone())?));
            if ajout.is_err() {
                self.abandonner_writer();
            }
            ajout.map(|_| ())
        })?;
        self.en_attente.push(doc);
        if self.en_attente.len() >= MAX_EN_ATTENTE {
            // L'evenement est deja pris en charge : un echec ici sera
            // rattrape au prochain commit, sans le soumettre deux fois.
            if let Err(e) = self.commit(mem_budget) {
                tracing::warn!("commit differe : {e:#}");
            }
        }
        Ok(())
    }

    /// Commit des evenements en attente. Le writer reste ouvert : le fermer
    /// laisserait ses fusions tourner sans lui, et le nettoyage du writer
    /// suivant effacerait leurs fichiers en cours d'ecriture.
    fn commit(&mut self, mem_budget: u64) -> Result<()> {
        if self.en_attente.is_empty() {
            return Ok(());
        }
        reessayer(|| {
            let jeton = format!("{:x}", rand_jeton());
            let issue = self.writer_mut(mem_budget).map(|_| ()).and_then(|_| {
                self.jeton = Some(jeton.clone());
                let mut commit = self.writer_mut(mem_budget)?.prepare_commit()?;
                commit.set_payload(&jeton);
                commit.commit()?;
                Ok(())
            });
            if issue.is_err() {
                self.abandonner_writer();
            }
            issue
        })?;
        // Le jeton ne vaut que pour les evenements qui viennent de partir.
        self.jeton = None;
        self.en_attente.clear();
        Ok(())
    }

    /// Commit, puis liberation du verrou sur le repertoire une fois les
    /// fusions terminees.
    fn close_writer(&mut self, mem_budget: u64) -> Result<()> {
        self.commit(mem_budget)?;
        self.fermer_sans_commit();
        Ok(())
    }

    fn fermer_sans_commit(&mut self) {
        if let Some(w) = self.writer.take() {
            // Une fusion manquee n'est qu'une optimisation perdue.
            if let Err(e) = w.wait_merging_threads() {
                tracing::warn!("fusion abandonnee : {e}");
            }
        }
    }
}

/// Nombre d'evenements non commites conserves en memoire par bucket.
const MAX_EN_ATTENTE: usize = 10_000;

/// Jeton unique d'un commit, dans ce processus et d'une execution a l'autre.
fn rand_jeton() -> u128 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SUIVANT: AtomicU64 = AtomicU64::new(0);
    let horloge = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (horloge << 20) | u128::from(SUIVANT.fetch_add(1, Ordering::Relaxed) & 0xf_ffff)
}

/// Repete une operation sur fichiers : sous Windows, un antivirus ou un
/// indexeur peut tenir un fichier pendant quelques instants.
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
    /// Nombre maximum de buckets archives par index (indexes.conf,
    /// maxBuckets). Au-dela, le bucket chaud est roule.
    pub max_buckets: Option<u64>,
}

impl Default for BucketConfig {
    fn default() -> Self {
        BucketConfig {
            max_bucket_docs: 50_000,
            max_bucket_bytes: 256 * 1024 * 1024,
            mem_budget_bytes: 50 * 1024 * 1024,
            warm_retention_secs: 7 * 24 * 3600,
            cold_retention_secs: 90 * 24 * 3600,
            max_buckets: None,
        }
    }
}

/// Magasin d'index : plusieurs index Urbex, chacun avec ses buckets.
pub struct IndexStore {
    root: PathBuf,
    config: BucketConfig,
    /// Configuration propre a chaque index (indexes.conf).
    per_index: HashMap<String, IndexConfig>,
    /// Cluster : replication des buckets vers les pairs (le cas echeant).
    cluster: Option<ClusterConfig>,
    /// Ressources annexes du moteur SPL (tables, data models, tags).
    context: Option<Arc<SplContext>>,
    schema: Schema,
    state: Mutex<HashMap<String, Vec<Bucket>>>,
}

impl IndexStore {
    /// Ouvre (ou cree) la racine des index et relit l'etat sur disque.
    pub fn open(root: impl AsRef<Path>, config: BucketConfig) -> Result<IndexStore> {
        IndexStore::open_with(root, config, HashMap::new())
    }

    /// Ouvre (ou cree) la racine des index, avec la configuration par index
    /// issue d'indexes.conf.
    pub fn open_with(
        root: impl AsRef<Path>,
        config: BucketConfig,
        per_index: HashMap<String, IndexConfig>,
    ) -> Result<IndexStore> {
        IndexStore::open_clustered(root, config, per_index, None)
    }

    /// Ouvre la racine des index, avec la configuration du cluster.
    pub fn open_clustered(
        root: impl AsRef<Path>,
        config: BucketConfig,
        per_index: HashMap<String, IndexConfig>,
        cluster: Option<ClusterConfig>,
    ) -> Result<IndexStore> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        let schema = build_schema();
        let store = IndexStore {
            root,
            config,
            per_index,
            cluster,
            context: None,
            schema,
            state: Mutex::new(HashMap::new()),
        };
        store.reload()?;
        Ok(store)
    }

    /// Attache un contexte SPL (tables de correspondance, data models, tags).
    pub fn set_context(&mut self, context: Arc<SplContext>) {
        self.context = Some(context);
    }

    /// Repertoire des buckets d'un index (homePath).
    pub fn index_dir(&self, name: &str) -> PathBuf {
        self.per_index
            .get(name)
            .map(|c| c.home_path.clone())
            .unwrap_or_else(|| self.root.join(name))
    }

    /// Repertoire des buckets froids d'un index (coldPath).
    pub fn cold_dir(&self, name: &str) -> PathBuf {
        self.per_index
            .get(name)
            .and_then(|c| c.cold_path.clone())
            .unwrap_or_else(|| self.index_dir(name).join(BucketKind::Cold.dir_name()))
    }

    /// Regles de gestion des buckets pour un index donne.
    pub fn config_for(&self, name: &str) -> BucketConfig {
        let mut cfg = self.config.clone();
        if let Some(c) = self.per_index.get(name) {
            cfg.max_bucket_docs = c.max_bucket_docs;
            cfg.max_bucket_bytes = c.max_bucket_bytes;
            cfg.warm_retention_secs = c.max_age_secs;
            cfg.cold_retention_secs = c.max_total_age_secs;
            cfg.max_buckets = c.max_buckets;
        }
        cfg
    }

    /// Relit l'arborescence et reconstruit la liste des buckets.
    pub fn reload(&self) -> Result<()> {
        let mut state: HashMap<String, Vec<Bucket>> = HashMap::new();

        // Repertoires a parcourir : les index declares dans indexes.conf, puis
        // les index non declares, dans la disposition classique <base>/<index>.
        let mut scan: Vec<(String, PathBuf, BucketKind)> = Vec::new();
        for (name, cfg) in &self.per_index {
            scan.push((
                name.clone(),
                cfg.home_path.join(BucketKind::Hot.dir_name()),
                BucketKind::Hot,
            ));
            let cold = cfg
                .cold_path
                .clone()
                .unwrap_or_else(|| cfg.home_path.join(BucketKind::Cold.dir_name()));
            scan.push((name.clone(), cold, BucketKind::Cold));
            scan.push((
                name.clone(),
                cfg.home_path.join(BucketKind::Thawed.dir_name()),
                BucketKind::Thawed,
            ));
        }
        if let Ok(entries) = std::fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if self.per_index.contains_key(&name) {
                    continue;
                }
                scan.push((
                    name.clone(),
                    path.join(BucketKind::Hot.dir_name()),
                    BucketKind::Hot,
                ));
                scan.push((
                    name.clone(),
                    path.join(BucketKind::Cold.dir_name()),
                    BucketKind::Cold,
                ));
                scan.push((
                    name.clone(),
                    path.join(BucketKind::Thawed.dir_name()),
                    BucketKind::Thawed,
                ));
            }
        }

        for (name, dir, dir_kind) in scan {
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
                    // Le nom du bucket porte des secondes : on les convertit en
                    // millisecondes, comme les bornes internes.
                    let start = parts
                        .first()
                        .and_then(|s| s.parse::<i64>().ok())
                        .map(|s| s * 1000)
                        .unwrap_or(i64::MIN);
                    let end = parts
                        .get(1)
                        .and_then(|s| s.parse::<i64>().ok())
                        .map(|s| s * 1000)
                        .unwrap_or(i64::MAX);
                    let kind = match dir_kind {
                        BucketKind::Cold => BucketKind::Cold,
                        BucketKind::Thawed => BucketKind::Thawed,
                        // Sous db/, un bucket qui n'est pas chaud est warm.
                        _ => BucketKind::Warm,
                    };
                    (fname.clone(), start, end, kind)
                };
                let bucket = Bucket::open(&path, kind, id, start_ms, end_ms, &self.schema)?;
                state.entry(name.clone()).or_default().push(bucket);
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

    /// Cree un bucket hot pour un index.
    fn ensure_hot(&self, name: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let buckets = state.entry(name.to_string()).or_default();
        if buckets.iter().any(|b| b.kind == BucketKind::Hot) {
            return Ok(());
        }
        let dir = self.index_dir(name).join(BucketKind::Hot.dir_name());
        std::fs::create_dir_all(&dir)?;
        let id = format!("hot_v1_{}", buckets.len() + 1);
        let path = dir.join(&id);
        // Tantivy exige que le repertoire du bucket existe deja.
        std::fs::create_dir_all(&path)?;
        let bucket = Bucket::open(&path, BucketKind::Hot, id, i64::MIN, i64::MAX, &self.schema)?;
        buckets.push(bucket);
        Ok(())
    }

    /// Cree un index declare : le repertoire existe meme si l'index n'a pas
    /// encore recu d'evenement (comme un index vide cote Splunk).
    pub fn ensure_index(&self, name: &str) -> Result<()> {
        let dir = self.index_dir(name).join(BucketKind::Hot.dir_name());
        std::fs::create_dir_all(&dir)?;
        let mut state = self.state.lock().unwrap();
        let buckets = state.entry(name.to_string()).or_default();
        if buckets.iter().any(|b| b.kind == BucketKind::Hot) {
            return Ok(());
        }
        let id = format!("hot_v1_{}", buckets.len() + 1);
        let path = dir.join(&id);
        std::fs::create_dir_all(&path)?;
        let bucket = Bucket::open(&path, BucketKind::Hot, id, i64::MIN, i64::MAX, &self.schema)?;
        buckets.push(bucket);
        Ok(())
    }

    /// Supprime un index et tous ses buckets.
    ///
    /// Renvoie true si l'index existait. L'index est d'abord retire de
    /// l'etat en memoire : une ecriture concurrente echouera plutot que
    /// d'ecrire dans un repertoire efface.
    pub fn delete_index(&self, name: &str) -> Result<bool> {
        // Un nom qui n'est pas un simple nom de repertoire (remontee,
        // separateur, lecteur) ne peut designer aucun index : on refuse
        // avant toute suppression de repertoire.
        if !nom_sur(name) {
            return Ok(false);
        }
        let existed = {
            let retire = self.state.lock().unwrap().remove(name);
            // Les fusions en cours tiennent des fichiers du repertoire.
            retire
                .map(|mut buckets| buckets.iter_mut().for_each(Bucket::fermer_sans_commit))
                .is_some()
        };
        if !existed {
            return Ok(false);
        }
        let index_dir = self.index_dir(name);
        if index_dir.exists() {
            std::fs::remove_dir_all(&index_dir)
                .with_context(|| format!("suppression de {}", index_dir.display()))?;
        }
        let cold_dir = self.cold_dir(name);
        if cold_dir.exists() {
            std::fs::remove_dir_all(&cold_dir)
                .with_context(|| format!("suppression de {}", cold_dir.display()))?;
        }
        Ok(true)
    }

    /// Ecrit un evenement dans le bucket hot de l'index ; fait rouler le
    /// bucket si les seuils sont atteints.
    pub fn write_event(&self, name: &str, event: &Event) -> Result<()> {
        // Le nom vient de la collecte : il ne doit pas sortir de la racine.
        if !nom_sur(name) {
            anyhow::bail!("nom d'index invalide : {name}");
        }
        self.ensure_hot(name)?;
        let should_roll = {
            let mut state = self.state.lock().unwrap();
            let buckets = state
                .get_mut(name)
                .ok_or_else(|| anyhow::anyhow!("index inconnu : {name}"))?;
            let idx = buckets
                .iter()
                .position(|b| b.kind == BucketKind::Hot)
                .ok_or_else(|| anyhow::anyhow!("bucket hot absent"))?;
            // Le nombre de buckets archives est borne (maxBuckets) : on roule
            // le bucket chaud pour respecter la limite.
            let archived = buckets.iter().filter(|b| b.kind != BucketKind::Hot).count() as u64;
            let cfg = self.config_for(name);
            let bucket = &mut buckets[idx];
            let doc = build_document(&self.schema, event)?;
            bucket.ajouter(doc, self.config.mem_budget_bytes)?;
            bucket.docs += 1;
            bucket.bytes += event.raw.len() as u64 + 64;
            bucket.docs >= cfg.max_bucket_docs
                || bucket.bytes >= cfg.max_bucket_bytes
                || cfg.max_buckets.map(|m| archived >= m).unwrap_or(false)
        };
        if should_roll {
            // L'evenement est ecrit : rendre une erreur le ferait resoumettre.
            if let Err(e) = self.roll(name) {
                tracing::warn!("roulement de {name} remis a plus tard : {e:#}");
            }
        }
        Ok(())
    }

    /// Fait rouler le bucket hot : il devient warm, un nouveau hot est cree.
    pub fn roll(&self, name: &str) -> Result<()> {
        // 1. On retire le bucket hot de l'etat : son writer est committe puis
        //    libere, ce qui rend le repertoire au systeme de fichiers.
        let old = {
            let mut state = self.state.lock().unwrap();
            let buckets = state
                .get_mut(name)
                .ok_or_else(|| anyhow::anyhow!("index inconnu : {name}"))?;
            let pos = buckets
                .iter()
                .position(|b| b.kind == BucketKind::Hot)
                .ok_or_else(|| anyhow::anyhow!("bucket hot absent"))?;
            // Fermer avant de retirer : un echec ne doit pas perdre le bucket.
            buckets[pos].close_writer(self.config.mem_budget_bytes)?;
            buckets.remove(pos)
        };

        // 2. Renommage a la Splunk : <debut>_<fin>_<guid>. Le nom porte des
        //    secondes (convention Splunk), les bornes internes des millisecondes.
        let now_ms = crate::time::now_millis();
        let stamp_sec = now_ms / 1000;
        let new_name = format!(
            "{}_{}_{}",
            stamp_sec.max(old.start_ms / 1000),
            stamp_sec,
            old.id
        );
        let target = old.path.with_file_name(&new_name);
        if let Err(e) = reessayer(|| Ok(std::fs::rename(&old.path, &target)?)) {
            let mut state = self.state.lock().unwrap();
            state.entry(name.to_string()).or_default().push(old);
            return Err(e);
        }

        // 3. Reouverture de l'index au nouvel emplacement.
        let mut warm = Bucket::open(
            &target,
            BucketKind::Warm,
            new_name.clone(),
            now_ms,
            now_ms,
            &self.schema,
        )?;
        warm.docs = old.docs;
        drop(old);

        {
            let mut state = self.state.lock().unwrap();
            state.get_mut(name).unwrap().push(warm);
        }

        // 4. Replication du bucket vers les pairs du cluster. Le bucket qui
        //    vient d'etre roule est immutable : c'est le moment de le
        //    dupliquer, comme le fait un indexer de cluster.
        if let Some(cluster) = &self.cluster {
            if cluster.is_master() {
                match crate::cluster::replicate_bucket(cluster, name, &new_name.clone(), &target) {
                    Ok(delivered) => {
                        tracing::info!(
                            "bucket {new_name} replique vers {} pair(s)",
                            delivered.len()
                        );
                    }
                    Err(e) => tracing::warn!("replication du bucket impossible : {e:#}"),
                }
            }
        }

        // 5. Nouveau bucket hot pour la suite des ecritures.
        self.ensure_hot(name)?;
        Ok(())
    }

    /// Recoit un bucket replique par un master et l'integre a l'index.
    pub fn receive_bucket(&self, index: &str, bucket_id: &str, archive: &[u8]) -> Result<PathBuf> {
        // Le nom d'index et l'identifiant de bucket viennent de l'URL : ils
        // doivent rester des noms simples, sans quoi le repertoire cible
        // pourrait sortir de la racine des index (ou de la destination).
        if !nom_sur(index) || !nom_sur(bucket_id) {
            anyhow::bail!("nom d'index ou de bucket invalide : {index}/{bucket_id}");
        }
        let dir = self
            .index_dir(index)
            .join(BucketKind::Hot.dir_name())
            .join(bucket_id);
        // Si une copie du meme bucket est deja ouverte, on la retire de
        // l'etat et on libere son handle avant de reecrire le repertoire
        // (Windows refuse de supprimer des fichiers encore ouverts).
        {
            let mut state = self.state.lock().unwrap();
            if let Some(buckets) = state.get_mut(index) {
                if let Some(pos) = buckets.iter().position(|b| b.id == bucket_id) {
                    let old = buckets.remove(pos);
                    drop(old);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        crate::cluster::unpack_dir(archive, &dir)
            .with_context(|| format!("decompression du bucket {bucket_id}"))?;

        // Le nom du bucket porte les bornes temporelles, en secondes.
        let parts: Vec<&str> = bucket_id.split('_').collect();
        let start = parts
            .first()
            .and_then(|s| s.parse::<i64>().ok())
            .map(|s| s * 1000)
            .unwrap_or(i64::MIN);
        let end = parts
            .get(1)
            .and_then(|s| s.parse::<i64>().ok())
            .map(|s| s * 1000)
            .unwrap_or(i64::MAX);

        let bucket = Bucket::open(
            &dir,
            BucketKind::Warm,
            bucket_id.to_string(),
            start,
            end,
            &self.schema,
        )?;
        {
            let mut state = self.state.lock().unwrap();
            state.entry(index.to_string()).or_default().push(bucket);
        }
        Ok(dir)
    }

    /// Bascule les buckets warm trop vieux vers colddb, supprime les cold
    /// au-dela de la retention (freeze).
    pub fn age_buckets(&self, name: &str) -> Result<()> {
        let now_ms = crate::time::now_millis();
        let cfg = self.config_for(name);
        let warm_cutoff_ms = cfg.warm_retention_secs * 1000;
        let cold_cutoff_ms = cfg.cold_retention_secs * 1000;

        // 1. Decision, sous verrou : quels buckets deplacer ou supprimer.
        let mut to_cold: Vec<PathBuf> = Vec::new();
        let mut to_freeze: Vec<PathBuf> = Vec::new();
        {
            let state = self.state.lock().unwrap();
            let Some(buckets) = state.get(name) else {
                return Ok(());
            };
            for b in buckets.iter() {
                match b.kind {
                    BucketKind::Warm if now_ms - b.end_ms > warm_cutoff_ms => {
                        to_cold.push(b.path.clone())
                    }
                    BucketKind::Cold if now_ms - b.end_ms > cold_cutoff_ms => {
                        to_freeze.push(b.path.clone())
                    }
                    _ => {}
                }
            }
        }

        // 2. Deplacement des buckets warm vers colddb.
        for from in to_cold {
            let id = from
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let target = self.cold_dir(name).join(&id);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // On retire le bucket de l'etat avant de deplacer le repertoire.
            let bucket = {
                let mut state = self.state.lock().unwrap();
                let Some(buckets) = state.get_mut(name) else {
                    continue;
                };
                buckets
                    .iter()
                    .position(|b| b.path == from)
                    .map(|pos| buckets.remove(pos))
            };
            let Some(bucket) = bucket else { continue };
            let (docs, start_ms, end_ms) = (bucket.docs, bucket.start_ms, bucket.end_ms);
            // On libere le handle d'index avant de deplacer le repertoire.
            drop(bucket);
            std::fs::rename(&from, &target)?;
            // Reouverture au nouvel emplacement : l'ancien handle pointait le
            // chemin d'origine (son watcher de fichiers y cherchait encore).
            let mut cold = Bucket::open(
                &target,
                BucketKind::Cold,
                id,
                start_ms,
                end_ms,
                &self.schema,
            )?;
            cold.docs = docs;
            {
                let mut state = self.state.lock().unwrap();
                state.get_mut(name).unwrap().push(cold);
            }
        }

        // 3. Gel : suppression des buckets cold au-dela de la retention.
        for from in to_freeze {
            let bucket = {
                let mut state = self.state.lock().unwrap();
                let Some(buckets) = state.get_mut(name) else {
                    continue;
                };
                buckets
                    .iter()
                    .position(|b| b.path == from)
                    .map(|pos| buckets.remove(pos))
            };
            // Le handle d'index doit etre libere avant la suppression.
            drop(bucket);
            let _ = std::fs::remove_dir_all(&from);
        }
        Ok(())
    }

    /// Commit de tous les writers en cours.
    pub fn commit(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for buckets in state.values_mut() {
            for b in buckets.iter_mut() {
                b.commit(self.config.mem_budget_bytes)?;
            }
        }
        Ok(())
    }

    /// Commit, puis liberation des verrous : un autre processus (commande
    /// `urbex ingest`) peut alors ecrire dans les memes index.
    pub fn commit_et_liberer(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for buckets in state.values_mut() {
            for b in buckets.iter_mut() {
                b.close_writer(self.config.mem_budget_bytes)?;
            }
        }
        Ok(())
    }

    /// Liste les buckets d'un index (pour l'API de diagnostic).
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

    /// Buckets immuables (warm, cold ou thawed) : index, identifiant et
    /// repertoire. Sert a la repartition du cluster et a l'inventaire d'un
    /// pair.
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

    /// Identifiants des buckets immuables, par index.
    pub fn bucket_ids(&self) -> Vec<(String, String)> {
        self.immutable_buckets()
            .into_iter()
            .map(|(index, id, _)| (index, id))
            .collect()
    }

    /// Supprime une copie de bucket (repartition du cluster).
    ///
    /// Refuse un bucket chaud et renvoie false si le bucket est inconnu.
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
        if path.exists() {
            std::fs::remove_dir_all(&path)
                .with_context(|| format!("suppression de {}", path.display()))?;
        }
        Ok(true)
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

/// Un nom d'index ou de bucket est-il un simple nom de repertoire ?
///
/// Sont refuses : le vide, « . », « .. », tout chemin contenant une
/// remontee ou un separateur, et les caracteres hors [A-Za-z0-9_.-].
fn nom_sur(nom: &str) -> bool {
    !nom.is_empty()
        && nom != "."
        && nom != ".."
        && !nom.contains("..")
        && nom
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// Construit le document tantivy a partir d'un evenement.
fn build_document(schema: &Schema, event: &Event) -> Result<TantivyDocument> {
    let time = schema.get_field(F_TIME)?;
    let host = schema.get_field(F_HOST)?;
    let source = schema.get_field(F_SOURCE)?;
    let sourcetype = schema.get_field(F_SOURCETYPE)?;
    let all = schema.get_field(F_ALL)?;
    let raw = schema.get_field(F_RAW)?;
    let fields = schema.get_field(F_FIELDS)?;

    // Segmentation Splunk : les tokens sont deja pretokenises, tantivy les
    // re-tokenise avec son tokenizer par defaut (minuscules).
    let tokens: Vec<String> = segment::tokenize(&event.raw)
        .into_iter()
        .map(|t| t.to_lowercase())
        .collect();

    let mut map = Map::new();
    for (k, v) in &event.fields {
        map.insert(k.clone(), v.to_json());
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
            fields.insert(k, FieldValue::from_json(&v));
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
/// Expression reguliere qui accepte `v` dans toutes les casses ; `*` y vaut
/// n'importe quelle suite.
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

fn build_query(schema: &Schema, req: &SearchRequest) -> Box<dyn Query> {
    let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();

    for (field, value, negate) in &req.field_filters {
        let Ok(f) = schema.get_field(field) else {
            continue;
        };
        let q: Box<dyn Query> = if crate::joker::contient_joker(value) {
            // Un joker sur une metadonnee devient une expression
            // reguliere : les valeurs sont indexees telles quelles.
            let motif = crate::joker::joker_vers_regex(value);
            match RegexQuery::from_pattern(&motif, f) {
                Ok(q) => Box::new(q),
                Err(_) => continue,
            }
        } else {
            let term = Term::from_field_text(f, value);
            Box::new(TermQuery::new(term, IndexRecordOption::Basic))
        };
        clauses.push((if *negate { Occur::MustNot } else { Occur::Must }, q));
    }

    for (field, valeurs) in &req.metadata_any {
        let Ok(f) = schema.get_field(field) else {
            continue;
        };
        let motifs: Vec<String> = valeurs.iter().map(|v| motif_sans_casse(v)).collect();
        // Un motif refuse ne restreint rien : l'appelant refiltre.
        if let Ok(q) = RegexQuery::from_pattern(&motifs.join("|"), f) {
            clauses.push((Occur::Must, Box::new(q)));
        }
    }

    // Bornes temporelles : appliquees par l'index, sur le fast field _time.
    // C'est ce que fait Splunk : le filtre temporel ne parcourt pas les
    // evenements qui ne peuvent pas correspondre.
    if let Ok(f) = schema.get_field(F_TIME) {
        let lower = req
            .earliest
            .map(|t| Bound::Included(Term::from_field_i64(f, t)))
            .unwrap_or(Bound::Unbounded);
        let upper = req
            .latest
            .map(|t| Bound::Included(Term::from_field_i64(f, t)))
            .unwrap_or(Bound::Unbounded);
        clauses.push((
            Occur::Must,
            Box::new(FastFieldRangeQuery::new(lower, upper)) as Box<dyn Query>,
        ));
    }

    // Termes plein texte : groupes separes par OR. Dans un groupe, les termes
    // sont cumules (ET) ; les groupes sont cumules entre eux (OU).
    let mut groups: BTreeMap<usize, Vec<Box<dyn Query>>> = BTreeMap::new();
    for (group, term) in &req.terms {
        let Ok(f) = schema.get_field(F_ALL) else {
            continue;
        };
        if crate::joker::contient_joker(term) {
            // Un terme plein texte a joker devient une expression
            // reguliere sur le dictionnaire des mots indexes. L'index est
            // en minuscules : le motif l'est aussi.
            let motif = crate::joker::joker_vers_regex(&term.to_lowercase());
            if let Ok(q) = RegexQuery::from_pattern(&motif, f) {
                groups.entry(*group).or_default().push(Box::new(q));
            }
            continue;
        }
        for token in segment::tokenize(term) {
            let t = Term::from_field_text(f, &token.to_lowercase());
            groups
                .entry(*group)
                .or_default()
                .push(Box::new(TermQuery::new(t, IndexRecordOption::Basic)) as Box<dyn Query>);
        }
    }
    if !groups.is_empty() {
        let mut group_queries: Vec<(Occur, Box<dyn Query>)> = Vec::new();
        for (_, mut group) in groups.into_iter() {
            let q: Box<dyn Query> = if group.len() == 1 {
                group.pop().unwrap()
            } else {
                let subs: Vec<(Occur, Box<dyn Query>)> =
                    group.into_iter().map(|q| (Occur::Must, q)).collect();
                Box::new(BooleanQuery::new(subs))
            };
            group_queries.push((Occur::Should, q));
        }
        if group_queries.len() == 1 {
            clauses.push((Occur::Must, group_queries.pop().unwrap().1));
        } else {
            // Les groupes sont cumules entre eux : il suffit qu'un groupe
            // corresponde.
            clauses.push((Occur::Must, Box::new(BooleanQuery::new(group_queries))));
        }
    }

    if clauses.is_empty() {
        Box::new(AllQuery)
    } else {
        Box::new(BooleanQuery::new(clauses))
    }
}

impl Backend for IndexStore {
    fn context(&self) -> Option<Arc<SplContext>> {
        self.context.clone()
    }

    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        // Les evenements recents resident dans le writer non committe : on
        // commit avant d'interroger les index.
        self.commit()?;

        let names: Vec<String> = if req.indexes.is_empty() {
            self.index_names()
        } else {
            // Un nom d'index peut contenir un joker : il designe alors
            // plusieurs index.
            let tous = self.index_names();
            req.indexes
                .iter()
                .flat_map(|patron| {
                    if crate::joker::contient_joker(patron) {
                        tous.iter()
                            .filter(|n| crate::joker::suit_joker(n, patron))
                            .cloned()
                            .collect::<Vec<String>>()
                    } else {
                        vec![patron.clone()]
                    }
                })
                .collect()
        };
        let query = build_query(&self.schema, req);
        let mut out: Vec<Event> = Vec::new();

        for name in names {
            let buckets: Vec<PathBuf> = {
                let state = self.state.lock().unwrap();
                state
                    .get(&name)
                    .map(|bs| bs.iter().map(|b| b.path.clone()).collect())
                    .unwrap_or_default()
            };
            for path in buckets {
                let index = match Index::open_in_dir(&path) {
                    Ok(i) => i,
                    Err(_) => continue,
                };
                let reader = index.reader()?;
                let searcher = reader.searcher();
                let top = TopDocs::with_limit(req.limit.max(1)).order_by_score();
                let hits = searcher.search(&query, &top)?;
                for (_score, addr) in hits {
                    if let Ok(doc) = searcher.doc::<TantivyDocument>(addr) {
                        let mut ev = event_from_document(&self.schema, &doc);
                        ev.index = name.clone();
                        out.push(ev);
                    }
                }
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
        out.sort_by_key(|a| std::cmp::Reverse(a.time));
        out.truncate(req.limit.max(1));
        Ok(out)
    }

    /// Ajoute des evenements a un index de resume (commande collect).
    fn collect(&self, index: &str, events: &[Event]) -> Result<()> {
        if !nom_sur(index) {
            return Err(anyhow::anyhow!("nom d index invalide : {index}"));
        }
        for e in events {
            let mut copie = e.clone();
            copie.index = index.to_string();
            if copie.raw.is_empty() {
                // Un resultat d agregation n a pas de brut : un texte
                // lisible est compose pour la recherche plein texte.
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

/// Resultat de recherche agrege sur plusieurs index (utilise par l'API).
pub fn search_store(store: &IndexStore, req: &SearchRequest) -> Result<Vec<Event>> {
    store.search(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Repertoire de test, sous le repertoire de compilation (jamais /tmp).
    fn test_dir(name: &str) -> PathBuf {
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

    fn compter(store: &IndexStore) -> usize {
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
        // Le writer disparait avec ses cinq evenements non commites.
        store.state.lock().unwrap().get_mut("main").unwrap()[0].abandonner_writer();
        store.write_event("main", &sample_event()).unwrap();
        assert_eq!(compter(&store), 6);
        // Tombe juste apres un commit : rien n'est ecrit deux fois.
        store.state.lock().unwrap().get_mut("main").unwrap()[0].abandonner_writer();
        store.write_event("main", &sample_event()).unwrap();
        assert_eq!(compter(&store), 7);
        // Tombe avec un evenement recu apres le dernier commit reussi.
        store.write_event("main", &sample_event()).unwrap();
        store.state.lock().unwrap().get_mut("main").unwrap()[0].abandonner_writer();
        assert_eq!(compter(&store), 8);
    }

    #[test]
    fn un_commit_enregistre_malgre_l_erreur_n_est_pas_rejoue() {
        let dir = test_dir("commit-ambigu");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &sample_event()).unwrap();
        {
            let mut state = store.state.lock().unwrap();
            let bucket = &mut state.get_mut("main").unwrap()[0];
            let attente = bucket.en_attente.clone();
            bucket.commit(50 * 1024 * 1024).unwrap();
            // Comme si l'erreur etait survenue apres l'ecriture du commit.
            bucket.en_attente = attente;
            bucket.jeton = bucket.index.load_metas().unwrap().payload;
            bucket.abandonner_writer();
        }
        assert_eq!(compter(&store), 1);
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
            terms: vec![(0, "index".to_string())],
            limit: 10,
            ..Default::default()
        };
        let out = store.search(&req).unwrap();
        assert_eq!(out.len(), 1, "un evenement doit etre relu");
        assert_eq!(out[0].host, "web01");
        assert_eq!(out[0].time, 1_466_784_663_404);
    }

    #[test]
    fn un_joker_selectionne_les_evenements() {
        let dir = test_dir("joker");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &sample_event()).unwrap();
        store.commit().unwrap();

        // Un joker sur une metadonnee : le motif de l index est large, la
        // verification exacte se fait sur l evenement.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            field_filters: vec![("host".into(), "web0*".into(), false)],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 1);

        // Un joker sur un terme plein texte.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            terms: vec![(0, "inde*".to_string())],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 1);

        // Un joker qui ne correspond a rien.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            terms: vec![(0, "zzz*".to_string())],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 0);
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
            field_filters: vec![("host".into(), "web01".into(), false)],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 1);

        let req = SearchRequest {
            indexes: vec!["main".into()],
            field_filters: vec![("host".into(), "autre".into(), false)],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 0);
    }

    fn event_at(raw: &str, time: i64) -> Event {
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

        // Deux groupes : l'un OU l'autre.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            terms: vec![(0, "alpha".to_string()), (1, "beta".to_string())],
            limit: 10,
            ..Default::default()
        };
        let out = store.search(&req).unwrap();
        assert_eq!(out.len(), 2, "alpha ou beta");

        // Un seul groupe : les deux termes sont cumules.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            terms: vec![(0, "alpha".to_string()), (0, "beta".to_string())],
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

        // L'evenement reste interrogeable apres roulement.
        let req = SearchRequest {
            indexes: vec!["main".into()],
            limit: 10,
            ..Default::default()
        };
        assert_eq!(store.search(&req).unwrap().len(), 1);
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
        // Une archive piegee ou un identifiant de bucket qui remonte ne doit
        // toucher a aucun repertoire.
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
            terms: vec![(0, "index".to_string())],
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

        let pipeline =
            crate::spl::parse("search index=main | eval total=42 | collect index=resume").unwrap();
        let out = crate::spl::execute(&store, &pipeline, 10).unwrap();
        // Le flux traverse collect inchange.
        assert_eq!(out.len(), 1);

        let req = SearchRequest {
            indexes: vec!["resume".into()],
            terms: vec![(0, "index".to_string())],
            limit: 10,
            ..Default::default()
        };
        let resume = store.search(&req).unwrap();
        assert_eq!(resume.len(), 1);
        assert_eq!(resume[0].index, "resume");
        assert_eq!(resume[0].field_num("total"), Some(42.0));
        assert_eq!(resume[0].raw, sample_event().raw);

        // Un nom d index dangereux est refuse.
        let err = crate::spl::execute(
            &store,
            &crate::spl::parse("search index=main | collect index=\"../evade\"").unwrap(),
            10,
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalide"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn un_bucket_replique_peut_etre_remplace_puis_supprime() {
        let dir = test_dir("replique");
        let _ = std::fs::remove_dir_all(&dir);
        let source = IndexStore::open(dir.join("source"), BucketConfig::default()).unwrap();
        source.write_event("main", &sample_event()).unwrap();
        source.roll("main").unwrap();
        source.commit().unwrap();
        let buckets = source.immutable_buckets();
        assert_eq!(buckets.len(), 1);
        let (index, id, path) = &buckets[0];
        let archive = crate::cluster::pack_dir(path).unwrap();

        let dest = IndexStore::open(dir.join("dest"), BucketConfig::default()).unwrap();
        dest.receive_bucket(index, id, &archive).unwrap();
        assert_eq!(dest.bucket_ids(), vec![(index.clone(), id.clone())]);
        // Un second envoi remplace la copie sans erreur ni doublon.
        dest.receive_bucket(index, id, &archive).unwrap();
        assert_eq!(dest.bucket_ids().len(), 1);
        assert_eq!(dest.immutable_buckets().len(), 1);

        // Un bucket chaud local ne peut pas etre supprime ; la copie oui.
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
}

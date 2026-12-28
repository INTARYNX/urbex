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

mod comptes;
mod journal;

use crate::backend::{Backend, Compte, DemandeDeComptes, Genre, InfoBucket, Mots, SearchRequest};
use crate::config::{IndexConfig, Volume};
use crate::context::Contexte;
use crate::event::{Event, FieldValue};
use crate::ingest::{EventSink, Refuse};
use crate::segment;
use anyhow::{bail, Context, Result};
use journal::Journal;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tantivy::collector::{Collector, SegmentCollector};
use tantivy::indexer::UserOperation;
use tantivy::query::{BooleanQuery, FastFieldRangeQuery, Occur, Query, RegexQuery, TermQuery};
use tantivy::schema::{
    Field, IndexRecordOption, NumericOptions, Schema, TextFieldIndexing, TextOptions,
    Value as TantivyValue,
};
use tantivy::{
    DocAddress, DocId, Index, IndexWriter, ReloadPolicy, Score, Searcher, SegmentOrdinal,
    SegmentReader, TantivyDocument, Term,
};

pub const F_TIME: &str = "_time";
pub const F_HOST: &str = "host";
pub const F_SOURCE: &str = "source";
pub const F_SOURCETYPE: &str = "sourcetype";
pub const F_ALL: &str = "_all";
pub const F_RAW: &str = "_raw";
pub const F_FIELDS: &str = "_fields";
/// Mots de valeurs que le texte brut n'ecrit pas ainsi : champs indexes, JSON
/// echappe, nombres. Absent des buckets d'avant ce champ.
pub const F_VALEURS: &str = "_valeurs";
/// Rang d'arrivee dans le bucket : il departage les evenements de meme date.
/// Absent des buckets d'avant ce champ.
pub const F_ORDRE: &str = "_ordre";

/// Schema de l'index : metadonnees indexees exactement, texte plein pretokenise,
/// evenement brut et champs extraits stockes.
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
    // Chaque suite de lettres et de chiffres devient un terme, en minuscules ;
    // voir `segment`.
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
    /// Fils d'indexation du writer : un seul tant que le debit est faible.
    fils: usize,
    /// Documents que le writer n'a pas encore recus.
    lot: Vec<TantivyDocument>,
    /// Evenements ecrits depuis le dernier commit ; le journal les garde.
    non_commites: u64,
    journal: Journal,
}

impl Bucket {
    fn open(path: &Path, kind: BucketKind, id: String, schema: &Schema) -> Result<Bucket> {
        let index = if path.join("meta.json").exists() {
            Index::open_in_dir(path)
                .with_context(|| format!("ouverture de l'index {}", path.display()))?
        } else {
            Index::create_in_dir(path, schema.clone())
                .with_context(|| format!("creation de l'index {}", path.display()))?
        };
        let mut b = Bucket {
            id,
            kind,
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
        };
        if kind == BucketKind::Hot && !journal::presents(path).is_empty() {
            b.reprendre();
        }
        // Nombre de documents deja presents : on le relit a l'ouverture.
        b.docs = match b.index.reader() {
            Ok(reader) => reader.searcher().num_docs(),
            Err(_) => 0,
        };
        (b.start_ms, b.end_ms) = bornes(&b.index).unwrap_or((i64::MAX, i64::MIN));
        b.bytes = taille(path);
        Ok(b)
    }

    /// Indexe ce qu'un arret brutal a laisse dans le journal. Si un autre
    /// processus ecrit dans ce bucket, le journal est le sien.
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

    /// Writer pret a ecrire. A son ouverture, les evenements du journal qui
    /// n'etaient pas encore commites sont d'abord rejoues.
    fn ouvrir_writer(&mut self, mem_budget: u64) -> Result<&mut IndexWriter> {
        if self.writer.is_none() {
            let budget = mem_budget as usize * self.fils;
            let writer: IndexWriter = self
                .index
                .writer_with_num_threads(self.fils, budget)
                .with_context(|| format!("ouverture du writer de {}", self.path.display()))?;
            self.journal.vider()?;
            // Un commit peut echouer apres avoir ete enregistre, et un autre
            // processus a pu ecrire ici : seul le disque dit ou en est l'index.
            let metas = self.index.load_metas()?;
            let numero = journal::numero_de(metas.payload.as_deref());
            self.journal.passer_a(numero);
            let (mut docs, mut repris) = (0, 0);
            docs += metas
                .segments
                .iter()
                .map(|s| u64::from(s.num_docs()))
                .sum::<u64>();
            let schema = self.index.schema();
            self.journal.rejouer(|e| {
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

    /// Abandonne un writer en echec ; le suivant relira le journal.
    fn abandonner_writer(&mut self) {
        // Avant de rendre le verrou : un autre processus pourrait commiter.
        if let Err(e) = self.journal.vider() {
            tracing::warn!("journal de {} : {e:#}", self.path.display());
        }
        self.lot.clear();
        self.writer = None;
    }

    /// Ajoute un morceau, en entier ou pas du tout, avec reprise si le writer
    /// est tombe.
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
        // Les evenements sont deja pris en charge : un echec ici sera rattrape
        // par le journal, sans les soumettre deux fois.
        if let Err(e) = self.avancer(n, mem_budget) {
            tracing::warn!("commit differe : {e:#}");
        }
        Ok(())
    }

    /// Vrai si le bucket est a rouler apres `events`.
    fn plein(&self, events: &[Event], (octets, duree): (u64, i64)) -> bool {
        let e = Etendue::de(events);
        self.bytes + e.octets >= octets
            || self.end_ms.max(e.fin) - self.start_ms.min(e.debut) > duree.saturating_mul(1000)
    }

    /// Transmet le lot, et met regulierement les evenements a l'abri.
    fn avancer(&mut self, n: u64, mem_budget: u64) -> Result<()> {
        let tranche = |n: u64| n / (MAX_EN_ATTENTE / 2);
        let avant = tranche(self.non_commites);
        self.non_commites += n;
        if self.lot.len() >= LOT {
            self.envoyer_lot()?;
        }
        // Une mise sur le disque attend la precedente : jamais plus de deux
        // demi-tranches d'evenements ne sont exposees.
        if tranche(self.non_commites) == avant {
            return Ok(());
        }
        if self.fils == 1 && fils_d_indexation() > 1 && self.non_commites >= MAX_EN_ATTENTE {
            // Le debit est fort : la suite s'indexe a plusieurs fils.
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

    /// Commit des evenements en attente. Le writer reste ouvert : le fermer
    /// laisserait ses fusions tourner sans lui, et le nettoyage du writer
    /// suivant effacerait leurs fichiers en cours d'ecriture.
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
        // Le commit precedent a pu aboutir malgre son erreur.
        if self.non_commites == 0 {
            return Ok(());
        }
        let suivant = self.journal.numero + 1;
        let mut commit = self.ouvrir_writer(mem_budget)?.prepare_commit()?;
        commit.set_payload(&journal::marque(suivant));
        commit.commit()?;
        self.journal.passer_a(suivant);
        self.non_commites = 0;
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
        self.fils = 1;
        if let Some(w) = self.writer.take() {
            // Une fusion manquee n'est qu'une optimisation perdue.
            if let Err(e) = w.wait_merging_threads() {
                tracing::warn!("fusion abandonnee : {e}");
            }
        }
    }
}

/// Dates du premier et du dernier evenement, lues dans les colonnes.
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

/// Taille des fichiers d'un repertoire, en octets.
fn taille(dir: &Path) -> u64 {
    let Ok(entrees) = std::fs::read_dir(dir) else {
        return 0;
    };
    entrees
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// Nombre de valeurs distinctes de host, source et sourcetype.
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

/// Fichiers d'un bucket dont la somme de controle est fausse.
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
    // Une fusion peut retirer un fichier pendant l'examen d'un bucket hot.
    examiner().and_then(|_| examiner())
}

/// Identifiant d'un bucket : son repertoire sans `db_` (original) ni `rb_`
/// (copie), le meme sur tous les pairs.
fn identifiant(repertoire: &str) -> String {
    let sans = |p| repertoire.strip_prefix(p);
    sans("db_")
        .or(sans("rb_"))
        .unwrap_or(repertoire)
        .to_string()
}

/// Numero local d'un bucket : `hot_v1_<n>` ou `<fin>_<debut>_<n>[_<guid>]`.
fn numero(id: &str) -> u64 {
    id.split('_')
        .nth(2)
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Evenements qu'une panne de courant peut perdre au plus, par bucket.
const MAX_EN_ATTENTE: u64 = 50_000;

/// Evenements a relire au plus dans le journal apres un arret brutal.
const MAX_NON_COMMITES: u64 = 10 * MAX_EN_ATTENTE;

/// Documents transmis ensemble au writer.
const LOT: usize = 500;

/// Fils d'indexation d'un bucket quand le debit est fort : la moitie des coeurs,
/// le reste recoit et cherche.
fn fils_d_indexation() -> usize {
    let coeurs = std::thread::available_parallelism().map_or(1, |n| n.get());
    (coeurs / 2).clamp(1, 4)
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

/// Reglages communs a tous les index.
#[derive(Debug, Clone)]
pub struct BucketConfig {
    /// Memoire allouee au writer tantivy.
    pub mem_budget_bytes: u64,
}

impl Default for BucketConfig {
    fn default() -> Self {
        BucketConfig {
            mem_budget_bytes: 50 * 1024 * 1024,
        }
    }
}

/// Magasin d'index : plusieurs index Urbex, chacun avec ses buckets.
pub struct IndexStore {
    root: PathBuf,
    config: BucketConfig,
    /// Configuration propre a chaque index (indexes.conf).
    per_index: HashMap<String, IndexConfig>,
    /// Reglages que l'API a changes depuis le demarrage.
    regles: Mutex<HashMap<String, IndexConfig>>,
    /// Identifiant du pair, ajoute au nom des buckets d'un cluster.
    guid: Option<String>,
    /// Copies dont une autre est primaire : elles ne sont pas cherchees.
    secondaires: Mutex<HashSet<(String, String)>>,
    /// Ressources annexes du moteur UPL (tables, data models, tags).
    context: Option<Arc<Contexte>>,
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
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        let schema = build_schema();
        let store = IndexStore {
            root,
            config,
            per_index,
            regles: Mutex::new(HashMap::new()),
            guid: None,
            secondaires: Mutex::new(HashSet::new()),
            context: None,
            schema,
            state: Mutex::new(HashMap::new()),
        };
        store.reload()?;
        Ok(store)
    }

    /// Attache un contexte UPL (tables de correspondance, data models, tags).
    pub fn set_context(&mut self, context: Arc<Contexte>) {
        self.context = Some(context);
    }

    /// Marque les buckets de ce pair de cluster par son guid.
    pub fn set_guid(&mut self, guid: String) {
        self.guid = Some(guid);
    }

    /// Fixe, parmi les buckets annonces au manager, ceux que ce pair ne doit
    /// pas chercher. Une copie arrivee depuis l'annonce attend la suivante.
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

    /// Configuration d'un index, declare ou non.
    pub fn config_for(&self, name: &str) -> IndexConfig {
        let regles = self.regles.lock().unwrap();
        regles
            .get(name)
            .or_else(|| self.per_index.get(name))
            .cloned()
            .unwrap_or_else(|| IndexConfig::defaut(name, &self.root))
    }

    /// Change des reglages d'un index en marche. Ceux des buckets hot
    /// attendent le redemarrage.
    pub fn regler(&self, name: &str, changer: impl FnOnce(&mut IndexConfig)) {
        let mut c = self.config_for(name);
        changer(&mut c);
        self.regles.lock().unwrap().insert(name.to_string(), c);
    }

    /// Dossiers qui portent des index : la racine, puis les volumes et les
    /// index places ailleurs.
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

    /// Relit l'arborescence et reconstruit la liste des buckets.
    pub fn reload(&self) -> Result<()> {
        let mut state: HashMap<String, Vec<Bucket>> = HashMap::new();

        // Les index declares, puis ceux que l'API ou une ecriture a crees.
        let mut noms: Vec<String> = self.per_index.keys().cloned().collect();
        for entry in std::fs::read_dir(&self.root)?.flatten() {
            let nom = entry.file_name().to_string_lossy().to_string();
            if entry.path().join("db").is_dir() && !self.per_index.contains_key(&nom) {
                noms.push(nom);
            }
        }
        let mut secondaires = self.secondaires.lock().unwrap();
        for name in noms {
            let cfg = self.config_for(&name);
            for (dir, dir_kind) in [
                (cfg.home_path, BucketKind::Warm),
                (cfg.cold_path, BucketKind::Cold),
                (cfg.thawed_path, BucketKind::Thawed),
            ] {
                if !dir.is_dir() {
                    continue;
                }
                let mut children: Vec<_> =
                    std::fs::read_dir(&dir)?.filter_map(|e| e.ok()).collect();
                children.sort_by_key(|e| e.file_name());
                for child in children {
                    let path = child.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let fname = child.file_name().to_string_lossy().to_string();
                    let kind = if fname.starts_with("hot_") {
                        BucketKind::Hot
                    } else {
                        dir_kind
                    };
                    let id = identifiant(&fname);
                    // Une copie attend que le manager la dise primaire.
                    if fname.starts_with("rb_") {
                        secondaires.insert((name.clone(), id.clone()));
                    }
                    let bucket = Bucket::open(&path, kind, id, &self.schema)?;
                    state.entry(name.clone()).or_default().push(bucket);
                }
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

    /// Cree le bucket hot d'un index s'il n'en a pas. L'index existe alors
    /// meme sans evenement.
    pub fn ensure_index(&self, name: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let buckets = state.entry(name.to_string()).or_default();
        if buckets.iter().any(|b| b.kind == BucketKind::Hot) {
            return Ok(());
        }
        // Le numero ne ressert jamais : il entre dans le nom du bucket.
        let n = buckets.iter().map(|b| numero(&b.id)).max().unwrap_or(0) + 1;
        let id = format!("hot_v1_{n}");
        let path = self.config_for(name).home_path.join(&id);
        // Tantivy exige que le repertoire du bucket existe deja.
        std::fs::create_dir_all(&path)?;
        buckets.push(Bucket::open(&path, BucketKind::Hot, id, &self.schema)?);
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
        let cfg = self.config_for(name);
        for dir in [&cfg.home_path, &cfg.cold_path, &cfg.thawed_path] {
            if dir.exists() {
                std::fs::remove_dir_all(dir)
                    .with_context(|| format!("suppression de {}", dir.display()))?;
            }
        }
        // Un index recree sous ce nom repart des valeurs par defaut.
        self.regles.lock().unwrap().remove(name);
        // Le repertoire de l'index ne part que s'il est vide.
        if let Some(parent) = cfg.home_path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        Ok(true)
    }

    /// Ecrit un evenement dans le bucket hot de l'index ; fait rouler le
    /// bucket si les seuils sont atteints.
    pub fn write_event(&self, name: &str, event: &Event) -> Result<()> {
        self.ecrire(name, std::slice::from_ref(event))
            .map_err(|r| r.cause)
    }

    /// Schema du bucket hot d'un index, cree s'il n'existe pas. Un bucket garde
    /// celui de sa creation.
    fn schema_courant(&self, name: &str) -> Result<Schema> {
        let courant = || {
            let state = self.state.lock().unwrap();
            let hot = state.get(name)?.iter().find(|b| b.kind == BucketKind::Hot);
            hot.map(|b| b.index.schema())
        };
        if let Some(s) = courant() {
            return Ok(s);
        }
        self.ensure_index(name)?;
        courant().ok_or_else(|| anyhow::anyhow!("bucket hot absent"))
    }

    /// Ecrit les evenements d'un index, dans l'ordre. Ils sont convertis en
    /// parallele, avant de prendre le verrou.
    fn ecrire(&self, name: &str, events: &[Event]) -> std::result::Result<(), Refuse> {
        let mut ecrits = 0;
        // Le nom vient de la collecte : il ne doit pas sortir de la racine.
        if !nom_sur(name) {
            let cause = anyhow::anyhow!("nom d'index invalide : {name}");
            return Err(Refuse { ecrits, cause });
        }
        let seuils = match self.per_index.get(name) {
            Some(c) => (c.max_data_bytes, c.max_hot_span_secs),
            None => {
                let c = self.config_for(name);
                (c.max_data_bytes, c.max_hot_span_secs)
            }
        };
        let mut morceaux = VecDeque::new();
        let mut schema = None;
        while ecrits < events.len() {
            let refus = |ecrits| move |cause| Refuse { ecrits, cause };
            let courant = self.schema_courant(name).map_err(refus(ecrits))?;
            if schema.as_ref() != Some(&courant) {
                morceaux = preparer(&courant, &events[ecrits..]);
                schema = Some(courant.clone());
            }
            let mut state = self.state.lock().unwrap();
            let buckets = state.get_mut(name).into_iter().flatten();
            let hot = buckets.into_iter().find(|b| b.kind == BucketKind::Hot);
            // Un roulement, ou une suppression, vient de passer.
            let Some(bucket) = hot.filter(|b| b.index.schema() == courant) else {
                continue;
            };
            let mut plein = false;
            while !plein {
                let Some((n, morceau)) = morceaux.pop_front() else {
                    break;
                };
                let lot = &events[ecrits..ecrits + n];
                // Le bucket roule juste apres l'evenement qui le remplit, et un
                // evenement refuse ne retient pas les autres.
                if n > 1 && (morceau.is_err() || bucket.plein(&lot[..n - 1], seuils)) {
                    for e in lot.chunks(1).rev() {
                        morceaux.push_front((1, Morceau::de(&courant, e)));
                    }
                    continue;
                }
                plein = bucket.plein(lot, seuils);
                morceau
                    .and_then(|m| bucket.ajouter(m, self.config.mem_budget_bytes))
                    .map_err(refus(ecrits))?;
                ecrits += n;
                let e = Etendue::de(lot);
                bucket.bytes += e.octets;
                bucket.start_ms = bucket.start_ms.min(e.debut);
                bucket.end_ms = bucket.end_ms.max(e.fin);
            }
            drop(state);
            if plein {
                // Les evenements sont ecrits : rendre une erreur les ferait
                // resoumettre.
                if let Err(e) = self.roll(name) {
                    tracing::warn!("roulement de {name} remis a plus tard : {e:#}");
                }
            }
        }
        Ok(())
    }

    /// Fait rouler le bucket hot : il devient warm, un nouveau hot est cree.
    pub fn roll(&self, name: &str) -> Result<()> {
        let vide = |b: &Bucket| b.kind == BucketKind::Hot && b.docs == 0;
        let etat = self.state.lock().unwrap();
        if etat.get(name).is_some_and(|l| l.iter().any(vide)) {
            return Ok(());
        }
        drop(etat);
        // L'etat reste verrouille jusqu'a la reouverture : une recherche ne doit
        // pas passer pendant que le bucket n'y figure plus.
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
        let old = buckets.remove(pos);

        // Renommage : db_<fin>_<debut>_<numero>[_<guid>], en secondes.
        let mut id = format!(
            "{}_{}_{}",
            old.end_ms.div_euclid(1000),
            old.start_ms.div_euclid(1000),
            numero(&old.id)
        );
        if let Some(guid) = &self.guid {
            id += &format!("_{guid}");
        }
        let target = old.path.with_file_name(format!("db_{id}"));
        if let Err(e) = reessayer(|| Ok(std::fs::rename(&old.path, &target)?)) {
            buckets.push(old);
            return Err(e);
        }
        buckets.push(Bucket::open(&target, BucketKind::Warm, id, &self.schema)?);
        drop(old);
        drop(state);

        // Nouveau bucket hot pour la suite des ecritures.
        self.ensure_index(name)?;
        Ok(())
    }

    /// Recoit la copie d'un bucket d'un autre pair.
    pub fn receive_bucket(&self, index: &str, bucket_id: &str, archive: &[u8]) -> Result<PathBuf> {
        // Le nom d'index et l'identifiant de bucket viennent de l'URL : ils
        // doivent rester des noms simples, sans quoi le repertoire cible
        // pourrait sortir de la racine des index (ou de la destination).
        if !nom_sur(index) || !nom_sur(bucket_id) {
            anyhow::bail!("nom d'index ou de bucket invalide : {index}/{bucket_id}");
        }
        let cfg = self.config_for(index);
        // Le nom commence par la date du dernier evenement : une copie deja
        // perimee serait gelee aussitot, puis redemandee sans fin.
        let fin = bucket_id
            .split('_')
            .next()
            .and_then(|s| s.parse::<i64>().ok());
        if fin.is_some_and(|f| crate::time::now_millis() / 1000 - f > cfg.frozen_secs) {
            anyhow::bail!("le bucket {bucket_id} a depasse la retention de l'index {index}");
        }
        let dir = cfg.home_path.join(format!("rb_{bucket_id}"));
        // Tant que le manager n'a rien dit, l'original reste primaire.
        let cle = (index.to_string(), bucket_id.to_string());
        self.secondaires.lock().unwrap().insert(cle);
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

        let bucket = Bucket::open(&dir, BucketKind::Warm, bucket_id.to_string(), &self.schema)?;
        {
            let mut state = self.state.lock().unwrap();
            state.entry(index.to_string()).or_default().push(bucket);
        }
        Ok(dir)
    }

    /// Applique la retention : les buckets warm en trop passent en cold, les
    /// buckets trop vieux ou qui depassent la taille de l'index sont geles.
    pub fn age_buckets(&self, name: &str) -> Result<()> {
        let now_ms = crate::time::now_millis();
        let cfg = self.config_for(name);
        let (mut to_cold, mut to_freeze) = (Vec::new(), Vec::new());
        {
            let state = self.state.lock().unwrap();
            let Some(buckets) = state.get(name) else {
                return Ok(());
            };
            // Du plus ancien au plus recent, sans les buckets restaures.
            let mut l: Vec<&Bucket> = buckets
                .iter()
                .filter(|b| matches!(b.kind, BucketKind::Warm | BucketKind::Cold))
                .collect();
            l.sort_by_key(|b| b.end_ms);
            let mut total: u64 = buckets.iter().map(|b| b.bytes).sum();
            let mut warm = l.iter().filter(|b| b.kind == BucketKind::Warm).count();
            for b in l {
                if (now_ms - b.end_ms) / 1000 > cfg.frozen_secs || total > cfg.max_total_bytes {
                    total -= b.bytes;
                    warm -= usize::from(b.kind == BucketKind::Warm);
                    to_freeze.push(b.path.clone());
                } else if b.kind == BucketKind::Warm && warm > cfg.max_warm {
                    warm -= 1;
                    to_cold.push(b.path.clone());
                }
            }
        }
        for from in to_cold {
            self.passer_en_cold(name, &from)?;
        }
        for from in to_freeze {
            self.geler(name, &from);
        }
        Ok(())
    }

    /// Ramene chaque volume sous sa taille maximale, tous index confondus : le
    /// bucket dont le dernier evenement est le plus ancien part d'abord. De
    /// warm, il passe en cold si `coldPath` est ailleurs ; sinon il est gele.
    pub fn age_volumes(&self) -> Result<()> {
        let mut limites: BTreeMap<&str, u64> = BTreeMap::new();
        for c in self.per_index.values() {
            for v in [&c.home_volume, &c.cold_volume].into_iter().flatten() {
                limites.extend(v.max_bytes.map(|max| (v.nom.as_str(), max)));
            }
        }
        for (volume, max) in limites {
            let mut total = 0;
            let mut candidats = Vec::new();
            for (nom, buckets) in self.state.lock().unwrap().iter() {
                let Some(c) = self.per_index.get(nom) else {
                    continue;
                };
                let dans = |v: &Option<Volume>| v.as_ref().is_some_and(|v| v.nom == volume);
                for b in buckets {
                    let ici = match b.kind {
                        BucketKind::Hot | BucketKind::Warm => dans(&c.home_volume),
                        BucketKind::Cold => dans(&c.cold_volume),
                        BucketKind::Thawed => false,
                    };
                    if ici {
                        total += b.bytes;
                    }
                    if ici && b.kind != BucketKind::Hot {
                        let en_cold = b.kind == BucketKind::Warm && !dans(&c.cold_volume);
                        candidats.push((b.end_ms, nom.clone(), b.path.clone(), b.bytes, en_cold));
                    }
                }
            }
            candidats.sort();
            for (_, nom, chemin, octets, en_cold) in candidats {
                if total <= max {
                    break;
                }
                total -= octets;
                if en_cold {
                    self.passer_en_cold(&nom, &chemin)?;
                } else {
                    self.geler(&nom, &chemin);
                }
            }
        }
        Ok(())
    }

    fn passer_en_cold(&self, name: &str, from: &Path) -> Result<()> {
        let Some(bucket) = self.retirer(name, from) else {
            return Ok(());
        };
        let cold = self.config_for(name).cold_path;
        let target = cold.join(from.file_name().unwrap_or_default());
        let id = bucket.id.clone();
        // Le handle d'index doit etre libere avant le deplacement.
        drop(bucket);
        let deplace = std::fs::create_dir_all(&cold)
            .map_err(Into::into)
            .and_then(|_| reessayer(|| deplacer(from, &target)));
        let (path, kind) = match deplace {
            Ok(()) => (target.as_path(), BucketKind::Cold),
            Err(e) => {
                tracing::warn!("bucket {} reste en warm : {e:#}", from.display());
                (from, BucketKind::Warm)
            }
        };
        let bucket = Bucket::open(path, kind, id, &self.schema)?;
        let mut state = self.state.lock().unwrap();
        state.entry(name.to_string()).or_default().push(bucket);
        Ok(())
    }

    /// Archive un bucket dans `coldToFrozenDir`, ou le supprime.
    fn geler(&self, name: &str, from: &Path) {
        drop(self.retirer(name, from));
        let issue = match &self.config_for(name).frozen_dir {
            Some(dir) => std::fs::create_dir_all(dir)
                .map_err(Into::into)
                .and_then(|_| deplacer(from, &dir.join(from.file_name().unwrap_or_default()))),
            None => std::fs::remove_dir_all(from).map_err(Into::into),
        };
        if let Err(e) = issue {
            tracing::warn!("gel de {} incomplet : {e:#}", from.display());
        }
    }

    /// Retire un bucket de l'etat, d'apres son repertoire.
    fn retirer(&self, name: &str, path: &Path) -> Option<Bucket> {
        let mut state = self.state.lock().unwrap();
        let buckets = state.get_mut(name)?;
        let pos = buckets.iter().position(|b| b.path == path)?;
        Some(buckets.remove(pos))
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

    /// Met sur le disque tout ce qui a ete ecrit, sans attendre un commit : un
    /// arret brutal ne le perd plus.
    pub fn mettre_a_l_abri(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for b in state.values_mut().flatten() {
            b.journal.synchroniser()?;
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

    /// Octets occupes par un index.
    pub fn taille(&self, name: &str) -> u64 {
        let state = self.state.lock().unwrap();
        state
            .get(name)
            .map_or(0, |l| l.iter().map(|b| b.bytes).sum())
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

/// Deplace un repertoire, par copie si la destination est sur un autre disque.
fn deplacer(de: &Path, vers: &Path) -> Result<()> {
    if std::fs::rename(de, vers).is_ok() {
        return Ok(());
    }
    std::fs::create_dir_all(vers)?;
    for f in std::fs::read_dir(de)? {
        let f = f?;
        std::fs::copy(f.path(), vers.join(f.file_name()))?;
    }
    std::fs::remove_dir_all(de)?;
    Ok(())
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

/// Construit le document tantivy a partir d'un evenement ; `ordre` est son rang
/// d'arrivee dans le bucket.
/// Des evenements convertis pour l'index et pour le journal ; il ne leur manque
/// que leur rang d'arrivee dans le bucket.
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

/// Volume et dates extremes d'une suite d'evenements.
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

/// Evenements d'un morceau au moins : moins ne vaut pas de lancer un fil.
const PAR_FIL: usize = if cfg!(test) { 3 } else { 200 };

/// Convertit des evenements, en parallele ; chaque morceau avec leur nombre.
fn preparer(schema: &Schema, events: &[Event]) -> VecDeque<(usize, Result<Morceau>)> {
    let convertir = |lot: &[Event]| (lot.len(), Morceau::de(schema, lot));
    crate::parallele::sur_les_lots(events, PAR_FIL, convertir).into()
}

/// Document d'un evenement, sans son rang d'arrivee.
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

/// Mots et nombres des valeurs qu'une recherche `champ=valeur` ne trouverait
/// pas dans les mots du texte brut.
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
    // Un JSON peut ecrire « \\u00e9 » pour « e accent aigu ».
    if event.raw.contains('\\') && event.raw.trim_start().starts_with(['{', '[']) {
        for v in crate::langage::extraire(&event.raw).values() {
            v.valeurs().iter().for_each(|v| ajouter(v));
        }
    }
    out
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

/// Construit la requete tantivy pour un ensemble de contraintes.
fn build_query(schema: &Schema, req: &SearchRequest) -> Box<dyn Query> {
    let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();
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
    Box::new(BooleanQuery::new(clauses))
}

/// Traduit une condition sur les mots ; `None` si elle n'ecarte rien.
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
        // Un bucket sans ce champ ne sait pas ecarter une valeur.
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

/// Releve la date et l'adresse de chaque document trouve.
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

/// Un evenement trouve, pas encore lu.
struct Repere {
    time: i64,
    /// Rang du bucket dans la liste, puis place dans le bucket : l'ordre de
    /// deux evenements de meme date.
    bucket: usize,
    ordre: u64,
    adresse: DocAddress,
}

/// Garde les `limite` plus recents, et ceux de la meme date que le dernier.
fn garder_recents(l: &mut Vec<Repere>, limite: usize) {
    if l.len() > limite {
        let (_, dernier, _) =
            l.select_nth_unstable_by_key(limite - 1, |r| std::cmp::Reverse(r.time));
        let seuil = dernier.time;
        l.retain(|r| r.time >= seuil);
    }
}

/// Trie les reperes du plus recent au plus ancien, puis par ordre d'arrivee.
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

/// Lit des evenements dans l'ordre des reperes. `leger` : sans leur texte.
fn lire_reperes(
    ouverts: &BTreeMap<usize, (String, Searcher)>,
    reperes: &[Repere],
    leger: bool,
) -> Result<Vec<Event>> {
    /// Metadonnees d'un segment, si elles y sont en colonnes.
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

/// Blocs de textes gardes decompresses, par segment et par fil.
const BLOCS_EN_CACHE: usize = 20;

/// Lecteur d'un bucket ; `None` s'il vient d'etre deplace ou gele.
fn ouvrir(chemin: &Path) -> Result<Option<Searcher>> {
    let Ok(index) = Index::open_in_dir(chemin) else {
        return Ok(None);
    };
    let lecteur = index
        .reader_builder()
        .reload_policy(ReloadPolicy::Manual)
        .try_into()?;
    Ok(Some(lecteur.searcher()))
}

impl IndexStore {
    /// Buckets que vise une recherche : index, repertoire et date du dernier
    /// evenement.
    fn a_chercher(&self, req: &SearchRequest) -> Result<Vec<(String, PathBuf, i64)>> {
        // Les evenements recents resident dans le writer non committe : on
        // commit avant d'interroger les index.
        self.commit()?;

        let demandes: BTreeSet<String> = if req.indexes.is_empty() {
            BTreeSet::from(["*".to_string()])
        } else {
            req.indexes.iter().cloned().collect()
        };
        let permis: BTreeSet<String> = req.permis.iter().cloned().collect();
        let interdits: BTreeSet<String> = req.interdits.iter().cloned().collect();
        let mut names = self.index_names();
        names.retain(|n| {
            crate::auth::index_permis(&demandes, n)
                && (permis.is_empty() || crate::auth::index_permis(&permis, n))
                && !crate::auth::index_permis(&interdits, n)
                && match req.genre {
                    Genre::Tous => true,
                    g => self.config_for(n).metriques == (g == Genre::Metriques),
                }
        });
        let mut buckets: Vec<(String, PathBuf, i64)> = Vec::new();
        {
            let secondaires = self.secondaires.lock().unwrap();
            let state = self.state.lock().unwrap();
            for name in names {
                for b in state.get(&name).into_iter().flatten() {
                    // Un bucket hors de la periode n'est pas ouvert.
                    if !secondaires.contains(&(name.clone(), b.id.clone()))
                        && req.earliest.is_none_or(|t| b.end_ms >= t)
                        && req.latest.is_none_or(|t| b.start_ms <= t)
                    {
                        buckets.push((name.clone(), b.path.clone(), b.end_ms));
                    }
                }
            }
        }
        Ok(buckets)
    }
}

impl Backend for IndexStore {
    fn context(&self) -> Option<Arc<Contexte>> {
        self.context.clone()
    }

    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        let limite = req.limit.max(1);
        let buckets = self.a_chercher(req)?;
        // Du plus recent au plus ancien : la page se remplit sans ouvrir les
        // buckets qui la precedent tous.
        let mut ordre: Vec<usize> = (0..buckets.len()).collect();
        ordre.sort_by_key(|i| std::cmp::Reverse(buckets[*i].2));
        let mut ouverts: BTreeMap<usize, (String, Searcher)> = BTreeMap::new();
        let mut reperes: Vec<Repere> = Vec::new();
        for i in ordre {
            let (nom, chemin, fin) = &buckets[i];
            if reperes.len() >= limite && reperes.iter().all(|r| r.time > *fin) {
                break;
            }
            let Some(chercheur) = ouvrir(chemin)? else {
                continue;
            };
            let trouves = chercheur.search(&build_query(chercheur.schema(), req), &Dates)?;
            reperes.extend(trouves.into_iter().map(|(time, adresse)| Repere {
                time,
                bucket: i,
                ordre: 0,
                adresse,
            }));
            garder_recents(&mut reperes, limite);
            ouverts.insert(i, (nom.clone(), chercheur));
        }
        ordonner(&ouverts, &mut reperes);
        let lots = crate::parallele::sur_les_lots(&reperes, 2_000, |lot| {
            lire_reperes(&ouverts, lot, req.leger)
        });
        let mut out = Vec::with_capacity(reperes.len());
        for lot in lots {
            out.append(&mut lot?);
        }
        Ok(out)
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

    /// Bucket hot de `main`.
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
            let suivant = journal::marque(bucket.journal.numero + 1);
            let mut commit = bucket.writer.as_mut().unwrap().prepare_commit().unwrap();
            commit.set_payload(&suivant);
            commit.commit().unwrap();
            // L'erreur survient apres l'ecriture du commit.
            bucket.abandonner_writer();
        }
        assert_eq!(compter(&store), 1);
        store.write_event("main", &sample_event()).unwrap();
        assert_eq!(compter(&store), 2);
    }

    /// Copie le repertoire tel qu'un arret brutal le laisserait.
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
        // Perdu avec la memoire du processus.
        e.raw = "n10".into();
        store.write_event("main", &e).unwrap();
        photographier(&dir.join("a"), &dir.join("b"));
        // Une ecriture coupee net laisse une fin illisible.
        let journal = dir.join("b/main/db/hot_v1_1/journal.1");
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
        // Un second processus ne touche pas au journal du premier.
        let autre = IndexStore::open(dir.join("a"), BucketConfig::default()).unwrap();
        assert_eq!(lire(&autre).len(), 3);
        assert_eq!(lire(&store).len(), 11);
        assert_eq!(lire(&autre).len(), 11);
        // Le verrou rendu, il ecrit a la suite, et le premier le voit.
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
        // Tel que l'ecrivait la version d'avant : pas de rang d'arrivee, et un
        // jeton quelconque dans les metadonnees de l'index.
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
        // Il continue de recevoir, avec un journal, puis roule.
        store.write_event("main", &event_at("n5", 2_000)).unwrap();
        store.mettre_a_l_abri().unwrap();
        drop(store);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &event_at("n6", 3_000)).unwrap();
        store.roll("main").unwrap();
        let attendu = ["n6", "n5", "n0", "n1", "n2", "n3", "n4"];
        assert_eq!(bruts(&store), attendu);
    }

    /// Bruts d'un index, du plus ancien au plus recent, et ses buckets.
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
        // Des dates en dents de scie, des ecarts qui font rouler le bucket.
        let jour = 86_400_000;
        let mut l: Vec<Event> = (0..400)
            .map(|i| event_at(&format!("n{i}"), (i % 7) * 1_000 + i / 90 * 100 * jour))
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
        // Un refus dit ou reprendre.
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
        // Un octet abime ecarte son bloc et la suite, sans rien inventer.
        let hot = dir.join("c/main/db/hot_v1_1");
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
        // Assez pour passer a plusieurs fils ; le writer y tombe une fois.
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

    /// Lit un index page par page.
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
        // Trois buckets qui se recouvrent, et des dates partagees.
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
        // Sans le texte, les memes evenements.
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
        // Une branche qui n'ecarte rien annule les autres.
        assert_eq!(n(Mots::Ou(vec![Mots::Tout, Mots::Texte(mots(&["eu"]))])), 6);
    }

    #[test]
    fn un_bucket_d_avant_les_valeurs_reste_lisible() {
        let dir = test_dir("ancien-schema");
        let _ = std::fs::remove_dir_all(&dir);
        let hot = dir.join("main/db/hot_v1_1");
        std::fs::create_dir_all(&hot).unwrap();
        // Le schema d'alors : ni valeurs, ni metadonnees en colonnes.
        let mut sb = Schema::builder();
        sb.add_i64_field(F_TIME, NumericOptions::default().set_stored().set_fast());
        for nom in [F_HOST, F_SOURCE, F_SOURCETYPE] {
            sb.add_text_field(nom, tantivy::schema::STRING | tantivy::schema::STORED);
        }
        sb.add_text_field(F_ALL, tantivy::schema::TEXT);
        sb.add_text_field(F_RAW, tantivy::schema::STORED);
        sb.add_text_field(F_FIELDS, tantivy::schema::STORED);
        Index::create_in_dir(&hot, sb.build()).unwrap();
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        for raw in ["a=200.0", "a=300"] {
            store.write_event("main", &event_at(raw, 1)).unwrap();
        }
        store.commit().unwrap();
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
            mots: Mots::Ou(vec![
                Mots::Texte(vec!["alpha".into()]),
                Mots::Texte(vec!["beta".into()]),
            ]),
            limit: 10,
            ..Default::default()
        };
        let out = store.search(&req).unwrap();
        assert_eq!(out.len(), 2, "alpha ou beta");

        // Un seul groupe : les deux termes sont cumules.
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

        // L'evenement reste interrogeable apres roulement.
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
        // 1970-01-02 : un bucket warm sur le jour, puis un bucket hot.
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
        // Les deux bornes sont comprises.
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
        // Un fichier modifie n'a plus la bonne somme de controle.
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
        // Le flux traverse collect inchange.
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

        // Un nom d index dangereux est refuse.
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
        // Une copie n'est cherchee que si le manager la dit primaire.
        assert_eq!(compter(&dest), 0);
        // Le manager ne savait rien d'elle : elle attend toujours.
        dest.set_secondaires(&[], []);
        assert_eq!(compter(&dest), 0);
        dest.set_secondaires(&dest.bucket_ids(), []);
        assert_eq!(compter(&dest), 1);
        drop(dest);
        let dest = IndexStore::open(dir.join("dest"), BucketConfig::default()).unwrap();
        assert_eq!(compter(&dest), 0);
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
        // Rouler un bucket vide ne fait rien.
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
            // `a` a son cold ailleurs, `b` sur le meme volume.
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
        // Il manque la place de deux buckets : les deux plus vieux partent.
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
        // Le volume du cold se vide a son tour, sans toucher au premier.
        let store = ranger(None, Some(1));
        store.age_volumes().unwrap();
        assert_eq!(etats(&store), [("a", 3000, "warm"), ("b", 4000, "warm")]);
    }

    #[test]
    fn un_bucket_hot_couvre_une_etendue_de_temps_bornee() {
        let dir = test_dir("etendue");
        let _ = std::fs::remove_dir_all(&dir);
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        store.write_event("main", &event_at("a", 0)).unwrap();
        store
            .write_event("main", &event_at("b", 100 * 86_400_000))
            .unwrap();
        store
            .write_event("main", &event_at("c", 100 * 86_400_000))
            .unwrap();
        assert_eq!(store.bucket_summary("main").len(), 2);
        assert_eq!(compter(&store), 3);
    }
}

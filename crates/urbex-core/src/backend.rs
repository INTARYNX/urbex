//! What the search engine expects from an event store.

use crate::bases::federation::Federe;
use crate::bases::mongodb::{self, Collection};
use crate::bases::objets::{Consultation, Sortie};
use crate::bases::opensearch::{Client, Documents};
use crate::bases::splunk::{self, Splunk};
use crate::bases::Base;
use crate::connaissances::Cles;
use crate::context::Contexte;
use crate::event::Event;
use crate::langage::resumes::{DemandeDeResumes, GroupesDeResumes};
use crate::langage::Resultat;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;

/// Indexes to read, according to their `datatype`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub enum Genre {
    #[default]
    Evenements,
    Metriques,
    Tous,
}

/// Indexable constraints passed to the store. This is also the body of the
/// search a cluster master sends to its peers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchRequest {
    /// Indexes asked for, wildcards allowed; all, except internal ones, if empty.
    pub indexes: Vec<String>,
    /// Indexes the account may read; no restriction if empty.
    pub permis: Vec<String>,
    /// Indexes it may not read; they win over `permis`.
    pub interdits: Vec<String>,
    /// Bornes en millisecondes, incluses.
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
    /// Words the index can check; the caller always filters again.
    pub mots: Mots,
    /// (field, values): the metadata is one of the values, wildcards allowed,
    /// whatever the case. Entries accumulate (AND).
    pub metadata_any: Vec<(String, Vec<String>)>,
    /// Only the date, the index and the metadata matter: neither raw text nor
    /// fields in the answer.
    pub leger: bool,
    pub genre: Genre,
    /// Page size aimed at.
    pub limit: usize,
    /// Only holds in this process.
    #[serde(skip)]
    pub part: Part,
    /// What the queried indexer already returned through its summaries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rendus: Option<Rendus>,
}

/// The events of a store that remain to be read. A bucket is designated there by
/// its key, an event by its arrival rank in the bucket.
#[derive(Debug, Clone, Default)]
pub struct Part {
    /// (bucket, n): its first `n` events are known through a summary.
    pub couverts: Vec<(u64, u64)>,
    /// (bucket, from, to): nothing but these ranks, `to` excluded.
    pub seul: Option<(u64, u64, u64)>,
    /// What each indexer already returned, by address.
    pub ailleurs: Vec<(String, Rendus)>,
}

/// Events the summaries of an indexer already gave.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rendus {
    /// Bucket keys only hold for this store, opened this time.
    pub instance: u64,
    /// Like `Part::couverts`.
    pub couverts: Vec<(u64, u64)>,
}

/// All the events.
pub static TOUT: Part = Part {
    couverts: Vec::new(),
    seul: None,
    ailleurs: Vec::new(),
};

impl Part {
    /// What this indexer already returned.
    pub fn rendus_par(&self, adresse: &str) -> Option<Rendus> {
        let un = self.ailleurs.iter().find(|(a, _)| a == adresse);
        un.map(|(_, r)| r.clone())
    }

    /// Ranks to read in a bucket of `docs` events; `None` if none.
    pub fn rangs(&self, cle: u64, docs: u64) -> Option<(u64, u64)> {
        if let Some((c, de, a)) = self.seul {
            return (c == cle).then_some((de, a));
        }
        match self.couverts.iter().find(|c| c.0 == cle) {
            Some((_, n)) => (*n < docs).then_some((*n, u64::MAX)),
            None => Some((0, u64::MAX)),
        }
    }
}

/// Summary of a data model over the start of a bucket.
#[derive(Debug, Clone)]
pub struct ResumeDeBucket {
    /// Key of the bucket.
    pub cle: u64,
    /// Files that follow one another from rank 0, and the rank where each stops.
    pub fichiers: Vec<(PathBuf, u64)>,
}

/// Condition on the words of an event. It may let too many through, never too
/// few.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum Mots {
    #[default]
    Tout,
    Et(Vec<Mots>),
    Ou(Vec<Mots>),
    /// Words all present in the raw text.
    Texte(Vec<String>),
    /// Words of the value of a field: in the raw text, or in the values the text
    /// does not write that way.
    Valeur(Vec<String>),
    /// Short form of a number the text writes otherwise (`200.0`).
    Nombre(String),
    /// Metadata (host, source, sourcetype) that follows this pattern, whatever the
    /// case.
    Meta(String, String),
}

/// A bucket, as `dbinspect` shows it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InfoBucket {
    pub index: String,
    pub serveur: String,
    pub numero: u64,
    /// Node that created the bucket; empty if unknown.
    pub guid: String,
    pub etat: String,
    pub chemin: String,
    /// Dates of the first and last event, in milliseconds.
    pub debut: i64,
    pub fin: i64,
    /// A still empty index has a bucket without events.
    pub evenements: u64,
    pub octets: u64,
    /// Last modification of the directory, in seconds.
    pub modifie: i64,
    /// Number of values of host, source and sourcetype.
    pub distincts: [u64; 3],
    /// What is damaged, if the examination was asked for.
    pub degat: Option<String>,
}

/// Counts asked from the store, without reading the events.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DemandeDeComptes {
    /// Index, rights and time range; words and metadata do not serve there.
    pub recherche: SearchRequest,
    /// Metadata to tell apart, among host, source and sourcetype.
    pub par: Vec<String>,
    /// Width of the time slices to tell apart, in milliseconds.
    pub tranche: Option<i64>,
    /// Dates of the first and last event of each group.
    pub dates: bool,
}

/// Events that share the metadata and the slice asked for. A metadata not asked
/// for is empty; a date not asked for is 0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Compte {
    pub index: String,
    pub host: String,
    pub source: String,
    pub sourcetype: String,
    pub n: u64,
    pub min: i64,
    pub max: i64,
}

/// Job whose results `loadjob` reads again.
#[derive(Debug, Clone, Copy)]
pub enum RefJob<'a> {
    Sid(&'a str),
    /// Last scheduled run of a search; `rang` 1 designates the previous one.
    Sauvegardee {
        compte: &'a str,
        app: &'a str,
        nom: &'a str,
        rang: usize,
    },
}

/// Event store, local (Tantivy) or distributed.
pub trait Backend: Sync {
    /// A page of events, newest first: the last `limit` ones, and all those that
    /// share the millisecond of the oldest of them. The next page is therefore asked
    /// with `latest` just before that date; a page shorter than `limit` is the last
    /// one.
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>>;

    /// The same page, handed over in slices of `tranche` events at most, newest first,
    /// so that a store can avoid holding all of it. `recevoir` returns false to stop.
    /// An empty page is one empty slice.
    fn search_par_tranches(
        &self,
        req: &SearchRequest,
        tranche: usize,
        recevoir: &mut dyn FnMut(Vec<Event>) -> Result<bool>,
    ) -> Result<()> {
        let _ = tranche;
        recevoir(self.search(req)?)?;
        Ok(())
    }

    /// Buckets of the indexes of the request, bounds included. `examiner`: reads
    /// their files again to find those that are damaged.
    fn buckets(&self, req: &SearchRequest, examiner: bool) -> Result<Vec<InfoBucket>> {
        let _ = (req, examiner);
        Ok(Vec::new())
    }

    /// Exact counts of the events; `None` if the store cannot give them: the caller
    /// then reads the events.
    fn compter(&self, demande: &DemandeDeComptes) -> Result<Option<Vec<Compte>>> {
        let _ = demande;
        Ok(None)
    }

    /// Summaries of a data model in the buckets the request targets; none if the
    /// store holds none.
    fn resumes(&self, req: &SearchRequest, empreinte: &str) -> Result<Vec<ResumeDeBucket>> {
        let _ = (req, empreinte);
        Ok(Vec::new())
    }

    /// What the summaries of remote indexers return, by address. Those that do not
    /// answer are not in it: their events are read.
    fn resumes_distants(&self, demande: &DemandeDeResumes) -> Vec<(String, GroupesDeResumes)> {
        let _ = demande;
        Vec::new()
    }

    /// Side resources: lookup tables, data models, tags. Their absence is not an
    /// error: only the commands that need them fail.
    fn context(&self) -> Option<Arc<Contexte>> {
        None
    }

    /// True if the account has this capability; outside a server, nothing limits it.
    fn peut(&self, capacite: &str) -> bool {
        let _ = capacite;
        true
    }

    /// Indexes searched when the query names none (`srchIndexesDefault`); all if the
    /// list is empty.
    fn index_defaut(&self) -> Vec<String> {
        Vec::new()
    }

    /// Filter imposed by the account's roles (`srchFilter`).
    fn filtre(&self) -> Option<String> {
        None
    }

    /// Stanza of `macros.conf`: `name`, or `name(2)` for two arguments.
    fn macro_de(&self, stanza: &str) -> Option<Cles> {
        self.context()?.connaissances().macros.get(stanza).cloned()
    }

    /// Parameters of a search of `savedsearches.conf`.
    fn recherche_sauvegardee(&self, nom: &str) -> Option<Cles> {
        let _ = nom;
        None
    }

    /// Kept results of a job the account may read.
    fn job(&self, job: &RefJob) -> Option<Arc<Resultat>> {
        let _ = job;
        None
    }

    /// Reads an address of the management API: the server name, and the JSON body or
    /// the HTTP status of the refusal.
    fn rest(&self, adresse: &str) -> Result<(String, Result<serde_json::Value, String>)> {
        let _ = adresse;
        Err(anyhow::anyhow!(
            "The rest command is only available on a running server."
        ))
    }

    /// Opens a connection of `db_connections.conf`, with the rights of the account;
    /// `delai` bounds each query, in seconds.
    fn base(&self, nom: &str, delai: u64) -> Result<Box<dyn Base>> {
        let c = self.context();
        c.map(|c| c.bases())
            .unwrap_or_default()
            .ouvrir(nom, None, delai)
    }

    /// The table of a federated index, by its name without `federated:`.
    fn federe(&self, nom: &str) -> Option<Federe> {
        self.context()?.bases().federe(nom).cloned()
    }

    /// The federated index of a text engine, by its name without `federated:`.
    fn documents(&self, nom: &str) -> Option<Documents> {
        self.context()?.bases().documents(nom).cloned()
    }

    /// Its source, opened with its account.
    fn source_de_documents(&self, d: &Documents, delai: u64) -> Result<Client> {
        match self.context() {
            Some(c) => c.bases().joindre_documents(d, None, delai),
            None => Client::ouvrir(d, "", delai),
        }
    }

    /// The federated index of a MongoDB collection, by its name without `federated:`.
    fn collection(&self, nom: &str) -> Option<Collection> {
        self.context()?.bases().collection(nom).cloned()
    }

    /// Its source, opened with its account.
    fn joindre_collection(&self, d: &Collection, delai: u64) -> Result<mongodb::Client> {
        match self.context() {
            Some(c) => c.bases().joindre_collection(d, None, delai),
            None => mongodb::Client::ouvrir(d, "", delai),
        }
    }

    /// The federated index of another Splunk, by its name without `federated:`.
    fn splunk(&self, nom: &str) -> Option<Splunk> {
        self.context()?.bases().splunk(nom).cloned()
    }

    /// Its source, opened with the service account of the provider.
    fn joindre_splunk(&self, s: &Splunk) -> Result<splunk::Client> {
        let c = self.context();
        c.map(|c| c.bases()).unwrap_or_default().joindre_splunk(s)
    }

    /// True if the account may read this index; outside a server, nothing limits it.
    fn index_lisible(&self, index: &str) -> bool {
        let _ = index;
        true
    }

    /// An output of `db_outputs.conf` and its database, with the rights of the account.
    fn sortie_de_base(&self, nom: &str) -> Result<(Sortie, Box<dyn Base>)> {
        let c = self.context();
        let bases = c.map(|c| c.bases()).unwrap_or_default();
        bases.sortie(nom, None)
    }

    /// A lookup of `db_lookups.conf`, with the rights of the account.
    fn consultation(&self, nom: &str) -> Result<Consultation> {
        let c = self.context();
        let bases = c.map(|c| c.bases()).unwrap_or_default();
        bases.consultation(nom, None)
    }

    /// Information to attach to the results.
    fn informer(&self, texte: String) {
        tracing::info!("{texte}");
    }

    /// Message to attach to the results.
    fn avertir(&self, texte: String) {
        tracing::warn!("{texte}");
    }

    /// Adds events to an index (`collect` command).
    fn collect(&self, index: &str, events: &[Event]) -> Result<()> {
        let _ = (index, events);
        Err(anyhow::anyhow!(
            "collect n'est pas disponible sur ce magasin"
        ))
    }
}

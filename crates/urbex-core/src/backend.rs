//! Ce que le moteur de recherche attend d'un magasin d'evenements.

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

/// Index a lire, selon leur `datatype`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub enum Genre {
    #[default]
    Evenements,
    Metriques,
    Tous,
}

/// Contraintes indexables transmises au magasin. C'est aussi le corps de la
/// recherche qu'un master de cluster envoie a ses pairs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchRequest {
    /// Index demandes, jokers admis ; tous, sauf les internes, si vide.
    pub indexes: Vec<String>,
    /// Index que le compte a le droit de lire ; sans restriction si vide.
    pub permis: Vec<String>,
    /// Index qu'il n'a pas le droit de lire ; ils l'emportent sur `permis`.
    pub interdits: Vec<String>,
    /// Bornes en millisecondes, incluses.
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
    /// Mots que l'index peut verifier ; l'appelant refiltre toujours.
    pub mots: Mots,
    /// (champ, valeurs) : la metadonnee vaut l'une des valeurs, jokers admis,
    /// sans tenir compte de la casse. Les entrees sont cumulees (ET).
    pub metadata_any: Vec<(String, Vec<String>)>,
    /// Seuls la date, l'index et les metadonnees importent : ni texte brut ni
    /// champs dans la reponse.
    pub leger: bool,
    pub genre: Genre,
    /// Taille de page visee.
    pub limit: usize,
    /// Ne vaut que dans ce processus.
    #[serde(skip)]
    pub part: Part,
    /// Ce que l'indexeur interroge a deja rendu par ses resumes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rendus: Option<Rendus>,
}

/// Les evenements d'un magasin qu'il reste a lire. Un bucket s'y designe par sa
/// cle, un evenement par son rang d'arrivee dans le bucket.
#[derive(Debug, Clone, Default)]
pub struct Part {
    /// (bucket, n) : ses `n` premiers evenements sont connus par un resume.
    pub couverts: Vec<(u64, u64)>,
    /// (bucket, de, a) : rien d'autre que ces rangs, `a` exclu.
    pub seul: Option<(u64, u64, u64)>,
    /// Ce que chaque indexeur a deja rendu, par adresse.
    pub ailleurs: Vec<(String, Rendus)>,
}

/// Evenements que les resumes d'un indexeur ont deja donnes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rendus {
    /// Les cles des buckets ne valent que pour ce magasin, ouvert cette fois.
    pub instance: u64,
    /// Comme `Part::couverts`.
    pub couverts: Vec<(u64, u64)>,
}

/// Tous les evenements.
pub static TOUT: Part = Part {
    couverts: Vec::new(),
    seul: None,
    ailleurs: Vec::new(),
};

impl Part {
    /// Ce que cet indexeur a deja rendu.
    pub fn rendus_par(&self, adresse: &str) -> Option<Rendus> {
        let un = self.ailleurs.iter().find(|(a, _)| a == adresse);
        un.map(|(_, r)| r.clone())
    }

    /// Rangs a lire dans un bucket de `docs` evenements ; `None` si aucun.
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

/// Resume d'un data model sur le debut d'un bucket.
#[derive(Debug, Clone)]
pub struct ResumeDeBucket {
    /// Cle du bucket.
    pub cle: u64,
    /// Fichiers qui se suivent depuis le rang 0, et le rang ou chacun s'arrete.
    pub fichiers: Vec<(PathBuf, u64)>,
}

/// Condition sur les mots d'un evenement. Elle peut en laisser passer trop,
/// jamais trop peu.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum Mots {
    #[default]
    Tout,
    Et(Vec<Mots>),
    Ou(Vec<Mots>),
    /// Mots tous presents dans le texte brut.
    Texte(Vec<String>),
    /// Mots de la valeur d'un champ : dans le texte brut, ou dans les valeurs
    /// que le texte n'ecrit pas ainsi.
    Valeur(Vec<String>),
    /// Forme courte d'un nombre que le texte ecrit autrement (`200.0`).
    Nombre(String),
    /// Metadonnee (host, source, sourcetype) qui suit ce motif, sans tenir
    /// compte de la casse.
    Meta(String, String),
}

/// Un bucket, tel que `dbinspect` le montre.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InfoBucket {
    pub index: String,
    pub serveur: String,
    pub numero: u64,
    /// Noeud qui a cree le bucket ; vide s'il n'est pas connu.
    pub guid: String,
    pub etat: String,
    pub chemin: String,
    /// Dates du premier et du dernier evenement, en millisecondes.
    pub debut: i64,
    pub fin: i64,
    /// Un index encore vide a un bucket sans evenement.
    pub evenements: u64,
    pub octets: u64,
    /// Derniere modification du repertoire, en secondes.
    pub modifie: i64,
    /// Nombre de valeurs de host, source et sourcetype.
    pub distincts: [u64; 3],
    /// Ce qui est abime, si l'examen a ete demande.
    pub degat: Option<String>,
}

/// Comptes demandes au magasin, sans lire les evenements.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DemandeDeComptes {
    /// Index, droits et periode ; les mots et les metadonnees n'y servent pas.
    pub recherche: SearchRequest,
    /// Metadonnees a distinguer, parmi host, source et sourcetype.
    pub par: Vec<String>,
    /// Largeur des tranches de temps a distinguer, en millisecondes.
    pub tranche: Option<i64>,
    /// Dates du premier et du dernier evenement de chaque groupe.
    pub dates: bool,
}

/// Evenements qui partagent les metadonnees et la tranche demandees. Une
/// metadonnee non demandee est vide ; une date non demandee vaut 0.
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

/// Job dont `loadjob` relit les resultats.
#[derive(Debug, Clone, Copy)]
pub enum RefJob<'a> {
    Sid(&'a str),
    /// Derniere execution planifiee d'une recherche ; `rang` 1 designe la
    /// precedente.
    Sauvegardee {
        compte: &'a str,
        app: &'a str,
        nom: &'a str,
        rang: usize,
    },
}

/// Magasin d'evenements, local (Tantivy) ou distribue.
pub trait Backend: Sync {
    /// Une page d'evenements, du plus recent au plus ancien : les `limit`
    /// derniers, et tous ceux qui partagent la milliseconde du plus ancien
    /// d'entre eux. La page suivante se demande donc avec `latest` juste
    /// avant cette date ; une page plus courte que `limit` est la derniere.
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>>;

    /// Buckets des index de la demande, bornes comprises. `examiner` : relit
    /// leurs fichiers pour trouver ceux qui sont abimes.
    fn buckets(&self, req: &SearchRequest, examiner: bool) -> Result<Vec<InfoBucket>> {
        let _ = (req, examiner);
        Ok(Vec::new())
    }

    /// Comptes exacts des evenements ; `None` si le magasin ne sait pas les
    /// donner : l'appelant lit alors les evenements.
    fn compter(&self, demande: &DemandeDeComptes) -> Result<Option<Vec<Compte>>> {
        let _ = demande;
        Ok(None)
    }

    /// Resumes d'un data model dans les buckets que vise la demande ; aucun si
    /// le magasin n'en tient pas.
    fn resumes(&self, req: &SearchRequest, empreinte: &str) -> Result<Vec<ResumeDeBucket>> {
        let _ = (req, empreinte);
        Ok(Vec::new())
    }

    /// Ce que rendent les resumes des indexeurs distants, par adresse. Ceux qui
    /// ne repondent pas n'y figurent pas : leurs evenements se lisent.
    fn resumes_distants(&self, demande: &DemandeDeResumes) -> Vec<(String, GroupesDeResumes)> {
        let _ = demande;
        Vec::new()
    }

    /// Ressources annexes : tables de correspondance, data models, tags.
    /// Leur absence n'est pas une erreur : seules les commandes qui en ont
    /// besoin echouent.
    fn context(&self) -> Option<Arc<Contexte>> {
        None
    }

    /// Vrai si le compte a cette capacite ; hors serveur, rien ne la limite.
    fn peut(&self, capacite: &str) -> bool {
        let _ = capacite;
        true
    }

    /// Index cherches quand la requete n'en nomme aucun
    /// (`srchIndexesDefault`) ; tous si la liste est vide.
    fn index_defaut(&self) -> Vec<String> {
        Vec::new()
    }

    /// Filtre impose par les roles du compte (`srchFilter`).
    fn filtre(&self) -> Option<String> {
        None
    }

    /// Stanza de `macros.conf` : `nom`, ou `nom(2)` pour deux arguments.
    fn macro_de(&self, stanza: &str) -> Option<Cles> {
        self.context()?.connaissances().macros.get(stanza).cloned()
    }

    /// Parametres d'une recherche de `savedsearches.conf`.
    fn recherche_sauvegardee(&self, nom: &str) -> Option<Cles> {
        let _ = nom;
        None
    }

    /// Resultats gardes d'un job que le compte a le droit de lire.
    fn job(&self, job: &RefJob) -> Option<Arc<Resultat>> {
        let _ = job;
        None
    }

    /// Lit une adresse de l'API de gestion : le nom du serveur, et le corps
    /// JSON ou l'etat HTTP du refus.
    fn rest(&self, adresse: &str) -> Result<(String, Result<serde_json::Value, String>)> {
        let _ = adresse;
        Err(anyhow::anyhow!(
            "The rest command is only available on a running server."
        ))
    }

    /// Ouvre une connexion de `db_connections.conf`, avec les droits du
    /// compte ; `delai` borne chaque requete, en secondes.
    fn base(&self, nom: &str, delai: u64) -> Result<Box<dyn Base>> {
        let c = self.context();
        c.map(|c| c.bases())
            .unwrap_or_default()
            .ouvrir(nom, None, delai)
    }

    /// La table d'un index federe, par son nom sans `federated:`.
    fn federe(&self, nom: &str) -> Option<Federe> {
        self.context()?.bases().federe(nom).cloned()
    }

    /// L'index federe d'un moteur de texte, par son nom sans `federated:`.
    fn documents(&self, nom: &str) -> Option<Documents> {
        self.context()?.bases().documents(nom).cloned()
    }

    /// Sa source, ouverte avec son compte.
    fn source_de_documents(&self, d: &Documents, delai: u64) -> Result<Client> {
        match self.context() {
            Some(c) => c.bases().joindre_documents(d, None, delai),
            None => Client::ouvrir(d, "", delai),
        }
    }

    /// L'index federe d'une collection MongoDB, par son nom sans `federated:`.
    fn collection(&self, nom: &str) -> Option<Collection> {
        self.context()?.bases().collection(nom).cloned()
    }

    /// Sa source, ouverte avec son compte.
    fn joindre_collection(&self, d: &Collection, delai: u64) -> Result<mongodb::Client> {
        match self.context() {
            Some(c) => c.bases().joindre_collection(d, None, delai),
            None => mongodb::Client::ouvrir(d, "", delai),
        }
    }

    /// L'index federe d'un autre Splunk, par son nom sans `federated:`.
    fn splunk(&self, nom: &str) -> Option<Splunk> {
        self.context()?.bases().splunk(nom).cloned()
    }

    /// Sa source, ouverte avec le compte de service du fournisseur.
    fn joindre_splunk(&self, s: &Splunk) -> Result<splunk::Client> {
        let c = self.context();
        c.map(|c| c.bases()).unwrap_or_default().joindre_splunk(s)
    }

    /// Vrai si le compte peut lire cet index ; hors serveur, rien ne le limite.
    fn index_lisible(&self, index: &str) -> bool {
        let _ = index;
        true
    }

    /// Une sortie de `db_outputs.conf` et sa base, avec les droits du compte.
    fn sortie_de_base(&self, nom: &str) -> Result<(Sortie, Box<dyn Base>)> {
        let c = self.context();
        let bases = c.map(|c| c.bases()).unwrap_or_default();
        bases.sortie(nom, None)
    }

    /// Une correspondance de `db_lookups.conf`, avec les droits du compte.
    fn consultation(&self, nom: &str) -> Result<Consultation> {
        let c = self.context();
        let bases = c.map(|c| c.bases()).unwrap_or_default();
        bases.consultation(nom, None)
    }

    /// Information a joindre aux resultats.
    fn informer(&self, texte: String) {
        tracing::info!("{texte}");
    }

    /// Message a joindre aux resultats.
    fn avertir(&self, texte: String) {
        tracing::warn!("{texte}");
    }

    /// Ajoute des evenements a un index (commande `collect`).
    fn collect(&self, index: &str, events: &[Event]) -> Result<()> {
        let _ = (index, events);
        Err(anyhow::anyhow!(
            "collect n'est pas disponible sur ce magasin"
        ))
    }
}

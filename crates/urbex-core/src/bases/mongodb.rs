//! MongoDB, through its official driver. urbex only reads there.

use anyhow::{anyhow, bail, Result};
use mongodb::bson::{doc, Bson, Document};
use mongodb::options::{
    AggregateOptions, AuthMechanism, ClientOptions, Collation, Credential, FindOptions,
    ReadPreference, SelectionCriteria, ServerAddress, Tls, TlsOptions,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Wait for a reachable server.
const ATTENTE: Duration = Duration::from_secs(10);
/// A client without a search for this long is closed.
const OISIF: Duration = Duration::from_secs(300);
/// `KeyNotFound`.
const CLE_ABSENTE: i32 = 211;
/// Documents read at each end of the collection to know its fields.
const ECHANTILLON: i64 = 500;

/// A federated index read in a collection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collection {
    /// True to read everything and judge in urbex, without a filter from the source.
    pub tout_lire: bool,
    pub fournisseur: String,
    /// `host[:port]`, several separated by commas.
    pub adresses: String,
    /// Name of the replica set; empty to talk to the designated server only.
    pub replicas: String,
    /// Database where the account is declared.
    pub base_du_compte: String,
    pub ssl: bool,
    /// Authority of the source's certificate.
    pub autorite: Option<PathBuf>,
    /// Stanza of `identities.conf`, empty for a source without account.
    pub identite: String,
    pub utilisateur: String,
    /// Encrypted as long as the source is not opened.
    pub mot_de_passe: String,
    pub base: String,
    pub collection: String,
    /// Designated fields; empty if they are not.
    pub date: String,
    pub texte: String,
    pub hote_champ: String,
    pub sourcetype: String,
}

impl Collection {
    /// `database.collection`, the value of `source`.
    pub fn nom(&self) -> String {
        format!("{}.{}", self.base, self.collection)
    }
}

/// The database and the collection `collection:<database>.<collection>` designates.
pub fn designee(jeu: &str) -> Result<(&str, &str)> {
    jeu.strip_prefix("collection:")
        .and_then(|n| n.split_once('.'))
        .filter(|(b, c)| !b.is_empty() && !c.is_empty() && !c.contains('$'))
        .ok_or_else(|| anyhow!("The dataset must be written collection:<database>.<collection>."))
}

/// The servers of a `hostPort` value.
pub fn serveurs(adresses: &str) -> Result<Vec<ServerAddress>> {
    let lire = |a: &str| {
        ServerAddress::parse(a.trim()).map_err(|_| anyhow!("Invalid address in hostPort: '{a}'."))
    };
    adresses.split(',').map(lire).collect()
}

pub struct Client {
    source: Collection,
    mot_de_passe: String,
    delai: Duration,
}

/// Why no server fits, drawn from the driver's description; all its text if it
/// does not have the expected form.
fn injoignable(message: &str) -> String {
    // A server of another replica set disappears from the description.
    let jeu = message.split_once("Set Name: ");
    if let (Some((_, jeu)), false) = (jeu, message.contains("Address: ")) {
        let jeu = jeu.trim_end_matches([' ', '}']);
        return format!("No server of hostPort belongs to the replica set '{jeu}'.");
    }
    let causes: Vec<String> = message
        .split("Address: ")
        .skip(1)
        .filter_map(|s| {
            let (adresse, reste) = s.split_once(", Type: ")?;
            let (_, cause) = reste.split_once("Error: Kind: ")?;
            let cause = cause.split_once(", labels: ").map_or(cause, |(c, _)| c);
            let cause = cause.strip_prefix("I/O error: ").unwrap_or(cause);
            Some(format!("{adresse}: {cause}"))
        })
        .collect();
    match causes.is_empty() {
        true => message.to_string(),
        false => format!("No server answers. {}", causes.join("; ")),
    }
}

type Curseur = mongodb::sync::Cursor<Document>;

/// The server's message, without the driver's details.
fn dire(e: mongodb::error::Error) -> anyhow::Error {
    use mongodb::error::ErrorKind;
    match &*e.kind {
        ErrorKind::Command(c) => anyhow!("{} ({})", c.message, c.code_name),
        ErrorKind::Authentication { message, .. } => anyhow!("{message}"),
        ErrorKind::ServerSelection { message, .. } => anyhow!("{}", injoignable(message)),
        k => anyhow!("{k}"),
    }
}

impl Collection {
    pub(crate) fn acces(&self, mot_de_passe: &str) -> Result<ClientOptions> {
        let c = self;
        let mut o = ClientOptions::default();
        o.hosts = serveurs(&c.adresses)?;
        o.app_name = Some("urbex".into());
        o.server_selection_timeout = Some(ATTENTE);
        o.connect_timeout = Some(ATTENTE);
        o.max_idle_time = Some(OISIF);
        // Shared between searches: ten, the default, would make them wait.
        o.max_pool_size = Some(100);
        match c.replicas.as_str() {
            "" if o.hosts.len() > 1 => {
                bail!("Several addresses need the name of their replica set (replicaSet).")
            }
            "" => o.direct_connection = Some(true),
            r => o.repl_set_name = Some(r.to_string()),
        }
        // A secondary is enough to read when the primary is missing.
        o.selection_criteria = Some(SelectionCriteria::ReadPreference(
            ReadPreference::PrimaryPreferred {
                options: Default::default(),
            },
        ));
        if c.ssl {
            let mut t = TlsOptions::default();
            t.ca_file_path = c.autorite.clone();
            o.tls = Some(Tls::Enabled(t));
        }
        if !c.utilisateur.is_empty() {
            let mut i = Credential::default();
            i.username = Some(c.utilisateur.clone());
            i.password = Some(mot_de_passe.to_string());
            i.source = Some(match c.base_du_compte.as_str() {
                "" => "admin".to_string(),
                b => b.to_string(),
            });
            i.mechanism = None::<AuthMechanism>;
            o.credential = Some(i);
        }
        Ok(o)
    }
}

/// Everything a connection depends on: a changed setting opens another one.
#[derive(PartialEq, Eq, Hash)]
struct Cle {
    adresses: String,
    replicas: String,
    ssl: bool,
    /// The certificate itself: it can change under the same name.
    autorite: Option<(PathBuf, Option<Vec<u8>>)>,
    compte: [String; 3],
}

/// The open clients, with their last use. Each keeps its connections, which the
/// searches share.
#[derive(Default)]
struct Ouverts(HashMap<Cle, (mongodb::sync::Client, Instant)>);

static OUVERTS: LazyLock<Mutex<Ouverts>> = LazyLock::new(Default::default);

impl Ouverts {
    /// Nothing is reached here: the driver connects at the first query.
    fn prendre(
        &mut self,
        c: &Collection,
        mot_de_passe: &str,
        maintenant: Instant,
    ) -> Result<mongodb::sync::Client> {
        let cle = Cle::de(c, mot_de_passe);
        if let Some((client, vu)) = self.0.get_mut(&cle) {
            *vu = maintenant;
            return Ok(client.clone());
        }
        let client = mongodb::sync::Client::with_options(c.acces(mot_de_passe)?).map_err(dire)?;
        self.0.insert(cle, (client.clone(), maintenant));
        Ok(client)
    }

    fn fermer(&mut self, maintenant: Instant) {
        self.0
            .retain(|_, (_, vu)| maintenant.saturating_duration_since(*vu) < OISIF);
    }
}

impl Cle {
    fn de(c: &Collection, mot_de_passe: &str) -> Cle {
        let autorite = c.autorite.as_ref().filter(|_| c.ssl);
        Cle {
            adresses: c.adresses.clone(),
            replicas: c.replicas.clone(),
            ssl: c.ssl,
            autorite: autorite.map(|p| (p.clone(), std::fs::read(p).ok())),
            compte: [&c.base_du_compte, &c.utilisateur, mot_de_passe].map(str::to_string),
        }
    }
}

/// Closes the clients no longer used. A search in progress keeps its own.
pub fn fermer_les_oisifs() {
    let mut l = OUVERTS.lock().unwrap_or_else(PoisonError::into_inner);
    l.fermer(Instant::now());
}

impl Client {
    /// `mot_de_passe`: in clear; `delai` bounds each query, in seconds.
    pub fn ouvrir(c: &Collection, mot_de_passe: &str, delai: u64) -> Result<Client> {
        let client = Client {
            source: c.clone(),
            mot_de_passe: mot_de_passe.to_string(),
            delai: Duration::from_secs(delai),
        };
        // A wrong setting is reported here.
        client.documents(false)?;
        Ok(client)
    }

    /// The collection, through the shared client; `neuf` replaces it.
    fn documents(&self, neuf: bool) -> Result<mongodb::sync::Collection<Document>> {
        let mut l = OUVERTS.lock().unwrap_or_else(PoisonError::into_inner);
        if neuf {
            l.0.remove(&Cle::de(&self.source, &self.mot_de_passe));
        }
        let client = l.prendre(&self.source, &self.mot_de_passe, Instant::now())?;
        let base = client.database(&self.source.base);
        Ok(base.collection(&self.source.collection))
    }

    /// Runs a query. A replica set restarted entirely refuses the time a client kept
    /// as long as it has not elected a primary: a new client has none.
    fn lancer(
        &self,
        requete: impl Fn(&mongodb::sync::Collection<Document>) -> mongodb::error::Result<Curseur>,
    ) -> Result<Curseur> {
        use mongodb::error::ErrorKind;
        match requete(&self.documents(false)?) {
            Err(e) if matches!(&*e.kind, ErrorKind::Command(c) if c.code == CLE_ABSENTE) => {
                requete(&self.documents(true)?).map_err(dire)
            }
            r => r.map_err(dire),
        }
    }

    /// The first `max` documents of a search, in the order of `tri`.
    pub fn chercher(&self, filtre: Document, tri: Document, max: usize) -> Result<Vec<Document>> {
        let mut o = FindOptions::default();
        o.sort = Some(tri).filter(|t| !t.is_empty());
        o.limit = Some(max.min(i64::MAX as usize) as i64);
        o.batch_size = Some(5_000);
        o.max_time = Some(self.delai);
        // Without an index on the date, the sort may exceed the memory allowed.
        o.allow_disk_use = Some(true);
        self.lancer(|d| d.find(filtre.clone()).with_options(o.clone()).run())?
            .map(|d| d.map_err(dire))
            .collect::<Result<Vec<_>>>()
    }

    /// Gives `voir` each result of an aggregation, as long as it returns true; false
    /// if it stopped it.
    pub fn agreger(
        &self,
        etapes: Vec<Document>,
        mut voir: impl FnMut(Document) -> bool,
    ) -> Result<bool> {
        let mut o = AggregateOptions::default();
        o.allow_disk_use = Some(true);
        o.batch_size = Some(5_000);
        o.max_time = Some(self.delai);
        // That of the collection might confuse `a` and `A`.
        o.collation = Some(Collation::builder().locale("simple").build());
        let curseur = self.lancer(|d| d.aggregate(etapes.clone()).with_options(o.clone()).run())?;
        for d in curseur {
            if !voir(d.map_err(dire)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Documents from the start and the end of the collection.
    pub fn echantillon(&self) -> Result<Vec<Document>> {
        let mut out = self.chercher(doc! {}, doc! { "$natural": 1 }, ECHANTILLON as usize)?;
        if out.len() as i64 == ECHANTILLON {
            out.extend(self.chercher(doc! {}, doc! { "$natural": -1 }, ECHANTILLON as usize)?);
        }
        Ok(out)
    }
}

/// A decimal number, written without a useless decimal.
fn flottant(f: f64) -> Value {
    if f.fract() == 0.0 && f.abs() < 9e15 {
        return json!(f as i64);
    }
    match f {
        f if f.is_finite() => json!(f),
        f if f.is_nan() => json!("NaN"),
        f if f > 0.0 => json!("Infinity"),
        _ => json!("-Infinity"),
    }
}

/// The value as plain JSON: a date in ISO 8601, an identifier in hexadecimal,
/// without the types MongoDB adds (`$oid`, `$date`).
pub fn en_json(v: Bson) -> Value {
    match v {
        Bson::Double(f) => flottant(f),
        Bson::String(s) | Bson::Symbol(s) | Bson::JavaScriptCode(s) => Value::String(s),
        Bson::Array(l) => Value::Array(l.into_iter().map(en_json).collect()),
        Bson::Document(d) => document_en_json(d),
        Bson::Boolean(b) => json!(b),
        Bson::Int32(n) => json!(n),
        Bson::Int64(n) => json!(n),
        Bson::ObjectId(i) => json!(i.to_hex()),
        Bson::DateTime(d) => match d.try_to_rfc3339_string() {
            Ok(t) => json!(t),
            Err(_) => json!(d.timestamp_millis()),
        },
        Bson::Timestamp(t) => json!(t.time),
        Bson::Decimal128(d) => json!(d.to_string()),
        Bson::RegularExpression(r) => json!(format!("/{}/{}", r.pattern, r.options)),
        Bson::JavaScriptCodeWithScope(c) => json!(c.code),
        Bson::Binary(b) => match b.to_uuid() {
            Ok(u) => json!(u.to_string()),
            Err(_) => {
                use base64::Engine;
                json!(base64::engine::general_purpose::STANDARD.encode(&b.bytes))
            }
        },
        Bson::Null | Bson::Undefined | Bson::MinKey | Bson::MaxKey | Bson::DbPointer(_) => {
            Value::Null
        }
    }
}

pub fn document_en_json(d: Document) -> Value {
    let champs = d.into_iter().map(|(k, v)| (k, en_json(v)));
    Value::Object(champs.collect::<Map<_, _>>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::bson::{oid::ObjectId, DateTime};

    #[test]
    fn un_document_s_ecrit_en_json_simple() {
        let d = doc! {
            "_id": ObjectId::parse_str("65a000000000000000000001").unwrap(),
            "t": DateTime::from_millis(1_767_225_600_500),
            "n": 200.0, "f": 0.5, "nan": f64::NAN, "g": 9_007_199_254_740_993_i64,
            "l": [1, "a", { "x": Bson::Null }],
        };
        assert_eq!(
            document_en_json(d),
            json!({
                "_id": "65a000000000000000000001", "t": "2026-01-01T00:00:00.5Z",
                "n": 200, "f": 0.5, "nan": "NaN", "g": 9_007_199_254_740_993_i64,
                "l": [1, "a", { "x": null }]
            })
        );
    }

    #[test]
    fn un_jeu_de_donnees_designe_une_base_et_une_collection() {
        assert_eq!(
            designee("collection:app.logs.web").unwrap(),
            ("app", "logs.web")
        );
        for faux in [
            "collection:app",
            "app.logs",
            "collection:.x",
            "collection:a.$cmd",
        ] {
            assert!(designee(faux).is_err(), "{faux}");
        }
        assert_eq!(serveurs("a:1, b").unwrap().len(), 2);
        assert!(serveurs("a:zut").is_err());
    }

    #[test]
    fn un_client_sert_tant_que_ses_reglages_ne_changent_pas() {
        let dossier = std::env::temp_dir().join(format!("urbex-mongo-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).unwrap();
        let ca = dossier.join("ca.pem");
        // An unreadable certificate prevents opening: without TLS, it does not count.
        let c = Collection {
            adresses: "127.0.0.1:1".into(),
            utilisateur: "lecture".into(),
            base: "a".into(),
            autorite: Some(ca.clone()),
            ..Default::default()
        };
        let debut = Instant::now();
        let mut l = Ouverts::default();
        l.prendre(&c, "x", debut).unwrap();
        // Another collection of the same server is read by the same client.
        let autre = Collection {
            base: "b".into(),
            fournisseur: "f".into(),
            ..c.clone()
        };
        l.prendre(&autre, "x", debut + OISIF / 2).unwrap();
        assert_eq!(l.0.len(), 1);
        l.prendre(&c, "y", debut).unwrap();
        for change in [
            |c: &mut Collection| c.utilisateur = "admin".into(),
            |c: &mut Collection| c.base_du_compte = "b".into(),
            |c: &mut Collection| c.replicas = "rs0".into(),
            |c: &mut Collection| c.adresses = "127.0.0.1:2".into(),
        ] {
            let mut d = c.clone();
            change(&mut d);
            l.prendre(&d, "x", debut).unwrap();
        }
        assert_eq!(l.0.len(), 6);
        let chiffre = Collection {
            ssl: true,
            ..c.clone()
        };
        assert!(l.prendre(&chiffre, "x", debut).is_err(), "sans autorite");
        assert_eq!(l.0.len(), 6);
        // Only the one that served since stays open.
        l.fermer(debut + OISIF);
        assert_eq!(l.0.len(), 1);
        l.fermer(debut + OISIF * 2);
        assert!(l.0.is_empty());
        std::fs::remove_dir_all(dossier).unwrap();
    }

    #[test]
    fn un_serveur_injoignable_dit_pourquoi() {
        let debut = "Server selection timeout: No available servers. Topology: { Type:";
        let faux = |a: &str, e: &str| {
            format!("{{ Address: {a}, Type: Unknown, Error: Kind: I/O error: {e}, labels: {{\"X\"}}, source: None }}")
        };
        let (a, b) = (faux("a:1", "UnknownIssuer"), faux("b:2", "refused, or not"));
        for (message, dit) in [
            (
                format!("{debut} Single, Servers: [ {a}, {b} ] }}"),
                "No server answers. a:1: UnknownIssuer; b:2: refused, or not",
            ),
            (
                format!("{debut} ReplicaSetNoPrimary, Set Name: rs9 }}"),
                "No server of hostPort belongs to the replica set 'rs9'.",
            ),
            ("autre chose".into(), "autre chose"),
        ] {
            assert_eq!(injoignable(&message), dit);
        }
    }

    #[test]
    fn plusieurs_adresses_demandent_leur_replica_set() {
        let c = Collection {
            adresses: "a,b".into(),
            ..Default::default()
        };
        assert!(Client::ouvrir(&c, "", 1).is_err());
    }
}

//! MongoDB, par son pilote officiel. urbex n'y fait que lire.

use anyhow::{anyhow, bail, Result};
use mongodb::bson::{doc, Bson, Document};
use mongodb::options::{
    AggregateOptions, AuthMechanism, ClientOptions, Collation, Credential, FindOptions,
    ReadPreference, SelectionCriteria, ServerAddress, Tls, TlsOptions,
};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::time::Duration;

/// Attente d'un serveur joignable.
const ATTENTE: Duration = Duration::from_secs(10);
/// Documents lus a chaque bout de la collection pour en connaitre les champs.
const ECHANTILLON: i64 = 500;

/// Un index federe lu dans une collection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collection {
    /// Vrai pour tout lire et juger dans urbex, sans filtre de la source.
    pub tout_lire: bool,
    pub fournisseur: String,
    /// `hote[:port]`, plusieurs separes par des virgules.
    pub adresses: String,
    /// Nom du replica set ; vide pour parler au seul serveur designe.
    pub replicas: String,
    /// Base ou le compte est declare.
    pub base_du_compte: String,
    pub ssl: bool,
    /// Autorite du certificat de la source.
    pub autorite: Option<PathBuf>,
    /// Stanza d'`identities.conf`, vide pour une source sans compte.
    pub identite: String,
    pub utilisateur: String,
    /// Chiffre tant que la source n'est pas ouverte.
    pub mot_de_passe: String,
    pub base: String,
    pub collection: String,
    /// Champs designes ; vides s'ils ne le sont pas.
    pub date: String,
    pub texte: String,
    pub hote_champ: String,
    pub sourcetype: String,
}

impl Collection {
    /// `base.collection`, la valeur de `source`.
    pub fn nom(&self) -> String {
        format!("{}.{}", self.base, self.collection)
    }
}

/// La base et la collection que designe `collection:<base>.<collection>`.
pub fn designee(jeu: &str) -> Result<(&str, &str)> {
    jeu.strip_prefix("collection:")
        .and_then(|n| n.split_once('.'))
        .filter(|(b, c)| !b.is_empty() && !c.is_empty() && !c.contains('$'))
        .ok_or_else(|| anyhow!("The dataset must be written collection:<database>.<collection>."))
}

/// Les serveurs d'une valeur de `hostPort`.
pub fn serveurs(adresses: &str) -> Result<Vec<ServerAddress>> {
    let lire = |a: &str| {
        ServerAddress::parse(a.trim()).map_err(|_| anyhow!("Invalid address in hostPort: '{a}'."))
    };
    adresses.split(',').map(lire).collect()
}

pub struct Client {
    documents: mongodb::sync::Collection<Document>,
    delai: Duration,
}

/// Pourquoi aucun serveur ne convient, tire de la description du pilote ; tout
/// son texte s'il n'a pas la forme attendue.
fn injoignable(message: &str) -> String {
    // Un serveur d'un autre replica set disparait de la description.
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

/// Le message du serveur, sans les details du pilote.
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
        match c.replicas.as_str() {
            "" if o.hosts.len() > 1 => {
                bail!("Several addresses need the name of their replica set (replicaSet).")
            }
            "" => o.direct_connection = Some(true),
            r => o.repl_set_name = Some(r.to_string()),
        }
        // Un secondaire suffit pour lire quand le primaire manque.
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

impl Client {
    /// `mot_de_passe` : en clair ; `delai` borne chaque requete, en secondes.
    pub fn ouvrir(c: &Collection, mot_de_passe: &str, delai: u64) -> Result<Client> {
        let client = mongodb::sync::Client::with_options(c.acces(mot_de_passe)?).map_err(dire)?;
        Ok(Client {
            documents: client.database(&c.base).collection(&c.collection),
            delai: Duration::from_secs(delai),
        })
    }

    /// Les `max` premiers documents d'une recherche, dans l'ordre de `tri`.
    pub fn chercher(&self, filtre: Document, tri: Document, max: usize) -> Result<Vec<Document>> {
        let mut o = FindOptions::default();
        o.sort = Some(tri).filter(|t| !t.is_empty());
        o.limit = Some(max.min(i64::MAX as usize) as i64);
        o.batch_size = Some(5_000);
        o.max_time = Some(self.delai);
        // Sans index sur la date, le tri peut depasser la memoire permise.
        o.allow_disk_use = Some(true);
        let curseur = self.documents.find(filtre).with_options(o).run();
        curseur
            .map_err(dire)?
            .map(|d| d.map_err(dire))
            .collect::<Result<Vec<_>>>()
    }

    /// Donne a `voir` chaque resultat d'une agregation, tant qu'il rend vrai ;
    /// faux s'il l'a arretee.
    pub fn agreger(
        &self,
        etapes: Vec<Document>,
        mut voir: impl FnMut(Document) -> bool,
    ) -> Result<bool> {
        let mut o = AggregateOptions::default();
        o.allow_disk_use = Some(true);
        o.batch_size = Some(5_000);
        o.max_time = Some(self.delai);
        // Celle de la collection pourrait confondre `a` et `A`.
        o.collation = Some(Collation::builder().locale("simple").build());
        let curseur = self.documents.aggregate(etapes).with_options(o).run();
        for d in curseur.map_err(dire)? {
            if !voir(d.map_err(dire)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Des documents du debut et de la fin de la collection.
    pub fn echantillon(&self) -> Result<Vec<Document>> {
        let mut out = self.chercher(doc! {}, doc! { "$natural": 1 }, ECHANTILLON as usize)?;
        if out.len() as i64 == ECHANTILLON {
            out.extend(self.chercher(doc! {}, doc! { "$natural": -1 }, ECHANTILLON as usize)?);
        }
        Ok(out)
    }
}

/// Un nombre a virgule, ecrit sans decimale inutile.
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

/// La valeur en JSON simple : une date en ISO 8601, un identifiant en
/// hexadecimal, sans les types que MongoDB ajoute (`$oid`, `$date`).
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

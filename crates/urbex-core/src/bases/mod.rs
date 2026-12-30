//! External databases, configured as in DB Connect: `db_connections.conf`,
//! `identities.conf` and the rights of `metadata/*.meta`.

pub mod clickhouse;
pub(crate) mod dates;
pub mod dialecte;
pub mod federation;
pub mod mongodb;
pub mod objets;
pub mod opensearch;
pub mod oracle;
pub mod postgres;
pub mod splunk;
pub mod sql;
pub mod sqlserver;

use crate::config::{booleen, load_conf, ConfFile, ConfTree};
use crate::metadata::roles;
use crate::secrets;
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::{anyhow, bail, Result};
pub use dates::{convertir, Convertie};
use objets::{Consultation, Sortie};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Rows returned by a database: a text per column, `None` if it is null.
pub type Rangee = Vec<Option<String>>;

/// What the translation must know of the type of a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classe {
    Entier,
    Decimal,
    /// 8-byte float.
    Double,
    /// 4-byte float: its writing is not worth its value on 8.
    Simple,
    Texte,
    /// Date without time; written in ISO 8601.
    Date,
    /// Date and time.
    Instant,
    /// Date and time urbex moves to another time zone after reading: the database can
    /// neither compare nor group it in its place.
    Convertie,
    Booleen,
    Autre,
}

impl Classe {
    pub fn numerique(self) -> bool {
        matches!(
            self,
            Classe::Entier | Classe::Decimal | Classe::Double | Classe::Simple
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Colonne {
    pub nom: String,
    pub classe: Classe,
    /// Declared decimals, if the database fixes them per column.
    pub echelle: u32,
    /// Text of the largest size allowed.
    pub long: bool,
    /// Date and time that carry their time zone.
    pub situee: bool,
    /// Text padded with spaces, which Oracle comparisons ignore.
    pub bourree: bool,
    /// Text in Oracle's national character set.
    pub nationale: bool,
}

impl Colonne {
    pub fn new(nom: &str, classe: Classe) -> Colonne {
        Colonne {
            nom: nom.to_string(),
            classe,
            echelle: 0,
            long: false,
            situee: false,
            bourree: false,
            nationale: false,
        }
    }
}

/// A database opened for a search. Only `ecrire` can change it.
pub trait Base {
    fn dialecte(&self) -> &'static dyn dialecte::Dialecte;

    /// Columns of a query, without running it. Refuses a text that holds several
    /// statements.
    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>>;

    /// Runs a query and returns its first `max` rows.
    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>>;

    /// Plays SQL texts of urbex's in a single transaction: everything is written, or
    /// nothing.
    fn ecrire(&mut self, textes: &[String]) -> Result<()>;

    /// Writes rows into the table of an output, all or none. `colonnes`: those of the
    /// table, in the order of the output.
    fn inscrire(&mut self, s: &Sortie, colonnes: &[Colonne], lignes: &[Rangee]) -> Result<()> {
        let _ = colonnes;
        let textes = s.textes(self.dialecte(), lignes);
        self.ecrire(&textes)
    }

    /// False to compute everything on the rows read, without translating into SQL.
    fn traduit(&self) -> bool {
        true
    }
}

/// A stanza of `db_connections.conf` and the identity it names.
#[derive(Clone, Default, PartialEq)]
pub struct Connexion {
    pub nom: String,
    pub genre: String,
    pub hote: String,
    pub port: Option<u16>,
    pub base: String,
    pub ssl: bool,
    pub utilisateur: String,
    mot_de_passe: String,
    identite: String,
    active: bool,
    lecture_seule: bool,
    /// `timezone`: time zone of the database's dates that carry none.
    fuseau: String,
    /// `localTimezoneConversionEnabled`.
    convertit: bool,
}

/// Connection types understood, under their DB Connect names.
pub const GENRES: &[&str] = &[
    "postgres",
    "generic_mssql",
    "mssql",
    "oracle",
    "oracle_service",
    "clickhouse",
];

pub fn genre_inconnu(genre: &str) -> String {
    format!(
        "The connection type '{genre}' is not supported: use postgres, generic_mssql, oracle, \
         oracle_service or clickhouse."
    )
}

/// Time zone of the dates of a connection.
#[derive(Debug, Clone, Copy)]
pub struct Heure {
    pub fuseau: Fuseau,
    /// Return all dates at the server's time, not only the instant of events.
    pub toutes: bool,
}

impl Connexion {
    pub fn heure(&self) -> Result<Heure> {
        let fuseau = match self.fuseau.as_str() {
            "" => fuseau_du_serveur(),
            v => fuseau_de_java(v).ok_or_else(|| {
                anyhow!("Unknown time zone '{v}' for the connection '{}'.", self.nom)
            })?,
        };
        Ok(Heure {
            fuseau,
            toutes: self.convertit && fuseau != fuseau_du_serveur(),
        })
    }
}

/// For Java, `UTC+2` is to the east, like `GMT+2`; for `TZ`, to the west.
pub fn fuseau_de_java(v: &str) -> Option<Fuseau> {
    match v.strip_prefix("UTC") {
        Some(r) if r.starts_with(['+', '-']) => Fuseau::lire(&format!("GMT{r}")),
        _ => Fuseau::lire(v),
    }
}

/// Without the password.
impl std::fmt::Debug for Connexion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Connexion({} : {} {})", self.nom, self.genre, self.hote)
    }
}

/// The server's databases: the API changes them, searches and inputs see what
/// follows.
pub type Partagees = Arc<RwLock<Bases>>;

/// Declared connections, and who may use them.
#[derive(Clone, Default)]
pub struct Bases {
    connexions: BTreeMap<String, Connexion>,
    sorties: ConfFile,
    consultations: ConfFile,
    /// Federated indexes, by name without `federated:`.
    federes: federation::Federes,
    /// Reader roles, per object: `db_connections/<name>`, `identities/<name>`,
    /// `db_outputs/<name>`, `db_lookups/<name>`, `db_inputs/<name>`.
    lecteurs: Roles,
    ecrivains: Roles,
    secret: String,
    /// Authority of the certificates, `[sslConfig] sslRootCAPath`.
    pub autorite: Option<PathBuf>,
    /// `[sslConfig] sslVerifyServerCert`: applies between Splunk servers, hence also
    /// to a `type = splunk` source.
    pub verifier: bool,
}

/// Roles that have a right, per object.
type Roles = BTreeMap<String, BTreeSet<String>>;

/// Without the secret.
impl std::fmt::Debug for Bases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bases({:?})", self.connexions.values())
    }
}

const OBJETS: &[&str] = &[
    "db_connections",
    "identities",
    "db_outputs",
    "db_lookups",
    "db_inputs",
];
const LECTEURS: &[&str] = &["admin", "db_connect_admin", "db_connect_user"];
const ECRIVAINS: &[&str] = &["admin", "db_connect_admin"];

/// Readers and writers of objects, `local.meta` coming after `default.meta`.
fn lire_droits(etc: &Path) -> Result<(Roles, Roles)> {
    let (mut lecteurs, mut ecrivains) = (Roles::new(), Roles::new());
    let mut dirs = vec![etc.join("system/metadata")];
    let apps = crate::config::applications(etc).into_iter();
    dirs.extend(apps.map(|a| etc.join("apps").join(a).join("metadata")));
    dirs.sort();
    for fichier in ["default.meta", "local.meta"] {
        for f in dirs.iter().map(|d| d.join(fichier)).filter(|f| f.exists()) {
            for (objet, cles) in load_conf(&f)?.stanzas {
                let genre = objet.split('/').next().unwrap_or_default();
                let concerne = OBJETS.contains(&genre);
                if let Some(l) = cles.get("access").filter(|_| concerne) {
                    // An unreadable right opens nothing.
                    ecrivains.insert(objet.clone(), roles(l, "write").unwrap_or_default());
                    lecteurs.insert(objet, roles(l, "read").unwrap_or_default());
                }
            }
        }
    }
    Ok((lecteurs, ecrivains))
}

impl Bases {
    /// Reads the configuration and encrypts the passwords still in clear.
    pub fn charger(etc: &Path, arbre: &ConfTree) -> Result<Bases> {
        let conf = arbre.merged("db_connections.conf");
        let identites = arbre.merged("identities.conf");
        let (lecteurs, ecrivains) = lire_droits(etc)?;
        let federes = || {
            federation::lire(
                &arbre.merged("federated.conf"),
                &arbre.merged("indexes.conf"),
                &conf,
                &arbre.merged("identities.conf"),
            )
        };
        let sources = arbre.merged("federated.conf");
        let sans_secret = sources
            .noms()
            .all(|n| sources.valeur(n, "password").is_none_or(str::is_empty));
        if conf.noms().next().is_none() && identites.noms().next().is_none() && sans_secret {
            return Ok(Bases {
                federes: federes(),
                lecteurs,
                ecrivains,
                ..Default::default()
            });
        }
        let secret = secrets::secret(etc)?;
        let mut dirs = vec![etc.join("system/local")];
        if let Ok(l) = std::fs::read_dir(etc.join("apps")) {
            dirs.extend(l.filter_map(|e| Some(e.ok()?.path().join("local"))));
        }
        for d in dirs {
            for f in ["identities.conf", "federated.conf"] {
                secrets::proteger(&secret, &d.join(f), "password")?;
            }
        }
        // The passwords they read are now encrypted.
        let proteges = ConfTree::load_etc(etc)?;
        let federes = federation::lire(
            &proteges.merged("federated.conf"),
            &arbre.merged("indexes.conf"),
            &conf,
            &proteges.merged("identities.conf"),
        );
        Ok(Bases {
            connexions: lire_connexions(&conf, &identites),
            sorties: arbre.merged("db_outputs.conf"),
            consultations: arbre.merged("db_lookups.conf"),
            federes,
            lecteurs,
            ecrivains,
            secret,
            autorite: None,
            verifier: false,
        })
    }

    /// A declared federated index.
    pub fn federe(&self, nom: &str) -> Option<&federation::Federe> {
        self.federes.tables.get(nom)
    }

    /// A federated index of a text engine.
    pub fn documents(&self, nom: &str) -> Option<&opensearch::Documents> {
        self.federes.documents.get(nom)
    }

    /// A federated index of a MongoDB collection.
    pub fn collection(&self, nom: &str) -> Option<&mongodb::Collection> {
        self.federes.collections.get(nom)
    }

    /// A federated index of another Splunk.
    pub fn splunk(&self, nom: &str) -> Option<&splunk::Splunk> {
        self.federes.splunks.get(nom)
    }

    /// Opens another Splunk with the service account of the provider: as in Splunk,
    /// the right on the federated index is enough.
    pub fn joindre_splunk(&self, s: &splunk::Splunk) -> Result<splunk::Client> {
        let mot_de_passe = secrets::dechiffrer(&self.secret, &s.mot_de_passe)
            .map_err(|e| anyhow!("federated.conf [provider://{}] : {e}", s.fournisseur))?;
        // An authority of the source's own only makes sense if verified.
        let verifier = s.verifier.unwrap_or(self.verifier || s.autorite.is_some());
        let autorite = s.autorite.as_ref().or(self.autorite.as_ref());
        let lire = |f: &PathBuf| std::fs::read(f).map_err(|e| anyhow!("{} : {e}", f.display()));
        let confiance = crate::tls::Confiance {
            autorite: autorite.filter(|_| verifier).map(lire).transpose()?,
            verifier,
        };
        splunk::Client::ouvrir(s, &mot_de_passe, &confiance)
            .map_err(|e| anyhow!("Cannot connect to '{}': {e:#}", s.fournisseur))
    }

    /// The password in clear of the identity of a provider, if the account may use it.
    fn ouvrir_l_identite(
        &self,
        identite: &str,
        mot_de_passe: &str,
        fournisseur: &str,
        roles: Option<&BTreeSet<String>>,
    ) -> Result<String> {
        if !identite.is_empty() && !self.permis("identities", identite, roles) {
            bail!("You do not have permission to use the identity of '{fournisseur}'.");
        }
        match mot_de_passe {
            "" => Ok(String::new()),
            v => secrets::dechiffrer(&self.secret, v)
                .map_err(|e| anyhow!("identities.conf [{identite}] : {e}")),
        }
    }

    /// Opens a MongoDB collection, with the same rights.
    pub fn joindre_collection(
        &self,
        c: &mongodb::Collection,
        roles: Option<&BTreeSet<String>>,
        delai: u64,
    ) -> Result<mongodb::Client> {
        let mot_de_passe =
            self.ouvrir_l_identite(&c.identite, &c.mot_de_passe, &c.fournisseur, roles)?;
        let mut c = c.clone();
        c.autorite = c.autorite.or_else(|| self.autorite.clone());
        mongodb::Client::ouvrir(&c, &mot_de_passe, delai)
            .map_err(|e| anyhow!("Cannot connect to '{}': {e:#}", c.fournisseur))
    }

    /// Opens the source of a text engine with its account. As for a database, the
    /// right on the identity it uses is needed.
    pub fn joindre_documents(
        &self,
        d: &opensearch::Documents,
        roles: Option<&BTreeSet<String>>,
        delai: u64,
    ) -> Result<opensearch::Client> {
        let mot_de_passe =
            self.ouvrir_l_identite(&d.identite, &d.mot_de_passe, &d.fournisseur, roles)?;
        let mut d = d.clone();
        d.autorite = d.autorite.or_else(|| self.autorite.clone());
        opensearch::Client::ouvrir(&d, &mot_de_passe, delai)
            .map_err(|e| anyhow!("Cannot connect to '{}': {e:#}", d.fournisseur))
    }

    /// True if one of these roles may create, change or remove this object.
    pub fn modifiable(&self, genre: &str, nom: &str, roles: &BTreeSet<String>) -> bool {
        droit(&self.ecrivains, ECRIVAINS, genre, nom, roles)
    }

    /// `roles`: those of the account, inherited ones included; `None` for the system.
    pub fn permis(&self, genre: &str, nom: &str, roles: Option<&BTreeSet<String>>) -> bool {
        roles.is_none_or(|r| droit(&self.lecteurs, LECTEURS, genre, nom, r))
    }

    /// A connection, if this account may read it, and its identity.
    pub fn connexion(&self, nom: &str, roles: Option<&BTreeSet<String>>) -> Result<&Connexion> {
        // The same message for a missing or forbidden connection.
        self.connexions
            .get(nom)
            .filter(|c| {
                self.permis("db_connections", nom, roles)
                    && self.permis("identities", &c.identite, roles)
            })
            .ok_or_else(|| {
                anyhow!("The connection '{nom}' does not exist or you do not have permission to use it.")
            })
    }

    /// Refuses a missing or forbidden object, with the same message.
    fn exiger(
        &self,
        conf: &ConfFile,
        genre: &str,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
    ) -> Result<()> {
        if conf.noms().any(|n| n == nom) && self.permis(genre, nom, roles) {
            return Ok(());
        }
        let quoi = genre.trim_start_matches("db_").trim_end_matches('s');
        bail!("The {quoi} '{nom}' does not exist or you do not have permission to use it.")
    }

    /// A lookup of `db_lookups.conf`, in the name of an account.
    pub fn consultation(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
    ) -> Result<Consultation> {
        self.exiger(&self.consultations, "db_lookups", nom, roles)?;
        Consultation::lire(&self.consultations, nom)
    }

    /// An output of `db_outputs.conf`, and its database ready to be written.
    pub fn sortie(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
    ) -> Result<(Sortie, Box<dyn Base>)> {
        self.exiger(&self.sorties, "db_outputs", nom, roles)?;
        let mut s = Sortie::lire(&self.sorties, nom)?;
        let (base, heure) = self.joindre(&s.connexion, roles, s.delai, true)?;
        s.fuseau = Some(heure.fuseau);
        Ok((s, base))
    }

    /// Opens a connection in the name of an account, to read there.
    pub fn ouvrir(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
        delai: u64,
    ) -> Result<Box<dyn Base>> {
        let (base, heure) = self.joindre(nom, roles, delai, false)?;
        Ok(match heure.toutes {
            true => Box::new(Convertie::new(base, heure.fuseau)),
            false => base,
        })
    }

    /// Opens a connection for an input. Its dates stay those of the database, which
    /// will read the last one again.
    pub fn ouvrir_brute(&self, nom: &str, delai: u64) -> Result<(Box<dyn Base>, Heure)> {
        self.joindre(nom, None, delai, false)
    }

    fn joindre(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
        delai: u64,
        ecriture: bool,
    ) -> Result<(Box<dyn Base>, Heure)> {
        let c = self.connexion(nom, roles)?;
        if !c.active {
            bail!("The connection '{nom}' is disabled.");
        }
        if ecriture && c.lecture_seule {
            bail!("The connection '{nom}' is read-only.");
        }
        let heure = c.heure()?;
        let mot_de_passe = secrets::dechiffrer(&self.secret, &c.mot_de_passe)
            .map_err(|e| anyhow!("identities.conf [{}] : {e}", c.identite))?;
        let ca = self.autorite.as_deref();
        let base: Result<Box<dyn Base>> = match c.genre.as_str() {
            "postgres" => {
                postgres::Postgres::ouvrir(c, &mot_de_passe, ca, delai).map(|b| Box::new(b) as _)
            }
            // DB Connect's drivers for SQL Server: Microsoft and jTDS.
            "generic_mssql" | "mssql" => {
                sqlserver::SqlServer::ouvrir(c, &mot_de_passe, ca, delai, ecriture)
                    .map(|b| Box::new(b) as _)
            }
            "clickhouse" => clickhouse::ClickHouse::ouvrir(c, &mot_de_passe, ca, delai)
                .map(|b| Box::new(b) as _),
            "oracle" | "oracle_service" => {
                oracle::Oracle::ouvrir(c, &mot_de_passe, ca, delai).map(|b| Box::new(b) as _)
            }
            autre => bail!("{}", genre_inconnu(autre)),
        };
        let base = base.map_err(|e| anyhow!("Cannot connect to '{nom}': {e:#}"))?;
        Ok((base, heure))
    }
}

/// Right of the object, otherwise of its kind, otherwise the default roles.
fn droit(
    ecrits: &Roles,
    defaut: &[&str],
    genre: &str,
    nom: &str,
    roles: &BTreeSet<String>,
) -> bool {
    let objets = [format!("{genre}/{nom}"), genre.to_string()];
    match objets.iter().find_map(|o| ecrits.get(o)) {
        Some(l) => l.contains("*") || !l.is_disjoint(roles),
        None => defaut.iter().any(|r| roles.contains(*r)),
    }
}

fn lire_connexions(conf: &ConfFile, identites: &ConfFile) -> BTreeMap<String, Connexion> {
    let noms = conf.noms().map(|nom| {
        let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default().trim().to_string();
        let identite = v("identity");
        let i = |cle: &str| identites.valeur(&identite, cle).unwrap_or_default().trim();
        let c = Connexion {
            nom: nom.to_string(),
            genre: v("connection_type"),
            hote: v("host"),
            port: v("port").parse().ok(),
            base: v("database"),
            ssl: booleen(&v("jdbcUseSSL")),
            utilisateur: i("username").to_string(),
            mot_de_passe: i("password").to_string(),
            active: !booleen(&v("disabled")),
            lecture_seule: booleen(&v("readonly")),
            fuseau: v("timezone"),
            convertit: booleen(&v("localTimezoneConversionEnabled")),
            identite: identite.clone(),
        };
        (nom.to_string(), c)
    });
    noms.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_source_d_un_moteur_de_texte_demande_le_droit_sur_son_identite() {
        let d = opensearch::Documents {
            fournisseur: "j".into(),
            identite: "lecture".into(),
            hote: "127.0.0.1".into(),
            port: 1,
            ..Default::default()
        };
        let b = Bases::default();
        let roles = |r: &str| BTreeSet::from([r.to_string()]);
        let ouvrir = |r: &str, d| b.joindre_documents(d, Some(&roles(r)), 1).is_ok();
        assert!(!ouvrir("user", &d));
        assert!(ouvrir("db_connect_user", &d));
        assert!(b.joindre_documents(&d, None, 1).is_ok());
        let sans = opensearch::Documents {
            identite: String::new(),
            ..d.clone()
        };
        assert!(ouvrir("user", &sans));
    }
    use crate::config::parse_conf;

    #[test]
    fn seuls_les_roles_lecteurs_se_servent_d_une_connexion() {
        let conf = parse_conf("[ventes]\nconnection_type = postgres\nidentity = i\n[fermee]\nidentity = i\ndisabled = 1\n");
        let i = parse_conf("[i]\nusername = u\npassword = secret-visible\n");
        let mut b = Bases {
            connexions: lire_connexions(&conf, &i),
            ..Default::default()
        };
        let r = |l: &[&str]| l.iter().map(|r| r.to_string()).collect::<BTreeSet<_>>();
        let permis = |b: &Bases, l: &[&str]| b.permis("db_connections", "ventes", Some(&r(l)));
        assert!(permis(&b, &["user", "db_connect_user"]));
        assert!(!permis(&b, &["user", "power"]));
        let l = roles("read : [ power, compta ], write : [ admin ]", "read").unwrap();
        assert_eq!(l, r(&["power", "compta"]));
        b.lecteurs.insert("db_connections/ventes".into(), l);
        assert!(permis(&b, &["compta"]));
        assert!(!permis(&b, &["db_connect_user"]));
        // The identity has its own rights.
        let e = |nom: &str, roles| b.ouvrir(nom, roles, 1).err().unwrap().to_string();
        let compta = r(&["compta"]);
        assert!(e("ventes", Some(&compta)).contains("permission"));
        assert!(e("absente", None).contains("permission"));
        assert!(e("fermee", None).contains("disabled"));
        assert!(!format!("{b:?}").contains("secret-visible"));
    }

    #[test]
    fn une_connexion_dit_le_fuseau_de_ses_dates() {
        let conf = parse_conf(
            "[vide]\nlocalTimezoneConversionEnabled = true\n[paris]\ntimezone = Europe/Paris\n\
             [est]\ntimezone = UTC+2\nlocalTimezoneConversionEnabled = true\n[faux]\ntimezone = Mars\n",
        );
        let l = lire_connexions(&conf, &ConfFile::default());
        let lue = |nom: &str| l[nom].heure().map(|h| (h.fuseau, h.toutes));
        // Without a time zone, the server's: nothing to convert.
        assert_eq!(lue("vide").unwrap(), (Fuseau::Fixe(0), false));
        assert!(!lue("paris").unwrap().1);
        assert_eq!(lue("est").unwrap(), (Fuseau::Fixe(120), true));
        assert!(lue("faux").unwrap_err().to_string().contains("'Mars'"));
    }

    #[test]
    fn une_sortie_demande_ses_droits_et_une_connexion_ouverte_en_ecriture() {
        let conf = parse_conf("[lue]\nconnection_type = postgres\nidentity = i\nreadonly = 1\n");
        let sorties = "[s]\nconnection = lue\ntable_name = t\ncustomized_mappings = a:b:12\n";
        let mut b = Bases {
            connexions: lire_connexions(&conf, &parse_conf("[i]\nusername = u\n")),
            sorties: parse_conf(sorties),
            ..Default::default()
        };
        let e = |b: &Bases, nom: &str, role: &str| {
            let roles = BTreeSet::from([role.to_string()]);
            b.sortie(nom, Some(&roles)).err().unwrap().to_string()
        };
        assert!(e(&b, "s", "db_connect_user").contains("read-only"));
        assert!(e(&b, "s", "user").contains("The output 's' does not exist"));
        assert!(e(&b, "absente", "admin").contains("does not exist"));
        let compta = BTreeSet::from(["compta".to_string()]);
        b.lecteurs.insert("db_outputs/s".into(), compta);
        assert!(e(&b, "s", "admin").contains("The output"));
        // Reading the output is not enough: its connection must be readable too.
        assert!(e(&b, "s", "compta").contains("The connection"));
    }
}

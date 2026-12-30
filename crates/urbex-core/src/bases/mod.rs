//! Bases de donnees externes, configurees comme dans DB Connect :
//! `db_connections.conf`, `identities.conf` et les droits de `metadata/*.meta`.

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

/// Lignes rendues par une base : un texte par colonne, `None` si elle est nulle.
pub type Rangee = Vec<Option<String>>;

/// Ce que la traduction doit savoir du type d'une colonne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classe {
    Entier,
    Decimal,
    /// Flottant sur 8 octets.
    Double,
    /// Flottant sur 4 octets : son ecriture ne vaut pas sa valeur sur 8.
    Simple,
    Texte,
    /// Date sans heure ; ecrite en ISO 8601.
    Date,
    /// Date et heure.
    Instant,
    /// Date et heure qu'urbex change de fuseau apres lecture : la base ne peut
    /// ni la comparer ni la regrouper a sa place.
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
    /// Decimales declarees, si la base les fixe par colonne.
    pub echelle: u32,
    /// Texte de la plus grande taille permise.
    pub long: bool,
    /// Date et heure qui portent leur fuseau.
    pub situee: bool,
    /// Texte complete par des espaces, que les comparaisons d'Oracle ignorent.
    pub bourree: bool,
    /// Texte dans le jeu de caracteres national d'Oracle.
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

/// Une base ouverte pour une recherche. Seul `ecrire` peut la modifier.
pub trait Base {
    fn dialecte(&self) -> &'static dyn dialecte::Dialecte;

    /// Colonnes d'une requete, sans l'executer. Refuse un texte qui contient
    /// plusieurs instructions.
    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>>;

    /// Execute une requete et rend ses `max` premieres lignes.
    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>>;

    /// Joue des textes SQL d'urbex dans une seule transaction : tout est ecrit,
    /// ou rien.
    fn ecrire(&mut self, textes: &[String]) -> Result<()>;

    /// Ecrit des lignes dans la table d'une sortie, toutes ou aucune.
    /// `colonnes` : celles de la table, dans l'ordre de la sortie.
    fn inscrire(&mut self, s: &Sortie, colonnes: &[Colonne], lignes: &[Rangee]) -> Result<()> {
        let _ = colonnes;
        let textes = s.textes(self.dialecte(), lignes);
        self.ecrire(&textes)
    }

    /// Faux pour tout calculer sur les lignes lues, sans traduire en SQL.
    fn traduit(&self) -> bool {
        true
    }
}

/// Une stanza de `db_connections.conf` et l'identite qu'elle nomme.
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
    /// `timezone` : fuseau des dates de la base qui n'en portent pas.
    fuseau: String,
    /// `localTimezoneConversionEnabled`.
    convertit: bool,
}

/// Types de connexion compris, sous leurs noms de DB Connect.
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

/// Fuseau des dates d'une connexion.
#[derive(Debug, Clone, Copy)]
pub struct Heure {
    pub fuseau: Fuseau,
    /// Rendre toutes les dates a l'heure du serveur, pas seulement l'instant
    /// des evenements.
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

/// Pour Java, `UTC+2` est a l'est, comme `GMT+2` ; pour `TZ`, a l'ouest.
pub fn fuseau_de_java(v: &str) -> Option<Fuseau> {
    match v.strip_prefix("UTC") {
        Some(r) if r.starts_with(['+', '-']) => Fuseau::lire(&format!("GMT{r}")),
        _ => Fuseau::lire(v),
    }
}

/// Sans le mot de passe.
impl std::fmt::Debug for Connexion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Connexion({} : {} {})", self.nom, self.genre, self.hote)
    }
}

/// Les bases du serveur : l'API les change, les recherches et les entrees
/// voient la suite.
pub type Partagees = Arc<RwLock<Bases>>;

/// Connexions declarees, et qui peut s'en servir.
#[derive(Clone, Default)]
pub struct Bases {
    connexions: BTreeMap<String, Connexion>,
    sorties: ConfFile,
    consultations: ConfFile,
    /// Index federes, par nom sans `federated:`.
    federes: federation::Federes,
    /// Roles lecteurs, par objet : `db_connections/<nom>`, `identities/<nom>`,
    /// `db_outputs/<nom>`, `db_lookups/<nom>`, `db_inputs/<nom>`.
    lecteurs: Roles,
    ecrivains: Roles,
    secret: String,
    /// Autorite des certificats, `[sslConfig] sslRootCAPath`.
    pub autorite: Option<PathBuf>,
    /// `[sslConfig] sslVerifyServerCert` : vaut entre serveurs Splunk, donc
    /// aussi pour une source `type = splunk`.
    pub verifier: bool,
}

/// Roles qui ont un droit, par objet.
type Roles = BTreeMap<String, BTreeSet<String>>;

/// Sans le secret.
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

/// Lecteurs et ecrivains des objets, `local.meta` passant apres `default.meta`.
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
                    // Un droit illisible n'ouvre rien.
                    ecrivains.insert(objet.clone(), roles(l, "write").unwrap_or_default());
                    lecteurs.insert(objet, roles(l, "read").unwrap_or_default());
                }
            }
        }
    }
    Ok((lecteurs, ecrivains))
}

impl Bases {
    /// Lit la configuration et chiffre les mots de passe encore en clair.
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
        // Les mots de passe qu'ils lisent sont maintenant chiffres.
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

    /// Un index federe declare.
    pub fn federe(&self, nom: &str) -> Option<&federation::Federe> {
        self.federes.tables.get(nom)
    }

    /// Un index federe d'un moteur de texte.
    pub fn documents(&self, nom: &str) -> Option<&opensearch::Documents> {
        self.federes.documents.get(nom)
    }

    /// Un index federe d'une collection MongoDB.
    pub fn collection(&self, nom: &str) -> Option<&mongodb::Collection> {
        self.federes.collections.get(nom)
    }

    /// Un index federe d'un autre Splunk.
    pub fn splunk(&self, nom: &str) -> Option<&splunk::Splunk> {
        self.federes.splunks.get(nom)
    }

    /// Ouvre un autre Splunk avec le compte de service du fournisseur : comme
    /// chez Splunk, le droit sur l'index federe suffit.
    pub fn joindre_splunk(&self, s: &splunk::Splunk) -> Result<splunk::Client> {
        let mot_de_passe = secrets::dechiffrer(&self.secret, &s.mot_de_passe)
            .map_err(|e| anyhow!("federated.conf [provider://{}] : {e}", s.fournisseur))?;
        // Une autorite propre a la source n'a de sens que verifiee.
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

    /// Le mot de passe en clair de l'identite d'un fournisseur, si le compte a
    /// le droit de s'en servir.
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

    /// Ouvre une collection MongoDB, avec les memes droits.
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

    /// Ouvre la source d'un moteur de texte avec son compte. Comme pour une
    /// base, il faut le droit sur l'identite dont elle se sert.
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

    /// Vrai si l'un de ces roles peut creer, changer ou retirer cet objet.
    pub fn modifiable(&self, genre: &str, nom: &str, roles: &BTreeSet<String>) -> bool {
        droit(&self.ecrivains, ECRIVAINS, genre, nom, roles)
    }

    /// `roles` : ceux du compte, herites compris ; `None` pour le systeme.
    pub fn permis(&self, genre: &str, nom: &str, roles: Option<&BTreeSet<String>>) -> bool {
        roles.is_none_or(|r| droit(&self.lecteurs, LECTEURS, genre, nom, r))
    }

    /// Une connexion, si ce compte peut la lire, elle et son identite.
    pub fn connexion(&self, nom: &str, roles: Option<&BTreeSet<String>>) -> Result<&Connexion> {
        // Le meme message pour une connexion absente ou interdite.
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

    /// Refuse un objet absent ou interdit, avec le meme message.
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

    /// Une correspondance de `db_lookups.conf`, au nom d'un compte.
    pub fn consultation(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
    ) -> Result<Consultation> {
        self.exiger(&self.consultations, "db_lookups", nom, roles)?;
        Consultation::lire(&self.consultations, nom)
    }

    /// Une sortie de `db_outputs.conf`, et sa base prete a etre ecrite.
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

    /// Ouvre une connexion au nom d'un compte, pour y lire.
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

    /// Ouvre une connexion pour une entree. Ses dates restent celles de la
    /// base, qui relira la derniere.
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
            // Les pilotes de DB Connect pour SQL Server : Microsoft et jTDS.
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

/// Droit de l'objet, sinon de son genre, sinon les roles par defaut.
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
        // L'identite a ses propres droits.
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
        // Sans fuseau, celui du serveur : rien a convertir.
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
        // Lire la sortie ne suffit pas : il faut aussi lire sa connexion.
        assert!(e(&b, "s", "compta").contains("The connection"));
    }
}

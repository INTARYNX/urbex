//! Bases de donnees externes, configurees comme dans DB Connect :
//! `db_connections.conf`, `identities.conf` et les droits de `metadata/*.meta`.

pub mod dialecte;
pub mod objets;
pub mod postgres;
pub mod sql;
pub mod sqlserver;

use crate::config::{booleen, load_conf, ConfFile, ConfTree};
use crate::metadata::roles;
use crate::secrets;
use anyhow::{anyhow, bail, Result};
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
}

impl Colonne {
    pub fn new(nom: &str, classe: Classe) -> Colonne {
        Colonne {
            nom: nom.to_string(),
            classe,
            echelle: 0,
            long: false,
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

    /// Faux pour tout calculer sur les lignes lues, sans traduire en SQL.
    fn traduit(&self) -> bool {
        true
    }
}

/// Une stanza de `db_connections.conf` et l'identite qu'elle nomme.
#[derive(Clone, Default)]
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
    /// Roles lecteurs, par objet : `db_connections/<nom>`, `identities/<nom>`,
    /// `db_outputs/<nom>`, `db_lookups/<nom>`, `db_inputs/<nom>`.
    lecteurs: Roles,
    ecrivains: Roles,
    secret: String,
    /// Autorite des certificats, `[sslConfig] sslRootCAPath`.
    pub autorite: Option<PathBuf>,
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
    if let Ok(l) = std::fs::read_dir(etc.join("apps")) {
        dirs.extend(l.filter_map(|e| Some(e.ok()?.path().join("metadata"))));
    }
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
        if conf.noms().next().is_none() && identites.noms().next().is_none() {
            return Ok(Bases {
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
            secrets::proteger(&secret, &d.join("identities.conf"), "password")?;
        }
        Ok(Bases {
            connexions: lire_connexions(&conf, &identites),
            sorties: arbre.merged("db_outputs.conf"),
            consultations: arbre.merged("db_lookups.conf"),
            lecteurs,
            ecrivains,
            secret,
            autorite: None,
        })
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
        let s = Sortie::lire(&self.sorties, nom)?;
        let base = self.joindre(&s.connexion, roles, s.delai, true)?;
        Ok((s, base))
    }

    /// Ouvre une connexion au nom d'un compte, pour y lire.
    pub fn ouvrir(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
        delai: u64,
    ) -> Result<Box<dyn Base>> {
        self.joindre(nom, roles, delai, false)
    }

    fn joindre(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
        delai: u64,
        ecriture: bool,
    ) -> Result<Box<dyn Base>> {
        let c = self.connexion(nom, roles)?;
        if !c.active {
            bail!("The connection '{nom}' is disabled.");
        }
        if ecriture && c.lecture_seule {
            bail!("The connection '{nom}' is read-only.");
        }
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
            autre => bail!(
                "The connection type '{autre}' is not supported: use postgres or generic_mssql."
            ),
        };
        base.map_err(|e| anyhow!("Cannot connect to '{nom}': {e:#}"))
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
            identite: identite.clone(),
        };
        (nom.to_string(), c)
    });
    noms.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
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

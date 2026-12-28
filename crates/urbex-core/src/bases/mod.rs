//! Bases de donnees externes, configurees comme dans DB Connect :
//! `db_connections.conf`, `identities.conf` et les droits de `metadata/*.meta`.

pub mod dialecte;
pub mod postgres;
pub mod sql;
pub mod sqlserver;

use crate::config::{booleen, load_conf, ConfFile, ConfTree};
use crate::secrets;
use anyhow::{anyhow, bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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

/// Une base ouverte pour une recherche. Rien ne peut y etre ecrit.
pub trait Base {
    fn dialecte(&self) -> &'static dyn dialecte::Dialecte;

    /// Colonnes d'une requete, sans l'executer. Refuse un texte qui contient
    /// plusieurs instructions.
    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>>;

    /// Execute une requete et rend ses `max` premieres lignes.
    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>>;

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
}

/// Sans le mot de passe.
impl std::fmt::Debug for Connexion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Connexion({} : {} {})", self.nom, self.genre, self.hote)
    }
}

/// Connexions declarees, et qui peut s'en servir.
#[derive(Clone, Default)]
pub struct Bases {
    connexions: BTreeMap<String, Connexion>,
    /// Roles lecteurs, par objet : `db_connections/<nom>`, `identities/<nom>`.
    lecteurs: BTreeMap<String, BTreeSet<String>>,
    secret: String,
    /// Autorite des certificats, `[sslConfig] sslRootCAPath`.
    pub autorite: Option<PathBuf>,
}

/// Sans le secret.
impl std::fmt::Debug for Bases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bases({:?})", self.connexions.values())
    }
}

const LECTEURS: &[&str] = &["admin", "db_connect_admin", "db_connect_user"];

/// Roles lecteurs d'une ligne `access = read : [ a, b ], write : [ c ]`.
fn lecteurs(acces: &str) -> Option<BTreeSet<String>> {
    let (_, r) = acces.split_once("read")?;
    let r = r.trim_start().strip_prefix(':')?.trim_start();
    let r = r.strip_prefix('[')?.split(']').next()?;
    let roles = r.split(',').map(|x| x.trim().to_string());
    Some(roles.filter(|x| !x.is_empty()).collect())
}

/// Droits des objets, `local.meta` passant apres `default.meta`.
fn lire_droits(etc: &Path) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut out = BTreeMap::new();
    let mut dirs = vec![etc.join("system/metadata")];
    if let Ok(l) = std::fs::read_dir(etc.join("apps")) {
        dirs.extend(l.filter_map(|e| Some(e.ok()?.path().join("metadata"))));
    }
    dirs.sort();
    for fichier in ["default.meta", "local.meta"] {
        for f in dirs.iter().map(|d| d.join(fichier)).filter(|f| f.exists()) {
            for (objet, cles) in load_conf(&f)?.stanzas {
                let concerne =
                    objet.starts_with("db_connections") || objet.starts_with("identities");
                if let Some(l) = cles.get("access").filter(|_| concerne) {
                    // Un droit illisible n'ouvre rien.
                    out.insert(objet, lecteurs(l).unwrap_or_default());
                }
            }
        }
    }
    Ok(out)
}

impl Bases {
    /// Lit la configuration et chiffre les mots de passe encore en clair.
    pub fn charger(etc: &Path, arbre: &ConfTree) -> Result<Bases> {
        let conf = arbre.merged("db_connections.conf");
        let identites = arbre.merged("identities.conf");
        if conf.noms().next().is_none() {
            return Ok(Bases::default());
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
            lecteurs: lire_droits(etc)?,
            secret,
            autorite: None,
        })
    }

    /// `roles` : ceux du compte, herites compris ; `None` pour le systeme.
    fn permis(&self, genre: &str, nom: &str, roles: Option<&BTreeSet<String>>) -> bool {
        let Some(roles) = roles else {
            return true;
        };
        let droits = [format!("{genre}/{nom}"), genre.to_string()];
        match droits.iter().find_map(|o| self.lecteurs.get(o)) {
            Some(l) => l.contains("*") || !l.is_disjoint(roles),
            None => LECTEURS.iter().any(|r| roles.contains(*r)),
        }
    }

    /// Ouvre une connexion au nom d'un compte.
    pub fn ouvrir(
        &self,
        nom: &str,
        roles: Option<&BTreeSet<String>>,
        delai: u64,
    ) -> Result<Box<dyn Base>> {
        // Le meme message pour une connexion absente ou interdite.
        let c = self
            .connexions
            .get(nom)
            .filter(|c| {
                self.permis("db_connections", nom, roles)
                    && self.permis("identities", &c.identite, roles)
            })
            .ok_or_else(|| {
                anyhow!("The connection '{nom}' does not exist or you do not have permission to use it.")
            })?;
        if !c.active {
            bail!("The connection '{nom}' is disabled.");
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
                sqlserver::SqlServer::ouvrir(c, &mot_de_passe, ca, delai).map(|b| Box::new(b) as _)
            }
            autre => bail!(
                "The connection type '{autre}' is not supported: use postgres or generic_mssql."
            ),
        };
        base.map_err(|e| anyhow!("Cannot connect to '{nom}': {e:#}"))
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
        let l = lecteurs("read : [ power, compta ], write : [ admin ]").unwrap();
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
}

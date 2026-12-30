//! Comptes d'un annuaire LDAP, avec les cles d'`authentication.conf` de
//! Splunk : une stanza par strategie, `[roleMap_<strategie>]` pour ses roles.
//!
//! Le compte de service cherche l'utilisateur et ses groupes ; le mot de passe
//! n'est verifie que par une liaison au nom trouve. Tout ici est bloquant.

use crate::config::{booleen, ConfFile, ConfTree};
use crate::secrets;
use crate::tls::{config_client, Confiance};
use anyhow::{anyhow, bail, Context, Result};
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{ldap_escape, LdapConn, LdapConnSettings, Scope, SearchEntry, SearchOptions};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

pub const CONF: &str = "authentication.conf";
/// Groupes parcourus au plus pour un compte, par `nestedGroups`.
const GROUPES_MAX: usize = 1000;
/// Le nom complet d'une entree, qui n'est pas un attribut.
const DN: &str = "dn";

/// Une strategie : un annuaire, et ce qu'il faut y chercher.
#[derive(Debug, Clone)]
pub struct Strategie {
    pub nom: String,
    adresse: String,
    confiance: Option<Confiance>,
    compte: String,
    secret: String,
    bases: Vec<String>,
    filtre: String,
    attribut_nom: String,
    attribut_nom_complet: String,
    attribut_courriel: String,
    /// Ce que les groupes citent d'un compte.
    attribut_cite: String,
    bases_des_groupes: Vec<String>,
    filtre_des_groupes: String,
    attribut_groupe: String,
    attribut_membre: String,
    imbriques: bool,
    lignes_max: i32,
    page: Option<i32>,
    duree_max: i32,
    delai: Duration,
    /// Groupe -> roles.
    roles: BTreeMap<String, BTreeSet<String>>,
}

/// Un compte tel que l'annuaire le decrit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fiche {
    pub nom: String,
    pub nom_complet: String,
    pub email: String,
    pub groupes: BTreeSet<String>,
    pub roles: Vec<String>,
}

/// Reponse d'une strategie a une connexion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Reconnu(Fiche),
    /// Le compte existe, et n'entre pas : la recherche s'arrete la.
    Refuse(String),
    Inconnu,
}

/// Un groupe, et ses membres tels qu'il les cite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groupe {
    pub nom: String,
    pub roles: BTreeSet<String>,
    pub membres: Vec<String>,
}

fn liste(v: &str) -> Vec<String> {
    let l = v.split(';').map(|x| x.trim().to_string());
    l.filter(|x| !x.is_empty()).collect()
}

/// Un filtre entre parentheses, ou rien.
fn entoure(v: &str) -> String {
    match v.trim() {
        "" => String::new(),
        v if v.starts_with('(') => v.to_string(),
        v => format!("({v})"),
    }
}

/// Vrai si `authType` demande un annuaire.
pub fn est_ldap(conf: &ConfFile) -> bool {
    let genre = conf.valeur("authentication", "authType");
    genre.is_some_and(|g| g.trim().eq_ignore_ascii_case("LDAP"))
}

/// Noms de `authSettings`, dans l'ordre ou les strategies sont essayees.
pub fn noms(conf: &ConfFile) -> Vec<String> {
    let v = conf.valeur("authentication", "authSettings");
    let l = v.unwrap_or_default().split(',').map(str::trim);
    l.filter(|x| !x.is_empty()).map(str::to_string).collect()
}

/// Strategies en service. Une strategie illisible est ecartee, et dite.
pub fn strategies(arbre: &ConfTree, etc: &Path) -> Vec<Strategie> {
    let conf = arbre.merged(CONF);
    if !est_ldap(&conf) {
        return Vec::new();
    }
    let l = noms(&conf).into_iter();
    l.filter_map(|n| match Strategie::lire(arbre, etc, &n) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::error!("{CONF} [{n}] : strategie ecartee : {e:#}");
            None
        }
    })
    .collect()
}

impl Strategie {
    pub fn lire(arbre: &ConfTree, etc: &Path, nom: &str) -> Result<Strategie> {
        let conf = arbre.merged(CONF);
        if !conf.stanzas.contains_key(nom) {
            bail!("The strategy '{nom}' does not exist.");
        }
        let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default().trim().to_string();
        let voulu = |cle: &str| match v(cle) {
            x if x.is_empty() => Err(anyhow!(
                "The following required arguments are missing: {cle}."
            )),
            x => Ok(x),
        };
        // Un nom d'attribut entre tel quel dans les filtres.
        let attribut = |cle: &str, x: String| -> Result<String> {
            let permis = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ';');
            match x.chars().all(permis) {
                true => Ok(x),
                false => bail!("{cle}: '{x}' is not an attribute name."),
            }
        };
        let ou = |x: String, defaut: &str| if x.is_empty() { defaut.into() } else { x };
        let nombre = |cle: &str, defaut: i32| -> Result<i32> {
            match v(cle) {
                x if x.is_empty() => Ok(defaut),
                x => x
                    .parse()
                    .map_err(|_| anyhow!("{cle}: '{x}' is not a number.")),
            }
        };
        let chiffre = booleen(&v("SSLEnabled"));
        let hote = voulu("host")?;
        if hote.contains(['/', '@', '?', '#', ' ']) {
            bail!("host: '{hote}' is not a host name.");
        }
        let nu = hote.trim_matches(['[', ']']);
        let hote = if nu.contains(':') {
            format!("[{nu}]")
        } else {
            nu.to_string()
        };
        let port = match v("port") {
            x if x.is_empty() => {
                if chiffre {
                    636
                } else {
                    389
                }
            }
            x => x
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| anyhow!("port: '{x}' is not a port."))?,
        };
        let confiance = match chiffre {
            false => None,
            true => {
                let du_serveur = arbre.merged("server.conf");
                let ca = Some(v("sslRootCAPath"))
                    .filter(|x| !x.is_empty())
                    .or_else(|| {
                        du_serveur
                            .valeur("sslConfig", "sslRootCAPath")
                            .map(str::to_string)
                    });
                let home = etc.parent().unwrap_or(etc).to_string_lossy();
                let ca = ca.map(|p| p.replace("$SPLUNK_HOME", &home));
                let ca = ca.filter(|p| !p.trim().is_empty());
                Some(Confiance {
                    autorite: ca
                        .map(|p| std::fs::read(&p).with_context(|| format!("sslRootCAPath {p}")))
                        .transpose()?,
                    verifier: conf.valeur(nom, "sslVerifyServerCert").is_none_or(booleen),
                })
            }
        };
        let secret = match v("bindDNpassword") {
            x if x.is_empty() => x,
            x => secrets::dechiffrer(&secrets::secret(etc)?, &x).context("bindDNpassword")?,
        };
        let compte = v("bindDN");
        // Un mot de passe vide ferait une liaison anonyme sans le dire.
        if !compte.is_empty() && secret.is_empty() {
            bail!("bindDN needs bindDNpassword.");
        }
        let mut roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (role, groupes) in conf.cles(&format!("roleMap_{nom}")) {
            for g in liste(groupes) {
                roles.entry(g).or_default().insert(role.to_string());
            }
        }
        let delai = match nombre("network_timeout", 20)? {
            n if n <= 0 => 120,
            n => n as u64,
        };
        Ok(Strategie {
            nom: nom.to_string(),
            adresse: format!("{}://{hote}:{port}", if chiffre { "ldaps" } else { "ldap" }),
            confiance,
            compte,
            secret,
            bases: liste(&voulu("userBaseDN")?),
            filtre: entoure(&v("userBaseFilter")),
            attribut_nom: attribut("userNameAttribute", voulu("userNameAttribute")?)?,
            attribut_nom_complet: attribut("realNameAttribute", voulu("realNameAttribute")?)?,
            attribut_courriel: attribut("emailAttribute", ou(v("emailAttribute"), "mail"))?,
            attribut_cite: attribut("groupMappingAttribute", ou(v("groupMappingAttribute"), DN))?,
            bases_des_groupes: liste(&voulu("groupBaseDN")?),
            filtre_des_groupes: entoure(&v("groupBaseFilter")),
            attribut_groupe: attribut("groupNameAttribute", voulu("groupNameAttribute")?)?,
            attribut_membre: attribut("groupMemberAttribute", voulu("groupMemberAttribute")?)?,
            imbriques: booleen(&v("nestedGroups")),
            lignes_max: nombre("sizelimit", 1000)?.max(0),
            page: Some(nombre("pagelimit", -1)?).filter(|p| *p > 0),
            duree_max: nombre("timelimit", 15)?.clamp(1, 30),
            delai: Duration::from_secs(delai),
            roles,
        })
    }

    /// Ouvre une connexion et s'y lie. `Ok(None)` : l'annuaire refuse ce compte.
    fn ouvrir(&self, compte: &str, secret: &str) -> Result<Option<Session<'_>>> {
        let mut r = LdapConnSettings::new().set_conn_timeout(self.delai);
        if let Some(c) = &self.confiance {
            r = r.set_config(config_client(c)?);
        }
        let mut c = LdapConn::with_settings(r, &self.adresse).map_err(|e| {
            let e = anyhow!(e).context(format!("connection to {}", self.adresse));
            match format!("{e:#}").contains("invalid peer certificate") {
                true => e.context("set sslRootCAPath, or sslVerifyServerCert = false"),
                false => e,
            }
        })?;
        if !compte.is_empty() {
            let r = c.with_timeout(self.delai).simple_bind(compte, secret)?;
            match r.rc {
                0 => {}
                // Compte ferme, mot de passe expire ou faux.
                19 | 32 | 48 | 49 | 50 | 53 => return Ok(None),
                _ => drop(r.success()?),
            }
        }
        Ok(Some(Session { s: self, c }))
    }

    fn service(&self) -> Result<Session<'_>> {
        self.ouvrir(&self.compte, &self.secret)?
            .ok_or_else(|| anyhow!("the directory refuses bindDN '{}'", self.compte))
    }

    pub fn authentifier(&self, nom: &str, mot_de_passe: &str) -> Result<Verdict> {
        // Une liaison sans mot de passe est anonyme : elle reussirait.
        if nom.trim().is_empty() || mot_de_passe.is_empty() {
            return Ok(Verdict::Inconnu);
        }
        let mut s = self.service()?;
        let e = match s.compte(nom)? {
            Trouve::Un(e) => e,
            Trouve::Rien => return Ok(Verdict::Inconnu),
            Trouve::Plusieurs => {
                return Ok(Verdict::Refuse(format!(
                    "several entries are named '{nom}'"
                )))
            }
        };
        if e.dn.is_empty() || self.ouvrir(&e.dn, mot_de_passe)?.is_none() {
            return Ok(Verdict::Refuse("wrong password".into()));
        }
        let f = s.fiche(nom, &e)?;
        if f.roles.is_empty() {
            let l: Vec<&str> = f.groupes.iter().map(String::as_str).collect();
            let t = format!("no role is mapped to its groups ({})", l.join(", "));
            return Ok(Verdict::Refuse(t));
        }
        Ok(Verdict::Reconnu(f))
    }

    /// Relit des comptes deja connus. `None` : le compte n'a plus de place ici.
    pub fn relire(&self, noms: &[String]) -> Result<Vec<Option<Fiche>>> {
        let mut s = self.service()?;
        let mut out = Vec::new();
        for nom in noms {
            out.push(match s.compte(nom)? {
                Trouve::Un(e) => Some(s.fiche(nom, &e)?).filter(|f| !f.roles.is_empty()),
                _ => None,
            });
        }
        Ok(out)
    }

    /// Tous les groupes qui ont des membres.
    pub fn groupes(&self) -> Result<Vec<Groupe>> {
        let mut s = self.service()?;
        let presents: String = [&self.attribut_groupe, &self.attribut_membre]
            .iter()
            .filter(|a| !a.eq_ignore_ascii_case(DN))
            .map(|a| format!("({a}=*)"))
            .collect();
        let filtre = format!("(&{}(objectClass=*){presents})", self.filtre_des_groupes);
        let attributs = [self.attribut_groupe.as_str(), &self.attribut_membre];
        let mut out: BTreeMap<String, Groupe> = BTreeMap::new();
        for e in s.chercher(&self.bases_des_groupes, &filtre, &attributs)? {
            let membres = valeurs(&e, &self.attribut_membre);
            for nom in valeurs(&e, &self.attribut_groupe) {
                let g = out.entry(nom.clone()).or_insert_with(|| Groupe {
                    roles: self.roles.get(&nom).cloned().unwrap_or_default(),
                    nom,
                    membres: Vec::new(),
                });
                g.membres.extend(membres.iter().cloned());
            }
        }
        Ok(out.into_values().collect())
    }
}

struct Session<'a> {
    s: &'a Strategie,
    c: LdapConn,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.c.with_timeout(Duration::from_secs(2)).unbind();
    }
}

enum Trouve {
    Un(SearchEntry),
    Rien,
    Plusieurs,
}

/// Valeurs d'un attribut, dont l'annuaire choisit la casse du nom.
fn valeurs(e: &SearchEntry, attribut: &str) -> Vec<String> {
    if attribut.eq_ignore_ascii_case(DN) {
        return vec![e.dn.clone()];
    }
    let mut l = e.attrs.iter();
    let l = l.find(|(k, _)| k.eq_ignore_ascii_case(attribut));
    l.map(|(_, v)| v.clone()).unwrap_or_default()
}

impl Session<'_> {
    /// Entrees de plusieurs branches, chacune une seule fois.
    fn chercher(
        &mut self,
        bases: &[String],
        filtre: &str,
        attributs: &[&str],
    ) -> Result<Vec<SearchEntry>> {
        let attributs: Vec<&str> = match attributs.iter().filter(|a| !a.eq_ignore_ascii_case(DN)) {
            // « 1.1 » : aucun attribut.
            l if l.clone().next().is_none() => vec!["1.1"],
            l => l.copied().collect(),
        };
        let mut vus = BTreeSet::new();
        let mut out = Vec::new();
        for base in bases {
            let mut adaptateurs: Vec<Box<dyn Adapter<_, _>>> = vec![Box::new(EntriesOnly::new())];
            if let Some(n) = self.s.page {
                adaptateurs.push(Box::new(PagedResults::new(n)));
            }
            let options = SearchOptions::new()
                .sizelimit(self.s.lignes_max)
                .timelimit(self.s.duree_max);
            let dit = || format!("search {filtre} under '{base}'");
            let mut flux = self
                .c
                .with_search_options(options)
                .with_timeout(self.s.delai)
                .streaming_search_with(adaptateurs, base, Scope::Subtree, filtre, attributs.clone())
                .with_context(dit)?;
            while let Some(e) = flux.next().with_context(dit)? {
                let e = SearchEntry::construct(e);
                if vus.insert(e.dn.to_lowercase()) {
                    out.push(e);
                }
            }
            let fin = flux.result();
            match fin.rc {
                // La limite de lignes atteinte : ce qui est lu compte.
                4 => tracing::warn!("annuaire {} : {} : sizelimit atteint", self.s.nom, dit()),
                _ => drop(fin.success().with_context(dit)?),
            }
        }
        Ok(out)
    }

    fn compte(&mut self, nom: &str) -> Result<Trouve> {
        let s = self.s;
        let filtre = format!("(&{}({}={}))", s.filtre, s.attribut_nom, ldap_escape(nom));
        let attributs = [
            s.attribut_nom.as_str(),
            &s.attribut_nom_complet,
            &s.attribut_courriel,
            &s.attribut_cite,
        ];
        let mut l = self.chercher(&s.bases, &filtre, &attributs)?;
        Ok(match (l.pop(), l.is_empty()) {
            (None, _) => Trouve::Rien,
            (Some(e), true) => Trouve::Un(e),
            _ => Trouve::Plusieurs,
        })
    }

    fn fiche(&mut self, demande: &str, e: &SearchEntry) -> Result<Fiche> {
        let s = self.s;
        let un = |a: &str| valeurs(e, a).into_iter().next().unwrap_or_default();
        // Le nom vient de l'annuaire, pas de ce qui a ete tape.
        let nom = valeurs(e, &s.attribut_nom)
            .into_iter()
            .find(|n| n.to_lowercase() == demande.to_lowercase())
            .unwrap_or_else(|| un(&s.attribut_nom));
        let mut groupes = BTreeSet::new();
        let mut vus = BTreeSet::new();
        let mut a_voir = valeurs(e, &s.attribut_cite);
        while let Some(membre) = a_voir.pop() {
            let filtre = format!(
                "(&{}({}={}))",
                s.filtre_des_groupes,
                s.attribut_membre,
                ldap_escape(membre)
            );
            for g in self.chercher(&s.bases_des_groupes, &filtre, &[&s.attribut_groupe])? {
                if !vus.insert(g.dn.to_lowercase()) {
                    continue;
                }
                if vus.len() > GROUPES_MAX {
                    bail!("'{nom}' belongs to more than {GROUPES_MAX} groups");
                }
                groupes.extend(valeurs(&g, &s.attribut_groupe));
                if s.imbriques {
                    a_voir.push(g.dn);
                }
            }
        }
        let roles: BTreeSet<String> = groupes
            .iter()
            .filter_map(|g| s.roles.get(g))
            .flatten()
            .cloned()
            .collect();
        Ok(Fiche {
            nom: nom.to_lowercase(),
            nom_complet: un(&s.attribut_nom_complet),
            email: un(&s.attribut_courriel),
            groupes,
            roles: roles.into_iter().collect(),
        })
    }
}

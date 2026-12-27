//! Comptes, roles et capacites, dans les fichiers de Splunk : `etc/passwd`
//! pour les comptes, `authorize.conf` pour les roles. Au premier demarrage,
//! `user-seed.conf` cree le compte d'administration.

use crate::config::{booleen, ConfFile, ConfTree};
use anyhow::{anyhow, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Ce qu'un role donne. Les droits de plusieurs roles s'ajoutent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Droits {
    pub capacites: BTreeSet<String>,
    /// `srchIndexesAllowed`
    pub index_permis: BTreeSet<String>,
    /// `srchIndexesDisallowed`, qui l'emporte quel que soit le role.
    pub index_interdits: BTreeSet<String>,
    /// `srchIndexesDefault` : les index cherches sans `index=`.
    pub index_defaut: BTreeSet<String>,
    /// `srchFilter`, avec `srchFilterSelecting`.
    pub filtres: BTreeSet<(bool, String)>,
}

impl Droits {
    fn ajouter(&mut self, d: &Droits) {
        let mettre = |a: &mut BTreeSet<String>, b: &BTreeSet<String>| a.extend(b.iter().cloned());
        mettre(&mut self.capacites, &d.capacites);
        mettre(&mut self.index_permis, &d.index_permis);
        mettre(&mut self.index_interdits, &d.index_interdits);
        mettre(&mut self.index_defaut, &d.index_defaut);
        self.filtres.extend(d.filtres.iter().cloned());
    }

    /// Vrai si l'index peut etre lu.
    pub fn lit(&self, index: &str) -> bool {
        index_permis(&self.index_permis, index) && !index_permis(&self.index_interdits, index)
    }

    /// Filtre ajoute a chaque recherche : l'un des filtres qui choisissent
    /// (`*` les leve tous), et tous ceux qui eliminent.
    pub fn filtre(&self) -> Option<String> {
        let de = |choisit: bool| {
            let l = self.filtres.iter().filter(move |(c, _)| *c == choisit);
            l.map(|(_, f)| f.as_str())
        };
        let mut parties = Vec::new();
        if de(true).next().is_some() && !de(true).any(|f| f == "*") {
            let l: Vec<String> = de(true).map(|f| format!("({f})")).collect();
            parties.push(format!("({})", l.join(" OR ")));
        }
        parties.extend(de(false).filter(|f| *f != "*").map(|f| format!("({f})")));
        (!parties.is_empty()).then(|| parties.join(" AND "))
    }
}

/// Un role de `authorize.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Role {
    pub nom: String,
    pub herites: Vec<String>,
    /// Lui-meme, et tous ceux dont il herite.
    pub lignee: BTreeSet<String>,
    /// Ecrits dans sa stanza.
    pub propres: Droits,
    /// Recus de `importRoles`.
    pub importes: Droits,
}

/// Un compte de `etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compte {
    pub nom: String,
    /// Empreinte SHA512-crypt, `$6$sel$...`.
    pub empreinte: String,
    pub nom_complet: String,
    pub roles: Vec<String>,
    pub email: String,
}

#[derive(Debug, Clone, Default)]
pub struct Comptes {
    pub roles: BTreeMap<String, Role>,
    pub comptes: BTreeMap<String, Compte>,
}

/// Compte connecte et ses droits.
#[derive(Debug, Clone, Default)]
pub struct Identity {
    pub username: String,
    pub roles: Vec<String>,
    /// Ses roles et tous ceux dont ils heritent.
    pub tous_les_roles: BTreeSet<String>,
    pub droits: Droits,
}

impl Identity {
    pub fn can(&self, capability: &str) -> bool {
        self.droits.capacites.contains(capability)
    }
}

fn liste(v: Option<&str>) -> BTreeSet<String> {
    v.unwrap_or_default()
        .split(';')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// Roles de `authorize.conf`.
fn lire_roles(conf: &ConfFile) -> BTreeMap<String, Role> {
    let mut roles = BTreeMap::new();
    for stanza in conf.noms() {
        let Some(nom) = stanza.strip_prefix("role_") else {
            continue;
        };
        let v = |cle: &str| conf.valeur(stanza, cle);
        let choisit = v("srchFilterSelecting").is_none_or(booleen);
        let filtre = v("srchFilter").map(str::trim).filter(|f| !f.is_empty());
        let actives = conf.cles(stanza).into_iter();
        roles.insert(
            nom.to_string(),
            Role {
                nom: nom.to_string(),
                herites: liste(v("importRoles")).into_iter().collect(),
                propres: Droits {
                    capacites: actives
                        .filter(|(_, v)| *v == "enabled")
                        .map(|(k, _)| k.to_string())
                        .collect(),
                    index_permis: liste(v("srchIndexesAllowed")),
                    index_interdits: liste(v("srchIndexesDisallowed")),
                    index_defaut: liste(v("srchIndexesDefault")),
                    filtres: filtre
                        .map(|f| (choisit, f.to_string()))
                        .into_iter()
                        .collect(),
                },
                importes: Droits::default(),
                lignee: BTreeSet::new(),
            },
        );
    }
    let bruts: BTreeMap<String, Role> = roles.clone();
    for role in roles.values_mut() {
        let mut vus = BTreeSet::from([role.nom.clone()]);
        let mut a_voir = role.herites.clone();
        while let Some(nom) = a_voir.pop() {
            if !vus.insert(nom.clone()) {
                continue;
            }
            let Some(h) = bruts.get(&nom) else {
                tracing::warn!("authorize.conf : role herite inconnu '{nom}'");
                continue;
            };
            role.importes.ajouter(&h.propres);
            a_voir.extend(h.herites.iter().cloned());
        }
        role.lignee = vus;
    }
    roles
}

impl Compte {
    /// Ligne de `etc/passwd` :
    /// `:nom:empreinte::Nom Complet:role;role:courriel:::jour`.
    fn lire(ligne: &str) -> Option<Compte> {
        let c: Vec<&str> = ligne.trim().split(':').collect();
        let champ = |i: usize| c.get(i).copied().unwrap_or_default().to_string();
        (c.len() >= 6 && !c[1].is_empty()).then(|| Compte {
            nom: champ(1),
            empreinte: champ(2),
            nom_complet: champ(4),
            roles: liste(c.get(5).copied()).into_iter().collect(),
            email: champ(6),
        })
    }

    fn ligne(&self) -> String {
        let jour = crate::time::now_millis() / 86_400_000;
        format!(
            ":{}:{}::{}:{}:{}:::{jour}\n",
            self.nom,
            self.empreinte,
            self.nom_complet,
            self.roles.join(";"),
            self.email
        )
    }
}

impl Comptes {
    pub fn lire(passwd: &str, authorize: &ConfFile) -> Result<Comptes> {
        Ok(Comptes {
            roles: lire_roles(authorize),
            comptes: passwd
                .lines()
                .filter_map(Compte::lire)
                .map(|c| (c.nom.clone(), c))
                .collect(),
        })
    }

    /// Lit `etc/passwd` et `authorize.conf`.
    pub fn charger(etc: &Path) -> Result<Comptes> {
        let arbre = ConfTree::load_etc(etc)?;
        let passwd = match std::fs::read_to_string(etc.join("passwd")) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e).context("lecture de etc/passwd"),
        };
        Comptes::lire(&passwd, &arbre.merged("authorize.conf"))
    }

    /// Cree `etc/passwd` depuis `user-seed.conf` s'il n'existe pas encore.
    pub fn amorcer(etc: &Path) -> Result<()> {
        let passwd = etc.join("passwd");
        if passwd.exists() {
            return Ok(());
        }
        let graine = ConfTree::load_etc(etc)?.merged("user-seed.conf");
        let v = |cle: &str| graine.get("user_info", cle).filter(|v| !v.is_empty());
        let empreinte = match (v("HASHED_PASSWORD"), v("PASSWORD")) {
            (Some(h), _) => h.to_string(),
            (None, Some(p)) => hacher(p)?,
            _ => return Ok(()),
        };
        let compte = Compte {
            nom: v("USERNAME").unwrap_or("admin").to_string(),
            empreinte,
            nom_complet: "Administrator".into(),
            roles: vec!["admin".into()],
            email: "changeme@example.com".into(),
        };
        std::fs::write(&passwd, compte.ligne()).context("ecriture de etc/passwd")
    }

    /// Reecrit `etc/passwd`.
    pub fn enregistrer(&self, etc: &Path) -> Result<()> {
        let texte: String = self.comptes.values().map(Compte::ligne).collect();
        let temporaire = etc.join("passwd.tmp");
        std::fs::write(&temporaire, texte)?;
        std::fs::rename(&temporaire, etc.join("passwd")).context("ecriture de etc/passwd")
    }

    pub fn authentifier(&self, nom: &str, mot_de_passe: &str) -> Option<Identity> {
        let compte = self.comptes.get(nom)?;
        verifier(&compte.empreinte, mot_de_passe).then(|| self.identite(compte))
    }

    /// Droits d'un compte : l'union de ceux de ses roles.
    pub fn identite(&self, compte: &Compte) -> Identity {
        self.identite_des_roles(&compte.nom, &compte.roles)
    }

    pub fn identite_des_roles(&self, nom: &str, roles: &[String]) -> Identity {
        let mut id = Identity {
            username: nom.to_string(),
            roles: roles.to_vec(),
            ..Default::default()
        };
        for r in roles.iter().filter_map(|r| self.roles.get(r)) {
            id.droits.ajouter(&r.propres);
            id.droits.ajouter(&r.importes);
            id.tous_les_roles.extend(r.lignee.iter().cloned());
        }
        id
    }

    pub fn identite_de(&self, nom: &str) -> Option<Identity> {
        self.comptes.get(nom).map(|c| self.identite(c))
    }
}

/// Empreinte SHA512-crypt d'un mot de passe, comme `splunk hash-passwd`.
pub fn hacher(mot_de_passe: &str) -> Result<String> {
    let p = sha_crypt::Sha512Params::new(sha_crypt::ROUNDS_DEFAULT)
        .map_err(|e| anyhow!("empreinte impossible : {e:?}"))?;
    sha_crypt::sha512_simple(mot_de_passe, &p).map_err(|e| anyhow!("empreinte impossible : {e:?}"))
}

pub fn verifier(empreinte: &str, mot_de_passe: &str) -> bool {
    empreinte.starts_with("$6$") && sha_crypt::sha512_check(mot_de_passe, empreinte).is_ok()
}

/// Un index est-il permis ? `*` ne couvre pas les index internes, qu'il faut
/// nommer ou designer par `_*`.
pub fn index_permis(motifs: &BTreeSet<String>, index: &str) -> bool {
    motifs.iter().any(|m| {
        (m.starts_with('_') || !index.starts_with('_')) && crate::joker::suit_joker(index, m)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_conf;

    const ROLES: &str = "[role_user]\nsearch = enabled\nsrchIndexesAllowed = *\nsrchIndexesDefault = main\n[role_power]\nimportRoles = user\nschedule_search = enabled\nrtsearch = disabled\n[role_admin]\nimportRoles = power;user\nindexes_edit = enabled\nsrchIndexesAllowed = *;_*\n";

    #[test]
    fn une_empreinte_sha512_crypt_connue_est_reconnue() {
        let h = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
        assert!(verifier(h, "Hello world!"));
        assert!(!verifier(h, "autre"));
        let h = hacher("été:1").unwrap();
        assert!(h.starts_with("$6$") && verifier(&h, "été:1"));
        assert!(!verifier("", "") && !verifier("x", "x"));
    }

    #[test]
    fn les_roles_heritent() {
        let h = hacher("m").unwrap();
        let c = Comptes::lire(
            &format!(":admin:{h}::Administrator:admin:a@b.c:::20814\n:eve:{h}::Eve:power;user:::\n\nabime\n"),
            &parse_conf(ROLES),
        )
        .unwrap();
        assert_eq!(c.comptes.len(), 2);
        let eve = c.authentifier("eve", "m").unwrap();
        assert!(eve.can("search") && eve.can("schedule_search"));
        assert!(!eve.can("indexes_edit") && !eve.can("rtsearch"));
        assert!(eve.droits.lit("web") && !eve.droits.lit("_audit"));
        let admin = c.identite_de("admin").unwrap();
        assert!(admin.can("search") && admin.droits.lit("_audit"));
        let defaut = BTreeSet::from(["main".to_string()]);
        assert_eq!(admin.droits.index_defaut, defaut);
        assert!(c.authentifier("eve", "x").is_none() && c.authentifier("nul", "m").is_none());
    }

    /// Combinaisons relevees sur Splunk 10.
    #[test]
    fn les_filtres_et_les_interdits_se_combinent() {
        let conf = parse_conf(
            "[role_f1]\nsrchIndexesAllowed = *\nsrchFilter = host=a\n\
             [role_f2]\nsrchFilter = host=b OR host=c\n[role_vide]\nsrchIndexesAllowed = *;_*\n\
             [role_tout]\nsrchFilter = *\n[role_elim]\nsrchFilter = x=1\nsrchFilterSelecting = false\n\
             [role_h]\nimportRoles = f1\nsrchFilter = host=b\n\
             [role_non]\nsrchIndexesAllowed = *\nsrchIndexesDisallowed = secret*\n\
             [role_hnon]\nimportRoles = non\n[role_nul]\nsrchIndexesDisallowed = *\n",
        );
        let de = |roles: &str| {
            let c = Comptes::lire(&format!(":x:h::X:{roles}:\n"), &conf).unwrap();
            c.identite_de("x").unwrap().droits
        };
        for (roles, attendu) in [
            ("f1", Some("((host=a))")),
            ("f1;f2", Some("((host=a) OR (host=b OR host=c))")),
            ("f1;vide", Some("((host=a))")),
            ("h", Some("((host=a) OR (host=b))")),
            ("f1;tout", None),
            ("vide", None),
            ("f1;elim", Some("((host=a)) AND (x=1)")),
            ("tout;elim", Some("(x=1)")),
        ] {
            assert_eq!(de(roles).filtre().as_deref(), attendu, "{roles}");
        }
        for roles in ["non", "non;vide", "hnon", "hnon;f1"] {
            let d = de(roles);
            assert!(d.lit("web") && !d.lit("secret1"), "{roles}");
        }
        // Le joker ne vise pas les index internes.
        assert!(de("nul;vide").lit("_audit") && !de("nul;vide").lit("web"));
    }
}

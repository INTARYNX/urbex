//! Authentification et autorisation : utilisateurs, roles et capacites.
//!
//! Les comptes sont declares dans `users.conf`, les roles et leurs
//! capacites dans `authorization.conf`, a l'identique de Splunk. Le
//! hachage des mots de passe est un PBKDF2-HMAC-SHA256 avec sel aleatoire,
//! jamais stocke en clair.

use crate::config::ConfFile;
use anyhow::{anyhow, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

/// Separateur « dollar » des empreintes de mot de passe.
const D: &str = "$";

/// Nombre d'iterations PBKDF2 pour un mot de passe.
pub const PBKDF2_ITERATIONS: u32 = 10_000;

/// Capacite joker : accorde tous les droits.
pub const CAP_ALL: &str = "*";

/// Capacites connues du systeme. Une capacite non listee est refusee par
/// defaut ; `*` les contourne toutes.
pub const CAPABILITIES: &[&str] = &[
    "search",
    "list_indexes",
    "list_jobs",
    "list_users",
    "list_roles",
    "list_audit",
    "list_server_info",
    "can_write",
    "edit_user",
    "edit_role",
    "edit_index_config",
    "edit_server_config",
];

/// Un role : un ensemble de capacites accordees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub capabilities: BTreeSet<String>,
}

impl Role {
    /// Le role accorde-t-il la capacite demandee ?
    pub fn allows(&self, capability: &str) -> bool {
        self.capabilities.contains(CAP_ALL) || self.capabilities.contains(capability)
    }
}

/// Un compte utilisateur et ses roles.
#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    /// Empreinte du mot de passe, au format `pbkdf2-sha256$...$`.
    pub password: Option<String>,
    pub roles: Vec<String>,
    pub email: Option<String>,
    pub disabled: bool,
}

/// L'ensemble des comptes et des roles connus du serveur.
#[derive(Debug, Clone, Default)]
pub struct AuthStore {
    pub roles: BTreeMap<String, Role>,
    pub users: BTreeMap<String, User>,
}

/// Identite et droits d'un appel authentifie.
#[derive(Debug, Clone)]
pub struct Identity {
    pub username: String,
    pub capabilities: BTreeSet<String>,
}

impl Identity {
    /// L'identite a-t-elle la capacite demandee ?
    pub fn can(&self, capability: &str) -> bool {
        self.capabilities.contains(CAP_ALL) || self.capabilities.contains(capability)
    }
}

impl AuthStore {
    /// Construit le magasin a partir des `.conf` fusionnes.
    pub fn from_conf(users: &ConfFile, authorization: &ConfFile) -> AuthStore {
        let mut store = AuthStore {
            roles: default_roles(),
            users: BTreeMap::new(),
        };

        // authorization.conf : [role_<nom>] pour les capacites,
        // [user_<nom>] pour le rattachement des comptes aux roles.
        let mut affectations: Vec<(String, Vec<String>)> = Vec::new();
        for (stanza, kv) in &authorization.stanzas {
            if let Some(name) = stanza.strip_prefix("role_") {
                let caps: BTreeSet<String> = kv
                    .iter()
                    .filter(|(_, v)| is_enabled(v))
                    .map(|(k, _)| k.clone())
                    .collect();
                store.roles.insert(
                    name.to_string(),
                    Role {
                        name: name.to_string(),
                        capabilities: caps,
                    },
                );
            } else if let Some(name) = stanza.strip_prefix("user_") {
                // Les comptes ne sont pas encore lus (ils viennent de
                // users.conf) : on memorise le rattachement pour l'appliquer
                // une fois les comptes charges.
                affectations.push((name.to_string(), kv.keys().cloned().collect()));
            }
        }

        // users.conf : une stanza par compte.
        for (name, kv) in &users.stanzas {
            if name == "default" || name.is_empty() {
                continue;
            }
            let mut roles: Vec<String> = Vec::new();
            for key in ["role", "roles"] {
                if let Some(v) = kv.get(key) {
                    for r in v.split(',') {
                        let r = r.trim();
                        if !r.is_empty() && !roles.contains(&r.to_string()) {
                            roles.push(r.to_string());
                        }
                    }
                }
            }
            store.users.insert(
                name.clone(),
                User {
                    name: name.clone(),
                    password: kv.get("password").map(|s| s.trim().to_string()),
                    roles,
                    email: kv.get("email").map(|s| s.trim().to_string()),
                    disabled: kv.get("disabled").map(|v| !is_enabled(v)).unwrap_or(false),
                },
            );
        }

        // Rattachements [user_<nom>] de authorization.conf : appliques
        // maintenant que les comptes sont connus.
        for (name, roles) in affectations {
            if let Some(user) = store.users.get_mut(&name) {
                for role in roles {
                    if !user.roles.contains(&role) {
                        user.roles.push(role);
                    }
                }
            }
        }

        // Les roles utilises mais non declares recoivent le role "user".
        let names: Vec<String> = store.users.values().flat_map(|u| u.roles.clone()).collect();
        for name in names {
            if !store.roles.contains_key(&name) {
                let fallback = default_roles();
                let role = fallback.get("user").cloned().unwrap_or(Role {
                    name: "user".to_string(),
                    capabilities: BTreeSet::new(),
                });
                store.roles.insert(name.clone(), role);
            }
        }
        store
    }

    /// Charge `users.conf` et `authorization.conf` depuis un repertoire
    /// `etc`. Les fichiers absents ne sont pas une erreur : le magasin
    /// reste vide et l'authentification est refusee.
    pub fn load(etc: &Path) -> Result<AuthStore> {
        let users = read_conf(etc, "users.conf")?;
        let authorization = read_conf(etc, "authorization.conf")?;
        Ok(AuthStore::from_conf(&users, &authorization))
    }

    /// Verifie un couple identifiant / mot de passe et renvoie l'identite
    /// complete (roles et capacites).
    pub fn authenticate(&self, username: &str, password: &str) -> Result<Identity> {
        let user = self
            .users
            .get(username)
            .ok_or_else(|| anyhow!("identifiant ou mot de passe invalide"))?;
        if user.disabled {
            return Err(anyhow!("ce compte est desactive"));
        }
        let stored = user
            .password
            .as_deref()
            .ok_or_else(|| anyhow!("ce compte n'a pas de mot de passe"))?;
        if !verify_password(stored, password) {
            return Err(anyhow!("identifiant ou mot de passe invalide"));
        }
        Ok(self.identity_for(user))
    }

    /// Capacites effectives d'un compte, union de celles de ses roles.
    pub fn identity_for(&self, user: &User) -> Identity {
        let mut capabilities = BTreeSet::new();
        for name in &user.roles {
            if let Some(role) = self.roles.get(name) {
                if role.capabilities.contains(CAP_ALL) {
                    capabilities.insert(CAP_ALL.to_string());
                } else {
                    capabilities.extend(role.capabilities.iter().cloned());
                }
            }
        }
        Identity {
            username: user.name.clone(),
            capabilities,
        }
    }

    /// Identite d'un compte sans verifier le mot de passe (usage interne).
    pub fn identity_of(&self, username: &str) -> Option<Identity> {
        self.users.get(username).map(|u| self.identity_for(u))
    }

    /// Le magasin ne declare-t-il aucun compte ? Dans ce cas, le serveur
    /// fonctionne en mode ouvert : tout compte connecte est administrateur.
    pub fn is_open(&self) -> bool {
        self.users.is_empty()
    }

    /// Identite effective d'un compte connecte. En mode ouvert, le compte
    /// est considere comme administrateur.
    pub fn effective_identity(&self, username: &str) -> Identity {
        match self.identity_of(username) {
            Some(id) => id,
            None if self.is_open() => Identity {
                username: username.to_string(),
                capabilities: BTreeSet::from([CAP_ALL.to_string()]),
            },
            None => Identity {
                username: username.to_string(),
                capabilities: BTreeSet::new(),
            },
        }
    }
}

/// Les roles integres, utilises quand `authorization.conf` est absent.
pub fn default_roles() -> BTreeMap<String, Role> {
    let mut roles = BTreeMap::new();
    let user_caps: &[&str] = &["search", "list_indexes", "list_jobs", "list_server_info"];
    let power_caps: &[&str] = &[
        "search",
        "list_indexes",
        "list_jobs",
        "list_users",
        "list_roles",
        "list_server_info",
        "can_write",
    ];
    roles.insert(
        "admin".to_string(),
        Role {
            name: "admin".to_string(),
            capabilities: BTreeSet::from([CAP_ALL.to_string()]),
        },
    );
    roles.insert(
        "power".to_string(),
        Role {
            name: "power".to_string(),
            capabilities: power_caps.iter().map(|c| c.to_string()).collect(),
        },
    );
    roles.insert(
        "user".to_string(),
        Role {
            name: "user".to_string(),
            capabilities: user_caps.iter().map(|c| c.to_string()).collect(),
        },
    );
    roles
}

/// Une valeur de configuration est-elle activee ?
fn is_enabled(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "enabled" | "true" | "yes" | "1"
    )
}

/// Lit un `.conf` dans `etc` ; un fichier absent donne une conf vide.
fn read_conf(etc: &Path, name: &str) -> Result<ConfFile> {
    for dir in ["system/local", "system/default"] {
        let path = etc.join(dir).join(name);
        if path.is_file() {
            return crate::config::load_conf(&path);
        }
    }
    Ok(ConfFile::default())
}

/// Hache un mot de passe : `pbkdf2-sha256$<iterations>$<sel>$<empreinte>`.
pub fn hash_password(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| anyhow!("generateur aleatoire indisponible : {e}"))?;
    let derived = pbkdf2_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS, 32);
    Ok(format!(
        "pbkdf2-sha256{D}{}{D}{}{D}{}",
        PBKDF2_ITERATIONS,
        to_hex(&salt),
        to_hex(&derived)
    ))
}

/// Verifie un mot de passe face a une empreinte stockee.
pub fn verify_password(stored: &str, password: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
        return false;
    }
    let Ok(iterations) = parts[1].parse::<u32>() else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (from_hex(parts[2]), from_hex(parts[3])) else {
        return false;
    };
    let derived = pbkdf2_sha256(password.as_bytes(), &salt, iterations, expected.len());
    constant_time_eq(&derived, &expected)
}

/// Derive une cle PBKDF2-HMAC-SHA256 (RFC 8018).
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut block: u32 = 1;
    while out.len() < len {
        let mut mac = HmacSha256::new_from_slice(password)
            .expect("HMAC-SHA256 accepte une cle de toute longueur");
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut acc = u;
        for _ in 1..iterations {
            let mut mac = HmacSha256::new_from_slice(password)
                .expect("HMAC-SHA256 accepte une cle de toute longueur");
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for (a, b) in acc.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&acc);
        block += 1;
    }
    out.truncate(len);
    out
}

/// Comparaison a temps constant.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encode en hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Decode de l'hexadecimal.
pub fn from_hex(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err(anyhow!("chaine hexadecimale invalide"));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow!("chaine hexadecimale invalide"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow!("chaine hexadecimale invalide"))?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(text: &str) -> ConfFile {
        crate::config::parse_conf(text)
    }

    #[test]
    fn hache_et_verifie_un_mot_de_passe() {
        let stored = hash_password("secret").unwrap();
        assert!(stored.starts_with("pbkdf2-sha256"));
        assert!(verify_password(&stored, "secret"));
        assert!(!verify_password(&stored, "Secret"));
        assert!(!verify_password(&stored, ""));
    }

    #[test]
    fn deux_hachages_du_meme_mot_de_passe_different() {
        let a = hash_password("secret").unwrap();
        let b = hash_password("secret").unwrap();
        assert_ne!(a, b, "le sel doit rendre les empreintes uniques");
        assert!(verify_password(&a, "secret") && verify_password(&b, "secret"));
    }

    #[test]
    fn empreinte_abimee_est_refusee() {
        assert!(!verify_password("pas-une-empreinte", "secret"));
        assert!(!verify_password(
            "pbkdf2-sha256{D}10000{D}zz{D}00",
            "secret"
        ));
    }

    #[test]
    fn lit_les_comptes_et_leurs_roles() {
        let users = conf("[alice]\npassword = x\nrole = admin\nemail = a@b.c\n");
        let authz = conf("[role_admin]\nsearch = enabled\nlist_users = enabled\n");
        let store = AuthStore::from_conf(&users, &authz);
        assert_eq!(store.users.len(), 1);
        assert!(store.users.contains_key("alice"));
        assert_eq!(store.users["alice"].roles, vec!["admin".to_string()]);
        assert_eq!(store.users["alice"].email.as_deref(), Some("a@b.c"));
    }

    #[test]
    fn les_capacites_viennent_du_role() {
        let users = conf("[bob]\npassword = x\nrole = power\n");
        let authz = conf("[role_power]\nsearch = enabled\ncan_write = enabled\n");
        let store = AuthStore::from_conf(&users, &authz);
        let id = store.identity_of("bob").unwrap();
        assert!(id.can("search"));
        assert!(id.can("can_write"));
        assert!(!id.can("edit_user"));
    }

    #[test]
    fn le_rattachement_user_dans_authorization_est_applique() {
        let users = conf("[bob]\npassword = x\n");
        let authz = conf("[role_lecteur]\nsearch = enabled\n\n[user_bob]\nlecteur = enabled\n");
        let store = AuthStore::from_conf(&users, &authz);
        assert_eq!(store.users["bob"].roles, vec!["lecteur".to_string()]);
        let id = store.identity_of("bob").unwrap();
        assert!(id.can("search"));
    }

    #[test]
    fn le_role_admin_tout_accorde() {
        let users = conf("[root]\npassword = x\nrole = admin\n");
        let store = AuthStore::from_conf(&users, &ConfFile::default());
        let id = store.identity_of("root").unwrap();
        assert!(id.can("edit_server_config"));
        assert!(id.can("search"));
    }

    #[test]
    fn un_compte_desactive_est_refuse() {
        let users = conf("[carl]\npassword = x\nrole = user\ndisabled = true\n");
        let store = AuthStore::from_conf(&users, &ConfFile::default());
        assert!(store.authenticate("carl", "x").is_err());
    }

    #[test]
    fn un_compte_inconnu_est_refuse() {
        let store = AuthStore::default();
        assert!(store.authenticate("inconnu", "x").is_err());
    }

    #[test]
    fn le_magasin_vide_ouvre_tout_en_admin() {
        let store = AuthStore::default();
        assert!(store.is_open());
        let id = store.effective_identity("n'importe_qui");
        assert!(id.can("edit_server_config"));
    }

    #[test]
    fn un_magasin_avec_comptes_n_ouvre_pas() {
        let users = conf("[alice]\npassword = x\nrole = user\n");
        let store = AuthStore::from_conf(&users, &ConfFile::default());
        assert!(!store.is_open());
        let id = store.effective_identity("inconnu");
        assert!(!id.can("search"));
    }

    #[test]
    fn hex_aller_retour() {
        let data = [0u8, 15, 16, 255];
        assert_eq!(from_hex(&to_hex(&data)).unwrap(), data);
        assert!(from_hex("abc").is_err());
    }
}

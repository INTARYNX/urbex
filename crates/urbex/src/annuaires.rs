//! Connexion par mot de passe, d'abord aux comptes locaux puis aux annuaires
//! LDAP, et suivi des comptes que ces annuaires ont deja reconnus.

use crate::api::AppState;
use crate::conf::attribuer;
use crate::rest::{Appel, Entree, Reponse, ADRESSE};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use hmac::Mac;
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use urbex_core::annuaire::{self, Fiche, Strategie, Verdict};
use urbex_core::auth::{nom_de_compte, Compte, Externe, Identity, Origine};
use urbex_core::config::ConfTree;
use urbex_core::time::now_millis;

/// Un mot de passe `Basic` reconnu par un annuaire n'y est pas renvoye avant.
const MEMOIRE_MS: i64 = 60_000;
/// Entre deux relectures des comptes connus.
const RELECTURE: Duration = Duration::from_secs(300);

type Empreinte = [u8; 32];

pub struct Annuaires {
    strategies: RwLock<Arc<Vec<Strategie>>>,
    /// Empreinte d'un nom et de son mot de passe -> compte, expiration.
    recents: Mutex<HashMap<Empreinte, (String, i64)>>,
    cle: Empreinte,
}

impl Annuaires {
    pub fn new(strategies: Vec<Strategie>) -> Annuaires {
        let mut cle = [0u8; 32];
        getrandom::fill(&mut cle).expect("source d'aleatoire disponible");
        Annuaires {
            strategies: RwLock::new(Arc::new(strategies)),
            recents: Mutex::default(),
            cle,
        }
    }

    fn strategies(&self) -> Arc<Vec<Strategie>> {
        self.strategies.read().unwrap().clone()
    }

    fn empreinte(&self, nom: &str, secret: &str) -> Empreinte {
        let mut m = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.cle)
            .expect("toute longueur de cle convient");
        m.update(&(nom.len() as u64).to_be_bytes());
        m.update(nom.as_bytes());
        m.update(secret.as_bytes());
        m.finalize().into_bytes().into()
    }

    fn oublier(&self, compte: &str) {
        self.recents.lock().unwrap().retain(|_, (c, _)| c != compte);
    }
}

fn externe(f: Fiche, strategie: &str) -> Externe {
    Externe {
        compte: Compte {
            nom: f.nom,
            empreinte: String::new(),
            nom_complet: f.nom_complet,
            roles: f.roles,
            email: f.email,
        },
        origine: Origine::Ldap {
            strategy: strategie.to_string(),
        },
    }
}

impl AppState {
    /// Verifie un mot de passe. Bloquant : l'empreinte est lente a calculer,
    /// et un annuaire lent a repondre.
    pub fn connecter(&self, nom: &str, secret: &str) -> Option<Identity> {
        if self.comptes.read().unwrap().est_local(nom) {
            // Un compte local n'est jamais cherche ailleurs.
            let comptes = self.comptes.read().unwrap().clone();
            return comptes.authentifier(nom, secret);
        }
        let connu = nom.to_lowercase();
        let strategies = self.annuaires.strategies();
        for s in strategies.iter() {
            match s.authentifier(nom, secret) {
                Ok(Verdict::Inconnu) => {}
                Ok(Verdict::Refuse(raison)) => {
                    tracing::warn!("annuaire {} : '{nom}' refuse : {raison}", s.nom);
                    return None;
                }
                Ok(Verdict::Reconnu(f)) => {
                    let compte = f.nom.clone();
                    if !nom_de_compte(&compte) || self.comptes.read().unwrap().est_local(&compte) {
                        tracing::warn!("annuaire {} : le nom '{compte}' est refuse", s.nom);
                        return None;
                    }
                    self.noter_externe(externe(f, &s.nom));
                    return self.comptes.read().unwrap().identite_de(&compte);
                }
                Err(e) => {
                    tracing::error!("annuaire {} : {e:#}", s.nom);
                    // Le compte vit la : un homonyme d'un autre annuaire ne
                    // prend pas sa place pendant la panne.
                    let origine = Origine::Ldap {
                        strategy: s.nom.clone(),
                    };
                    let comptes = self.comptes.read().unwrap();
                    if comptes
                        .externes
                        .get(&connu)
                        .is_some_and(|x| x.origine == origine)
                    {
                        return None;
                    }
                }
            }
        }
        None
    }

    /// Comme `connecter`, sans rappeler l'annuaire a chaque appel `Basic`.
    pub fn connecter_basic(&self, nom: &str, secret: &str) -> Option<Identity> {
        let a = &self.annuaires;
        let e = a.empreinte(nom, secret);
        let ms = now_millis();
        let recent = {
            let mut l = a.recents.lock().unwrap();
            l.retain(|_, (_, expire)| *expire > ms);
            l.get(&e).map(|(c, _)| c.clone())
        };
        if let Some(c) = recent {
            return self.comptes.read().unwrap().identite_de(&c);
        }
        let id = self.connecter(nom, secret)?;
        if self
            .comptes
            .read()
            .unwrap()
            .externes
            .contains_key(&id.username)
        {
            let v = (id.username.clone(), ms + MEMOIRE_MS);
            a.recents.lock().unwrap().insert(e, v);
        }
        Some(id)
    }

    /// Retient un compte externe, tel qu'il vient d'etre lu.
    pub fn noter_externe(&self, e: Externe) {
        let mut comptes = self.comptes.write().unwrap();
        if comptes.externes.get(&e.compte.nom) == Some(&e) {
            return;
        }
        comptes.externes.insert(e.compte.nom.clone(), e);
        if let Err(e) = comptes.enregistrer_externes(self.objets.etc()) {
            tracing::error!("comptes externes : {e:#}");
        }
    }

    /// Oublie des comptes externes, et ferme leurs sessions.
    pub fn oublier_externes(&self, noms: &[String]) {
        if noms.is_empty() {
            return;
        }
        {
            let mut comptes = self.comptes.write().unwrap();
            for n in noms {
                comptes.externes.remove(n);
            }
            if let Err(e) = comptes.enregistrer_externes(self.objets.etc()) {
                tracing::error!("comptes externes : {e:#}");
            }
        }
        for n in noms {
            self.annuaires.oublier(n);
            self.fermer_sessions(n);
        }
    }

    /// Prend les annuaires d'une configuration ; les comptes d'une strategie
    /// retiree partent avec elle.
    pub fn changer_annuaires(&self, arbre: &ConfTree) {
        let l = annuaire::strategies(arbre, self.objets.etc());
        *self.annuaires.strategies.write().unwrap() = Arc::new(l);
        self.annuaires.recents.lock().unwrap().clear();
        let conf = arbre.merged(annuaire::CONF);
        // Une strategie illisible reste declaree : ses comptes l'attendent.
        let declarees = match annuaire::est_ldap(&conf) {
            true => annuaire::noms(&conf),
            false => Vec::new(),
        };
        let perdus: Vec<String> = {
            let c = self.comptes.read().unwrap();
            let l = c.externes.iter().filter(|(_, e)| match &e.origine {
                Origine::Ldap { strategy } => !declarees.contains(strategy),
                Origine::Saml { .. } => false,
            });
            l.map(|(n, _)| n.clone()).collect()
        };
        self.oublier_externes(&perdus);
    }

    /// Relit les comptes deja venus : roles changes, comptes retires. Un
    /// annuaire en panne ne change rien.
    pub fn relire_annuaires(&self) {
        for s in self.annuaires.strategies().iter() {
            let origine = Origine::Ldap {
                strategy: s.nom.clone(),
            };
            let noms: Vec<String> = {
                let c = self.comptes.read().unwrap();
                let l = c.externes.iter().filter(|(_, e)| e.origine == origine);
                l.map(|(n, _)| n.clone()).collect()
            };
            if noms.is_empty() {
                continue;
            }
            let fiches = match s.relire(&noms) {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!("annuaire {} : comptes non relus : {e:#}", s.nom);
                    continue;
                }
            };
            let mut perdus = Vec::new();
            for (nom, f) in noms.into_iter().zip(fiches) {
                match f {
                    Some(f) => self.noter_externe(externe(f, &s.nom)),
                    None => perdus.push(nom),
                }
            }
            self.oublier_externes(&perdus);
        }
    }
}

pub async fn suivre(app: Arc<AppState>) {
    let mut horloge = tokio::time::interval(RELECTURE);
    horloge.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        horloge.tick().await;
        let app = app.clone();
        let _ = tokio::task::spawn_blocking(move || app.relire_annuaires()).await;
    }
}

// ------------------------------------------------------------- groupes

const GROUPES: &str = "/services/admin/LDAP-groups";
const DROIT: &str = "change_authentication";

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(GROUPES, get(groupes)).route(
        &format!("{GROUPES}/{{nom}}"),
        get(un_groupe).post(modifier_groupe),
    )
}

/// Groupes de toutes les strategies en service. Une seule en panne se dit :
/// ses groupes manqueraient sans raison visible.
async fn lire_groupes(app: &AppState, a: &Appel) -> Result<Vec<Entree>, Response> {
    a.exiger(app, DROIT)?;
    let l = app.annuaires.strategies();
    let lus = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for s in l.iter() {
            let groupes = s.groupes().map_err(|e| format!("{}: {e:#}", s.nom))?;
            out.extend(groupes.into_iter().map(|g| {
                let adresse = format!("{},{}", s.nom, g.nom);
                let c = json!({
                    "strategy": s.nom,
                    "type": "static",
                    "roles": g.roles,
                    "users": g.membres,
                    ADRESSE: adresse,
                });
                Entree::systeme(g.nom, c)
            }));
        }
        Ok::<_, String>(out)
    });
    lus.await
        .map_err(|e| crate::objets::panne(a, e))?
        .map_err(|t| a.erreur(StatusCode::BAD_REQUEST, &t))
}

fn celui(a: &Appel, l: Vec<Entree>, nom: &str) -> Result<Entree, Response> {
    let mut l = l.into_iter();
    l.find(|e| e.contenu.as_ref().is_some_and(|c| c[ADRESSE] == nom))
        .ok_or_else(|| a.inconnu(nom))
}

async fn groupes(State(app): State<Arc<AppState>>, a: Appel) -> Reponse {
    Ok(a.liste(GROUPES, lire_groupes(&app, &a).await?))
}

async fn un_groupe(
    State(app): State<Arc<AppState>>,
    AxPath(nom): AxPath<String>,
    a: Appel,
) -> Reponse {
    let e = celui(&a, lire_groupes(&app, &a).await?, &nom)?;
    Ok(a.objet(StatusCode::OK, GROUPES, e))
}

/// Roles d'un appel.
pub fn roles_recus(a: &Appel) -> BTreeSet<String> {
    let l = a.param("roles").split([';', ',']).map(str::trim);
    l.filter(|r| !r.is_empty()).map(str::to_string).collect()
}

/// Refuse un groupe que la table ne saurait pas ecrire, et un role inconnu.
pub fn groupe_et_roles(
    app: &AppState,
    a: &Appel,
    groupe: &str,
    roles: &BTreeSet<String>,
) -> Result<(), Response> {
    let refus = |t: &str| a.erreur(StatusCode::BAD_REQUEST, t);
    if groupe.is_empty() || groupe.contains(';') || groupe.contains(char::is_control) {
        return Err(refus("This group name cannot be mapped to a role."));
    }
    let c = app.comptes.read().unwrap();
    match roles.iter().find(|r| !c.roles.contains_key(*r)) {
        Some(r) => Err(refus(&format!("Role does not exist: {r}"))),
        None => Ok(()),
    }
}

/// `strategie,groupe` : le nom d'un groupe peut porter des virgules.
async fn modifier_groupe(
    State(app): State<Arc<AppState>>,
    AxPath(nom): AxPath<String>,
    a: Appel,
) -> Reponse {
    a.exiger(&app, DROIT)?;
    let (strategie, groupe) = nom.split_once(',').ok_or_else(|| a.inconnu(&nom))?;
    if !app
        .annuaires
        .strategies()
        .iter()
        .any(|s| s.nom == strategie)
    {
        return Err(a.inconnu(&nom));
    }
    let roles = roles_recus(&a);
    groupe_et_roles(&app, &a, groupe, &roles)?;
    attribuer(&app, &a, strategie, groupe, &roles)?;
    // Les comptes deja venus prennent leurs nouveaux roles sans attendre.
    let suite = app.clone();
    tokio::task::spawn_blocking(move || suite.relire_annuaires())
        .await
        .map_err(|e| crate::objets::panne(&a, e))?;
    let e = celui(&a, lire_groupes(&app, &a).await?, &nom)?;
    Ok(a.objet(StatusCode::OK, GROUPES, e))
}

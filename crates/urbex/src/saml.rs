//! Connexion par un fournisseur d'identite SAML.
//!
//! Le front demande une connexion et garde un secret, `state`. Le fournisseur
//! renvoie le navigateur a `/saml/acs`, qui verifie sa reponse et rend un code
//! a usage unique ; seul le navigateur qui a garde `state` l'echange contre une
//! session. Rien n'est retenu avant qu'une reponse soit signee.

use crate::api::AppState;
use crate::conf::attribuer;
use crate::objets::panne;
use crate::rest::{Appel, Entree, Params, Reponse};
use axum::extract::{Form, Path as AxPath, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hmac::Mac;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use urbex_core::annuaire::CONF;
use urbex_core::audit::AuditEvent;
use urbex_core::auth::{nom_de_compte, Compte, Externe, Origine};
use urbex_core::config::ConfTree;
use urbex_core::saml::{self, Fournisseur, Personne};
use urbex_core::time::now_millis;

type App = State<Arc<AppState>>;

/// Le temps de se connecter chez le fournisseur.
const DEMANDE_MS: i64 = 15 * 60_000;
/// Le temps qu'un navigateur suive une redirection.
const CODE_MS: i64 = 60_000;
const DROIT: &str = "change_authentication";

/// Une personne reconnue, qui n'a pas encore sa session.
struct Arrivee {
    compte: String,
    etat: String,
    fin: Option<i64>,
    expire: i64,
}

pub struct Saml {
    fournisseur: RwLock<Option<Arc<Fournisseur>>>,
    cle: [u8; 32],
    /// Demandes deja honorees, et l'instant ou les oublier.
    servies: Mutex<HashMap<String, i64>>,
    arrivees: Mutex<HashMap<String, Arrivee>>,
}

fn hexa(octets: &[u8]) -> String {
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

impl Saml {
    pub fn new(fournisseur: Option<Fournisseur>) -> Saml {
        let mut cle = [0u8; 32];
        getrandom::fill(&mut cle).expect("source d'aleatoire disponible");
        Saml {
            fournisseur: RwLock::new(fournisseur.map(Arc::new)),
            cle,
            servies: Mutex::default(),
            arrivees: Mutex::default(),
        }
    }

    fn en_service(&self) -> Option<Arc<Fournisseur>> {
        self.fournisseur.read().unwrap().clone()
    }

    fn sceau(&self, texte: &str) -> String {
        let mut m = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.cle)
            .expect("toute longueur de cle convient");
        m.update(texte.as_bytes());
        hexa(&m.finalize().into_bytes())
    }

    /// Ce que le nom d'une demande laisse voir de `state`.
    fn trace(&self, etat: &str) -> String {
        self.sceau(&format!("etat {etat}"))[..32].to_string()
    }

    /// Nom d'une demande : sa date et son `state`, scelles. Rien a retenir.
    fn nommer(&self, etat: &str, ms: i64) -> String {
        let corps = format!("{ms:013x}{}", self.trace(etat));
        let sceau = self.sceau(&corps);
        format!("_{corps}{}", &sceau[..32])
    }

    /// Reconnait une demande de ce serveur, une seule fois, et rend la trace de
    /// son `state`.
    fn honorer(&self, demande: &str, ms: i64) -> Result<String, String> {
        let corps = demande.strip_prefix('_').filter(|d| d.is_ascii());
        let corps = corps.filter(|d| d.len() == 13 + 64);
        let (corps, sceau) = corps
            .map(|d| d.split_at(13 + 32))
            .ok_or("this server did not send this request")?;
        // Deux empreintes : leur comparaison n'apprend rien du sceau attendu.
        if self.sceau(&self.sceau(corps)[..32]) != self.sceau(sceau) {
            return Err("this server did not send this request, or has restarted since".into());
        }
        let date = i64::from_str_radix(&corps[..13], 16).unwrap_or(0);
        if ms - date > DEMANDE_MS {
            return Err("the sign-in took too long".into());
        }
        let mut l = self.servies.lock().unwrap();
        l.retain(|_, expire| *expire > ms);
        if l.insert(demande.to_string(), date + DEMANDE_MS).is_some() {
            return Err("this response was already used".into());
        }
        Ok(corps[13..].to_string())
    }
}

impl AppState {
    /// Prend les reglages d'une configuration, et revoit les roles des comptes
    /// deja venus par SAML.
    pub fn changer_saml(&self, arbre: &ConfTree) {
        let f = saml::en_service(arbre, self.objets.etc()).map(Arc::new);
        *self.saml.fournisseur.write().unwrap() = f.clone();
        let declare = saml::est_saml(&arbre.merged(CONF));
        let mut perdus = Vec::new();
        let mut revus = Vec::new();
        {
            let c = self.comptes.read().unwrap();
            for (nom, e) in &c.externes {
                let Origine::Saml { groups } = &e.origine else {
                    continue;
                };
                match &f {
                    // Des reglages illisibles restent declares : on attend.
                    None if declare => {}
                    None => perdus.push(nom.clone()),
                    Some(f) => {
                        let roles = f.roles(groups, |r| c.roles.contains_key(r));
                        if roles.is_empty() {
                            perdus.push(nom.clone());
                        } else if roles != e.compte.roles {
                            let mut e = e.clone();
                            e.compte.roles = roles;
                            revus.push(e);
                        }
                    }
                }
            }
        }
        for e in revus {
            self.noter_externe(e);
        }
        self.oublier_externes(&perdus);
    }

    /// Fait d'une personne reconnue un compte de ce serveur.
    fn accueillir(&self, f: &Fournisseur, p: &Personne) -> Result<(), String> {
        if !nom_de_compte(&p.nom) {
            return Err(format!("'{}' cannot be a user name", p.nom));
        }
        let roles = {
            let c = self.comptes.read().unwrap();
            if c.est_local(&p.nom) {
                return Err(format!("'{}' is the name of a local account", p.nom));
            }
            f.roles(&p.groupes, |r| c.roles.contains_key(r))
        };
        if roles.is_empty() {
            let l: Vec<&str> = p.groupes.iter().map(String::as_str).collect();
            return Err(format!(
                "no role is mapped to its groups ({})",
                l.join(", ")
            ));
        }
        self.noter_externe(Externe {
            compte: Compte {
                nom: p.nom.clone(),
                empreinte: String::new(),
                nom_complet: p.nom_complet.clone(),
                roles,
                email: p.email.clone(),
            },
            origine: Origine::Saml {
                groups: p.groupes.clone(),
            },
        });
        Ok(())
    }
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/services/auth/saml", get(ouvert).post(commencer))
        .route("/services/auth/saml/session", post(finir))
        .route("/saml/acs", post(recevoir))
        .route("/saml/spmetadata", get(metadonnees))
        .route("/services/admin/SAML-sp-metadata", get(sp_metadata))
        .route("/services/admin/SAML-idp-metadata", post(idp_metadata))
        .route(GROUPES, get(groupes).post(creer_groupe))
        .route(
            &format!("{GROUPES}/{{nom}}"),
            get(un_groupe)
                .post(modifier_groupe)
                .delete(supprimer_groupe),
        )
}

// ----------------------------------------------------------- connexion

fn refus(code: StatusCode, texte: &str) -> Response {
    let m = json!({ "messages": [{ "type": "ERROR", "text": texte }] });
    (code, Json(m)).into_response()
}

fn ferme() -> Response {
    refus(StatusCode::NOT_FOUND, "SAML sign-in is not enabled.")
}

/// Dit au front s'il doit montrer le bouton.
async fn ouvert(State(app): App) -> Response {
    let ouvert = app.saml.en_service().is_some();
    (
        [(CACHE_CONTROL, "no-store")],
        Json(json!({ "enabled": ouvert })),
    )
        .into_response()
}

async fn commencer(State(app): App) -> Response {
    let Some(f) = app.saml.en_service() else {
        return ferme();
    };
    let etat = crate::api::cle_aleatoire();
    let ms = now_millis();
    match f.demander(&app.saml.nommer(&etat, ms), ms) {
        Ok(d) => {
            let champs: BTreeMap<String, String> = d.champs.into_iter().collect();
            let r = json!({ "state": etat, "url": d.adresse, "fields": champs });
            ([(CACHE_CONTROL, "no-store")], Json(r)).into_response()
        }
        Err(e) => {
            tracing::error!("SAML : {e:#}");
            refus(StatusCode::INTERNAL_SERVER_ERROR, "SAML sign-in failed.")
        }
    }
}

/// Le fournisseur renvoie le navigateur ici.
async fn recevoir(State(app): App, Form(corps): Form<Params>) -> Response {
    let Some(f) = app.saml.en_service() else {
        return ferme();
    };
    let ms = now_millis();
    let suite = |fin: &str| {
        let adresse = format!("{}/#saml={fin}", f.public);
        (StatusCode::SEE_OTHER, [(LOCATION, adresse)]).into_response()
    };
    let echec = |nom: &str, raison: String| {
        // Le navigateur n'apprend pas pourquoi : la raison est au journal.
        tracing::warn!("SAML : connexion de '{nom}' refusee : {raison}");
        app.audit(AuditEvent::new(nom, "login attempt", "failed").avec("reason", &raison));
        suite("refused")
    };
    let reponse = corps.get("SAMLResponse").map_or("", String::as_str);
    let p = match f.recevoir(reponse, ms) {
        Ok(p) => p,
        Err(e) => return echec("-", format!("{e:#}")),
    };
    let trace = match app.saml.honorer(&p.demande, ms) {
        Ok(t) => t,
        Err(e) => return echec(&p.nom, e),
    };
    if let Err(e) = app.accueillir(&f, &p) {
        return echec(&p.nom, e);
    }
    let code = crate::api::cle_aleatoire();
    let arrivee = Arrivee {
        compte: p.nom,
        etat: trace,
        fin: p.fin,
        expire: ms + CODE_MS,
    };
    let mut l = app.saml.arrivees.lock().unwrap();
    l.retain(|_, a| a.expire > ms);
    l.insert(code.clone(), arrivee);
    suite(&code)
}

/// Echange un code contre une session, dans le navigateur qui l'a demandee.
async fn finir(State(app): App, Form(corps): Form<Params>) -> Response {
    let lire = |nom: &str| corps.get(nom).map_or("", String::as_str);
    let a = app.saml.arrivees.lock().unwrap().remove(lire("code"));
    let trace = app.saml.trace(lire("state"));
    let a = a.filter(|a| a.expire > now_millis() && a.etat == trace);
    let Some(a) = a else {
        return refus(
            StatusCode::BAD_REQUEST,
            "This sign-in has expired: start again.",
        );
    };
    let cle = app.ouvrir_session(&a.compte, a.fin);
    app.audit(AuditEvent::new(&a.compte, "login attempt", "succeeded").avec("method", "SAML"));
    let r = json!({ "sessionKey": cle, "message": "", "code": "" });
    ([(CACHE_CONTROL, "no-store")], Json(r)).into_response()
}

async fn metadonnees(State(app): App) -> Response {
    match app.saml.en_service() {
        Some(f) => (
            [(CONTENT_TYPE, "application/samlmetadata+xml")],
            f.metadonnees(),
        )
            .into_response(),
        None => ferme(),
    }
}

// ------------------------------------------------------------- reglages

async fn sp_metadata(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, DROIT)?;
    let Some(f) = app.saml.en_service() else {
        return Err(a.erreur(StatusCode::BAD_REQUEST, "SAML sign-in is not enabled."));
    };
    let c = json!({ "spMetadata": f.metadonnees(), "assertionConsumerServiceUrl": f.retour() });
    let e = Entree::systeme("spMetadata", c);
    Ok(a.objet(StatusCode::OK, "/services/admin/SAML-sp-metadata", e))
}

/// Lit les metadonnees d'un fournisseur et range son certificat. Les reglages
/// eux-memes s'ecrivent ensuite dans `authentication.conf`.
async fn idp_metadata(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, DROIT)?;
    let m = saml::lire_metadonnees(a.param("idpMetadataPayload"))
        .map_err(|e| a.erreur(StatusCode::BAD_REQUEST, &format!("{e:#}")))?;
    let pem: String = m.certificats.iter().map(|c| saml::pem(c)).collect();
    // Le nom suit le contenu : l'ancien certificat reste en service jusqu'a ce
    // que les reglages changent.
    let empreinte = saml::signature::empreinte("SHA256", pem.as_bytes());
    let nom = format!("idpCert-{}.pem", &hexa(&empreinte)[..12]);
    let dossier = app.objets.etc().join(saml::CERTIFICATS);
    std::fs::create_dir_all(&dossier)
        .and_then(|_| std::fs::write(dossier.join(&nom), pem))
        .map_err(|e| panne(&a, e))?;
    crate::administration::auditer(&app, &a, "import_idp_metadata", &m.emetteur);
    let c = json!({
        "issuerId": m.emetteur,
        "idpCertPath": nom,
        "signAuthnRequest": m.signer,
        "ssoBinding": if m.redirection { "HTTP-Redirect" } else { "HTTP-POST" },
        "protocol_endpoints": { "idpSSOUrl": m.adresse },
    });
    let e = Entree::systeme("idpMetadataPayload", c);
    Ok(a.objet(StatusCode::OK, "/services/admin/SAML-idp-metadata", e))
}

const GROUPES: &str = "/services/admin/SAML-groups";

fn lire_groupes(app: &AppState, a: &Appel) -> Result<Vec<Entree>, Response> {
    a.exiger(app, DROIT)?;
    let arbre = ConfTree::load_etc(app.objets.etc()).map_err(|e| panne(a, format!("{e:#}")))?;
    let conf = arbre.merged(CONF);
    let mut l: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (role, groupes) in conf.cles(saml::ROLES) {
        for g in groupes.split(';').map(str::trim).filter(|g| !g.is_empty()) {
            l.entry(g).or_default().insert(role);
        }
    }
    let l = l.into_iter();
    Ok(
        l.map(|(g, roles)| Entree::systeme(g, json!({ "roles": roles })))
            .collect(),
    )
}

async fn groupes(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(GROUPES, lire_groupes(&app, &a)?))
}

async fn un_groupe(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    crate::api::un(&a, GROUPES, lire_groupes(&app, &a)?, &nom)
}

fn donner(
    app: &AppState,
    a: &Appel,
    groupe: &str,
    roles: BTreeSet<String>,
) -> Result<(), Response> {
    a.exiger(app, DROIT)?;
    crate::annuaires::groupe_et_roles(app, a, groupe, &roles)?;
    attribuer(app, a, "SAML", groupe, &roles)
}

async fn creer_groupe(State(app): App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    ecrire_groupe(&app, &a, &nom, StatusCode::CREATED)
}

async fn modifier_groupe(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    ecrire_groupe(&app, &a, &nom, StatusCode::OK)
}

fn ecrire_groupe(app: &AppState, a: &Appel, nom: &str, code: StatusCode) -> Reponse {
    let roles = crate::annuaires::roles_recus(a);
    if roles.is_empty() {
        let t = "The following required arguments are missing: roles.";
        return Err(a.erreur(StatusCode::BAD_REQUEST, t));
    }
    donner(app, a, nom, roles)?;
    let e = lire_groupes(app, a)?.into_iter().find(|e| e.nom == nom);
    Ok(a.objet(code, GROUPES, e.ok_or_else(|| a.inconnu(nom))?))
}

async fn supprimer_groupe(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    if !lire_groupes(&app, &a)?.iter().any(|e| e.nom == nom) {
        return Err(a.inconnu(&nom));
    }
    donner(&app, &a, &nom, BTreeSet::new())?;
    Ok(a.liste(GROUPES, lire_groupes(&app, &a)?))
}

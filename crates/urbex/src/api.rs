//! Management server: accounts, indexes, knowledge objects of the search head, in
//! the routes and forms of Splunk.

use crate::administration::{reste_gouvernable, SANS_ADMINISTRATEUR};
use crate::alertes::Alertes;
use crate::annuaires::Annuaires;
use crate::deploiement::Deploiement;
use crate::hec::Service;
use crate::jobs::JobManager;
use crate::noeud::Noeud;
use crate::objets::Objets;
use crate::rest::{lire_espace, mode, Appel, Entree, Params, Reponse};
use crate::saml::Saml;
use axum::extract::{Form, Path as AxPath, Query, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use urbex_core::annuaire::Strategie;
use urbex_core::audit::{self, AuditEvent};
use urbex_core::auth::{hacher, nom_de_compte, Compte, Comptes, Identity};
use urbex_core::cluster::Mode;
use urbex_core::config::ecrire_stanza;
use urbex_core::context::Contexte;
use urbex_core::entrees::releveurs::Releveurs;
use urbex_core::entrees::vives::Vives;
use urbex_core::index::IndexStore;
use urbex_core::ingest::Analyse;
use urbex_core::langage::resumes::{self as etat_des_resumes, Etat};
use urbex_core::saml::Fournisseur;
use urbex_core::time::now_millis;
use urbex_core::time::Fuseau;

/// Session ouverte.
struct Session {
    compte: String,
    /// Instant of expiry, in milliseconds. Each call pushes it back.
    expire: i64,
    /// End the identity provider imposes, whatever the use.
    fin: Option<i64>,
}

/// State shared by the routes.
pub struct AppState {
    pub store: Arc<IndexStore>,
    pub jobs: Arc<JobManager>,
    /// Searches allowed to run at the same time; the others wait.
    pub places: Arc<tokio::sync::Semaphore>,
    /// Events an event search keeps.
    pub max_evenements: usize,
    pub comptes: RwLock<Comptes>,
    pub annuaires: Annuaires,
    pub saml: Saml,
    pub contexte: Arc<Contexte>,
    pub noeud: Arc<Noeud>,
    pub objets: Arc<Objets>,
    pub alertes: Arc<Alertes>,
    pub releveurs: Arc<Mutex<Releveurs>>,
    /// The inputs of `inputs.conf`, except the HTTP collector.
    pub entrees: Arc<Mutex<Vives>>,
    pub hec: Arc<Service>,
    pub deploiement: Deploiement,
    /// Where to put a file received by the API, and how to read it.
    pub depot: crate::depot::Depot,
    pub analyse: Analyse,
    /// Opening without a password of the portable urbex.
    pub tickets: Option<crate::portable::Tickets>,
    /// Settings waiting for a restart.
    pub attente: Mutex<crate::conf::Attente>,
    /// Restart request.
    pub relance: Arc<tokio::sync::Notify>,
    /// Public address of the server, for the links of webhooks.
    pub adresse: String,
    sessions: Mutex<HashMap<String, Session>>,
    session_ms: i64,
    demarre: i64,
}

pub struct Options {
    pub releveurs: Arc<Mutex<Releveurs>>,
    pub entrees: Arc<Mutex<Vives>>,
    pub hec: Arc<Service>,
    pub strategies: Vec<Strategie>,
    pub fournisseur: Option<Fournisseur>,
    pub etc: PathBuf,
    pub data: PathBuf,
    pub adresse: String,
    pub depot: crate::depot::Depot,
    pub analyse: Analyse,
    pub tickets: Option<crate::portable::Tickets>,
    pub session_secs: i64,
}

impl AppState {
    pub fn new(
        store: Arc<IndexStore>,
        contexte: Arc<Contexte>,
        noeud: Arc<Noeud>,
        comptes: Comptes,
        o: Options,
    ) -> Arc<AppState> {
        let max_evenements = crate::recherche::max_evenements(&o.etc);
        let jobs = JobManager::new();
        jobs.limiter(2 * max_evenements);
        Arc::new(AppState {
            store,
            jobs,
            max_evenements,
            places: Arc::new(tokio::sync::Semaphore::new(crate::recherche::places(
                &o.etc,
            ))),
            comptes: RwLock::new(comptes),
            annuaires: Annuaires::new(o.strategies),
            saml: Saml::new(o.fournisseur),
            contexte,
            noeud,
            objets: Arc::new(Objets::new(o.etc)),
            deploiement: Deploiement::new(&o.data),
            depot: o.depot,
            analyse: o.analyse,
            tickets: o.tickets,
            alertes: Arc::new(Alertes::ouvrir(o.data)),
            releveurs: o.releveurs,
            attente: Mutex::default(),
            relance: Arc::default(),
            entrees: o.entrees,
            hec: o.hec,
            adresse: o.adresse,
            sessions: Mutex::default(),
            session_ms: o.session_secs * 1000,
            demarre: now_millis(),
        })
    }

    /// Writes an event into the `_audit` index.
    pub fn audit(&self, e: AuditEvent) {
        let e = e.evenement(&self.noeud.nom, now_millis());
        if let Err(e) = self.store.write_event(audit::INDEX, &e) {
            tracing::warn!("audit non enregistre : {e:#}");
        }
    }

    /// Account of a call, by session key or by `Basic`.
    pub async fn identite(self: &Arc<Self>, h: &HeaderMap) -> Option<Identity> {
        if let Some((nom, secret)) = basic(h) {
            let app = self.clone();
            let id = tokio::task::spawn_blocking(move || app.connecter_basic(&nom, &secret));
            return id.await.ok().flatten();
        }
        let cle = h.get("authorization")?.to_str().ok()?;
        let cle = cle
            .strip_prefix("Splunk ")
            .or_else(|| cle.strip_prefix("Bearer "))?
            .trim();
        let ms = now_millis();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| s.expire > ms && s.fin.is_none_or(|f| f > ms));
        let s = sessions.get_mut(cle)?;
        s.expire = ms + self.session_ms;
        self.comptes.read().unwrap().identite_de(&s.compte)
    }

    pub fn ouvrir_session(&self, compte: &str, fin: Option<i64>) -> String {
        let cle = cle_aleatoire();
        let session = Session {
            compte: compte.to_string(),
            expire: now_millis() + self.session_ms,
            fin,
        };
        self.sessions.lock().unwrap().insert(cle.clone(), session);
        cle
    }

    /// Closes all the sessions of an account.
    pub fn fermer_sessions(&self, compte: &str) {
        let mut l = self.sessions.lock().unwrap();
        l.retain(|_, s| s.compte != compte);
    }

    pub fn fermer_session(&self, cle: &str) -> bool {
        self.sessions.lock().unwrap().remove(cle).is_some()
    }

    fn roles_du_noeud(&self) -> Vec<&'static str> {
        let mut r = Vec::new();
        match self.noeud.cluster.mode {
            Mode::Manager => r.push("cluster_manager"),
            Mode::Peer => r.extend(["cluster_slave", "indexer"]),
            Mode::SearchHead => r.extend(["cluster_search_head", "search_head"]),
            Mode::Disabled if self.hec.ouverte() => r.push("indexer"),
            Mode::Disabled => {}
        }
        r
    }
}

/// Routes of the management port, under `/services` and `/servicesNS`.
pub fn router(app: Arc<AppState>) -> Router {
    let routes = Router::new()
        .route("/services/auth/login", post(login))
        .route(
            "/services/authentication/httpauth-tokens/{cle}",
            delete(fermer_session),
        )
        .route("/services/authentication/current-context", get(contexte))
        .route(
            "/services/authentication/users",
            get(comptes).post(creer_compte),
        )
        .route(
            "/services/authentication/users/{nom}",
            get(compte).post(modifier_compte).delete(supprimer_compte),
        )
        .route("/services/server/info", get(info))
        .route("/services/server/info/server-info", get(info))
        .route("/services/data/indexes", get(index).post(creer_index))
        .route(
            "/services/data/indexes/{nom}",
            get(un_index)
                .post(crate::administration::modifier_index)
                .delete(supprimer_index),
        )
        .route(
            "/services/data/indexes/{nom}/roll-hot-buckets",
            post(rouler),
        )
        .route("/services/admin/summarization", get(resumes))
        .route("/services/admin/summarization/{nom}", get(resume))
        .route("/services/search/tags", get(tags))
        .route("/services/search/tags/{tag}", get(un_tag))
        .route("/services/search/fields/{champ}/tags", get(tags_du_champ))
        .route("/services/saved/eventtypes", get(eventtypes))
        .route("/services/saved/eventtypes/{nom}", get(eventtype))
        .route("/services/data/lookup-table-files", get(tables))
        .route(
            "/services/data/lookup-table-files/{nom}",
            get(table).delete(supprimer_table),
        )
        // Every field of the collector can be queried without being declared:
        // `fields.conf` is accepted with no effect.
        .route("/services/configs/conf-fields", post(declarer_champ))
        .merge(crate::administration::router())
        .merge(crate::annuaires::router())
        .merge(crate::apps::router())
        .merge(crate::objets::router())
        .merge(crate::modeles::router())
        .merge(crate::bases::router())
        .merge(crate::conf::router())
        .merge(crate::depot::router())
        .merge(crate::deploiement::router())
        .merge(crate::entrees::router())
        .merge(crate::vues::router())
        .merge(crate::menus::router())
        .merge(crate::alertes::router())
        .merge(crate::recherche::router())
        .merge(crate::noeud::router())
        .merge(crate::portable::router())
        .merge(crate::saml::router())
        .merge(crate::statique::router())
        .fallback(introuvable)
        .with_state(app);
    // The space is removed before the routes are compared.
    Router::new()
        .fallback_service(routes)
        .layer(axum::middleware::map_request(lire_espace))
}

type App = State<Arc<AppState>>;

async fn introuvable(a: Appel) -> Response {
    a.erreur(StatusCode::NOT_FOUND, "Not Found")
}

// ------------------------------------------------------------- sessions

async fn login(
    State(app): App,
    Query(mut form): Query<Params>,
    Form(corps): Form<Params>,
) -> Response {
    form.extend(corps);
    let lire = |nom: &str| form.get(nom).cloned().unwrap_or_default();
    let nom = lire("username");
    let verifie = {
        let (app, nom, secret) = (app.clone(), nom.clone(), lire("password"));
        tokio::task::spawn_blocking(move || app.connecter(&nom, &secret)).await
    };
    let json = mode(&form) == "json";
    // A directory returns the name of the account as it writes it.
    let Ok(Some(Identity { username: nom, .. })) = verifie else {
        app.audit(AuditEvent::new(&nom, "login attempt", "failed"));
        if json {
            let m = json!({ "messages": [{
                "type": "WARN",
                "code": "incorrect_username_or_password",
                "text": "Login failed",
            }] });
            return (StatusCode::UNAUTHORIZED, Json(m)).into_response();
        }
        let corps = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<response>\n  <messages>\n    \
                     <msg type=\"WARN\" code=\"incorrect_username_or_password\">Login failed</msg>\n  \
                     </messages>\n</response>\n";
        return (
            StatusCode::UNAUTHORIZED,
            [(CONTENT_TYPE, "text/xml; charset=UTF-8")],
            corps,
        )
            .into_response();
    };
    let cle = app.ouvrir_session(&nom, None);
    app.audit(AuditEvent::new(&nom, "login attempt", "succeeded"));
    if json {
        return Json(json!({ "sessionKey": cle, "message": "", "code": "" })).into_response();
    }
    let corps = format!(
        "<response>\n  <sessionKey>{cle}</sessionKey>\n  <messages>\n    <msg code=\"\"></msg>\n  </messages>\n</response>\n"
    );
    ([(CONTENT_TYPE, "text/xml; charset=UTF-8")], corps).into_response()
}

/// 32 random bytes key, in hexadecimal.
pub fn cle_aleatoire() -> String {
    let mut octets = [0u8; 32];
    getrandom::fill(&mut octets).expect("source d'aleatoire disponible");
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

pub use urbex_core::config::guid_neuf;

/// Name and password of a `Basic` header.
pub fn basic(h: &HeaderMap) -> Option<(String, String)> {
    let code = h.get("authorization")?.to_str().ok()?.trim();
    let code = code.strip_prefix("Basic ")?;
    let mut octets = Vec::new();
    let (mut tampon, mut bits) = (0u32, 0u32);
    for c in code.trim().trim_end_matches('=').bytes() {
        let valeur = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        tampon = (tampon << 6) | u32::from(valeur);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            octets.push((tampon >> bits) as u8);
        }
    }
    let texte = String::from_utf8(octets).ok()?;
    let (nom, secret) = texte.split_once(':')?;
    Some((nom.to_string(), secret.to_string()))
}

async fn fermer_session(State(app): App, AxPath(cle): AxPath<String>, a: Appel) -> Reponse {
    let mut sessions = app.sessions.lock().unwrap();
    let mienne = sessions
        .get(&cle)
        .is_some_and(|s| s.compte == a.id.username);
    if !mienne && !a.id.can("edit_user") {
        return Err(a.inconnu(&cle));
    }
    sessions.remove(&cle);
    drop(sessions);
    app.audit(AuditEvent::new(&a.id.username, "logout", "succeeded"));
    Ok(a.liste("/services/authentication/httpauth-tokens", Vec::new()))
}

// -------------------------------------------------------------- comptes

const COMPTES: &str = "/services/authentication/users";

fn entree_compte(app: &AppState, c: &Compte) -> Entree {
    let (id, genre) = {
        let l = app.comptes.read().unwrap();
        (l.identite(c), l.genre(&c.nom))
    };
    Entree::systeme(
        c.nom.clone(),
        json!({
            "realname": c.nom_complet,
            "email": c.email,
            "roles": c.roles,
            "capabilities": id.droits.capacites,
            "defaultApp": app.objets.accueil(&c.nom),
            "type": genre,
            "tz": app.objets.tz(&c.nom),
        }),
    )
}

async fn contexte(State(app): App, a: Appel) -> Reponse {
    let compte = app
        .comptes
        .read()
        .unwrap()
        .compte(&a.id.username)
        .cloned()
        .ok_or_else(|| a.inconnu(&a.id.username))?;
    let mut e = entree_compte(&app, &compte);
    e.nom = "context".into();
    if let Some(c) = &mut e.contenu {
        c["username"] = compte.nom.into();
    }
    Ok(a.objet(
        StatusCode::OK,
        "/services/authentication/current-context",
        e,
    ))
}

/// Visible accounts: one's own, or all with `edit_user`.
fn comptes_visibles(app: &AppState, a: &Appel) -> Vec<Compte> {
    let tous = a.id.can("edit_user");
    let c = app.comptes.read().unwrap();
    c.tous()
        .filter(|c| tous || c.nom == a.id.username)
        .cloned()
        .collect()
}

async fn comptes(State(app): App, a: Appel) -> Reponse {
    let l = comptes_visibles(&app, &a);
    let entrees = l.iter().map(|c| entree_compte(&app, c)).collect();
    Ok(a.liste(COMPTES, entrees))
}

async fn compte(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let l = comptes_visibles(&app, &a);
    let c = l
        .iter()
        .find(|c| c.nom == nom)
        .ok_or_else(|| a.inconnu(&nom))?;
    Ok(a.objet(StatusCode::OK, COMPTES, entree_compte(&app, c)))
}

/// Carries the parameters of a form into an account.
fn remplir(app: &AppState, a: &Appel, c: &mut Compte) -> Result<(), Response> {
    let refus = |t: &str| a.erreur(StatusCode::BAD_REQUEST, t);
    // `:` separates the fields of `etc/passwd`.
    if a.params.values().any(|v| v.contains(['\n', '\r'])) {
        return Err(refus("Line breaks are not allowed."));
    }
    let tz = a.params.get("tz").filter(|v| !v.is_empty());
    if let Some(v) = tz.filter(|v| Fuseau::lire(v).is_none()) {
        return Err(refus(&format!("Invalid time zone '{v}'.")));
    }
    let accueil = a.params.get("defaultApp").filter(|v| !v.is_empty());
    if let Some(v) = accueil.filter(|v| !app.objets.installee(v)) {
        return Err(refus(&format!("Application does not exist: {v}")));
    }
    if let Some(secret) = a.params.get("password") {
        if secret.chars().count() < 8 {
            return Err(refus(
                "Password did not meet complexity requirements. Password must contain at least: 8 total printable ASCII character(s).",
            ));
        }
        c.empreinte = hacher(secret).map_err(|e| refus(&e.to_string()))?;
    }
    if let Some(r) = a.params.get("roles") {
        c.roles = r
            .split([';', ','])
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        let connus = app.comptes.read().unwrap();
        if let Some(r) = c.roles.iter().find(|r| !connus.roles.contains_key(*r)) {
            return Err(refus(&format!("Role={r} is not grantable")));
        }
    }
    for (cle, champ) in [("realname", &mut c.nom_complet), ("email", &mut c.email)] {
        if let Some(v) = a.params.get(cle) {
            if v.contains(':') {
                return Err(refus(&format!("Invalid value for '{cle}'.")));
            }
            *champ = v.clone();
        }
    }
    Ok(())
}

fn enregistrer(app: &AppState, a: &Appel, action: &str, nom: &str) -> Result<(), Response> {
    for (param, cle) in [("tz", "tz"), ("defaultApp", "default_namespace")] {
        if let Some(v) = a.params.get(param).filter(|_| action != "delete_user") {
            app.objets
                .changer_preference(nom, cle, v)
                .map_err(|e| a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")))?;
        }
    }
    let c = app.comptes.read().unwrap();
    c.enregistrer(app.objets.etc())
        .map_err(|e| a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")))?;
    drop(c);
    app.audit(AuditEvent::new(&a.id.username, action, "succeeded").avec("object", nom));
    Ok(())
}

async fn creer_compte(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "edit_user")?;
    let nom = a.param("name").to_string();
    if !nom_de_compte(&nom) {
        return Err(a.erreur(StatusCode::BAD_REQUEST, "Invalid username."));
    }
    for requis in ["password", "roles"] {
        if a.param(requis).is_empty() {
            let t = format!("The following required arguments are missing: {requis}.");
            return Err(a.erreur(StatusCode::BAD_REQUEST, &t));
        }
    }
    if app.comptes.read().unwrap().comptes.contains_key(&nom) {
        let t = format!("User with name={nom} already exists");
        return Err(a.erreur(StatusCode::BAD_REQUEST, &t));
    }
    let mut c = Compte {
        nom: nom.clone(),
        empreinte: String::new(),
        nom_complet: String::new(),
        roles: Vec::new(),
        email: String::new(),
    };
    remplir(&app, &a, &mut c)?;
    app.comptes
        .write()
        .unwrap()
        .comptes
        .insert(nom.clone(), c.clone());
    enregistrer(&app, &a, "create_user", &nom)?;
    Ok(a.objet(StatusCode::CREATED, COMPTES, entree_compte(&app, &c)))
}

async fn modifier_compte(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let admin = a.id.can("edit_user");
    if !admin && (nom != a.id.username || a.params.contains_key("roles")) {
        a.exiger(&app, "edit_user")?;
    }
    // Everyone changes their password, by giving the old one; their time zone and home
    // application, without.
    let delicat = ["password", "email", "realname"];
    if !admin && delicat.iter().any(|c| a.params.contains_key(*c)) {
        let ancien = a.params.get("oldpassword").cloned().unwrap_or_default();
        let connu = app.comptes.read().unwrap().authentifier(&nom, &ancien);
        if connu.is_none() {
            return Err(a.erreur(StatusCode::BAD_REQUEST, "Missing or invalid old password."));
        }
    }
    let actuel = app.comptes.read().unwrap().comptes.get(&nom).cloned();
    let Some(mut c) = actuel else {
        return modifier_externe(&app, &a, &nom);
    };
    remplir(&app, &a, &mut c)?;
    {
        let mut suivants = app.comptes.write().unwrap();
        let avant = suivants.comptes.insert(nom.clone(), c.clone());
        if !reste_gouvernable(&suivants) {
            suivants.comptes.extend(avant.map(|c| (nom.clone(), c)));
            return Err(a.erreur(StatusCode::BAD_REQUEST, SANS_ADMINISTRATEUR));
        }
    }
    if a.params.contains_key("password") {
        // The other sessions of the account do not survive its password.
        app.fermer_sessions(&nom);
    }
    enregistrer(&app, &a, "edit_user", &nom)?;
    Ok(a.objet(StatusCode::OK, COMPTES, entree_compte(&app, &c)))
}

/// Of a directory account, only the time zone and home are set here.
fn modifier_externe(app: &AppState, a: &Appel, nom: &str) -> Reponse {
    let c = app.comptes.read().unwrap().compte(nom).cloned();
    let mut c = c.ok_or_else(|| a.inconnu(nom))?;
    let tenus = ["password", "roles", "realname", "email"];
    if let Some(k) = tenus.iter().find(|k| a.params.contains_key(**k)) {
        let genre = app.comptes.read().unwrap().genre(nom);
        let t = format!("Cannot change '{k}': the user '{nom}' is managed by {genre}.");
        return Err(a.erreur(StatusCode::BAD_REQUEST, &t));
    }
    remplir(app, a, &mut c)?;
    enregistrer(app, a, "edit_user", nom)?;
    Ok(a.objet(StatusCode::OK, COMPTES, entree_compte(app, &c)))
}

async fn supprimer_compte(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "edit_user")?;
    if nom == a.id.username {
        return Err(a.erreur(StatusCode::BAD_REQUEST, "You cannot delete yourself."));
    }
    let retire = app.comptes.write().unwrap().comptes.remove(&nom);
    if retire.is_none() {
        if !app.comptes.read().unwrap().externes.contains_key(&nom) {
            return Err(a.inconnu(&nom));
        }
        // It will come back at its next login, if the directory accepts it.
        app.oublier_externes(std::slice::from_ref(&nom));
    }
    app.fermer_sessions(&nom);
    enregistrer(&app, &a, "delete_user", &nom)?;
    Ok(a.liste(COMPTES, Vec::new()))
}

/// One object among others, or 404.
pub fn un(a: &Appel, chemin: &str, entrees: Vec<Entree>, nom: &str) -> Reponse {
    let e = entrees
        .into_iter()
        .find(|e| e.nom == nom)
        .ok_or_else(|| a.inconnu(nom))?;
    Ok(a.objet(StatusCode::OK, chemin, e))
}

// -------------------------------------------------------------- serveur

async fn info(State(app): App, a: Appel) -> Reponse {
    let n = &app.noeud;
    let e = Entree::systeme(
        "server-info",
        json!({
            "serverName": n.nom,
            "host": n.nom,
            "guid": n.guid,
            "version": urbex_core::VERSION,
            "build": "urbex",
            "mode": "normal",
            "product_type": "urbex",
            "os_name": std::env::consts::OS,
            "cpu_arch": std::env::consts::ARCH,
            "numberOfCores": std::thread::available_parallelism().map_or(1, |x| x.get()),
            "server_roles": app.roles_du_noeud(),
            "startup_time": app.demarre / 1000,
        }),
    );
    Ok(a.objet(StatusCode::OK, "/services/server/info", e))
}

async fn declarer_champ(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "search")?;
    let e = Entree::systeme(a.param("name"), json!({ "INDEXED": a.param("INDEXED") }));
    Ok(a.objet(StatusCode::CREATED, "/services/configs/conf-fields", e))
}

// ---------------------------------------------------------------- index

pub const INDEX: &str = "/services/data/indexes";

fn iso(ms: i64) -> String {
    let d = urbex_core::time::locale(ms);
    d.format("%Y-%m-%dT%H:%M:%S%z").to_string()
}

/// Index that cannot be removed.
fn protege(nom: &str) -> bool {
    nom.starts_with('_') || nom == "main"
}

pub fn entree_index(app: &AppState, a: &Appel, nom: &str) -> Entree {
    let ecrit = a.id.can("indexes_edit");
    let c = app.store.config_for(nom);
    let buckets = app.store.bucket_summary(nom);
    let pleins = || buckets.iter().filter(|b| b.4 > 0);
    let date = |ms: Option<i64>| ms.map(iso).unwrap_or_default();
    let mo = 1024 * 1024;
    Entree::systeme(
        nom,
        json!({
            "datatype": if c.metriques { "metric" } else { "event" },
            "disabled": false,
            "isInternal": nom.starts_with('_'),
            "isReady": true,
            "totalEventCount": buckets.iter().map(|b| b.4).sum::<u64>(),
            "currentDBSizeMB": app.store.taille(nom).div_ceil(mo).to_string(),
            "minTime": date(pleins().map(|b| b.2).min()),
            "maxTime": date(pleins().map(|b| b.3).max()),
            "homePath": c.home_path,
            "homePath_expanded": c.home_path,
            "coldPath": c.cold_path,
            "coldPath_expanded": c.cold_path,
            "thawedPath": c.thawed_path,
            "thawedPath_expanded": c.thawed_path,
            "coldToFrozenDir": c.frozen_dir.unwrap_or_default(),
            "coldToFrozenScript": c.frozen_script.map(|s| s.commande).unwrap_or_default(),
            "homePath.maxDataSizeMB": c.max_home_bytes / mo,
            "coldPath.maxDataSizeMB": c.max_cold_bytes / mo,
            "maxDataSize": (c.max_data_bytes / mo).to_string(),
            "maxHotSpanSecs": c.max_hot_span_secs,
            "maxHotBuckets": c.max_hot.to_string(),
            "maxHotIdleSecs": c.max_hot_idle_secs,
            "quarantinePastSecs": c.quarantine_past_secs,
            "quarantineFutureSecs": c.quarantine_future_secs,
            "maxWarmDBCount": c.max_warm,
            "maxTotalDataSizeMB": c.max_total_bytes / mo,
            "frozenTimePeriodInSecs": c.frozen_secs,
            "eai:acl": {
                "app": if protege(nom) { "system" } else { "search" },
                "owner": crate::objets::PERSONNE,
                "sharing": if protege(nom) { "system" } else { "app" },
                "can_list": true,
                "can_write": ecrit,
                "modifiable": ecrit,
                "removable": ecrit && !protege(nom),
                "perms": null,
            },
        }),
    )
}

/// Indexes the account may read.
fn index_visibles(app: &AppState, a: &Appel) -> Vec<Entree> {
    let mut noms = app.store.index_names();
    noms.retain(|n| a.id.droits.lit(n));
    noms.iter().map(|n| entree_index(app, a, n)).collect()
}

/// Like Splunk, the list only shows event indexes, except with `datatype=metric` or
/// `all`.
async fn index(State(app): App, a: Appel) -> Reponse {
    let voulu = match a.param("datatype") {
        "" => "event",
        t @ ("event" | "metric" | "all") => t,
        t => {
            let e = format!("datatype={t} is not valid. Accepted value=event|metric|all");
            return Err(a.erreur(StatusCode::BAD_REQUEST, &e));
        }
    };
    let genre = |e: &Entree| e.contenu.as_ref().is_some_and(|c| c["datatype"] == voulu);
    let mut liste = index_visibles(&app, &a);
    liste.retain(|e| voulu == "all" || genre(e));
    Ok(a.liste(INDEX, liste))
}

async fn un_index(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(&a, INDEX, index_visibles(&app, &a), &nom)
}

/// `indexes.conf` that the API completes, as in Splunk.
fn conf_index(app: &AppState) -> PathBuf {
    app.objets.etc().join("apps/search/local/indexes.conf")
}

async fn creer_index(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "indexes_edit")?;
    let nom = a.param("name").to_string();
    let refus = |t: String| a.erreur(StatusCode::BAD_REQUEST, &t);
    if nom.is_empty() || nom.starts_with(['_', '-']) {
        return Err(refus(format!(
            "invalid name: '{nom}'. name parameter must be non-empty and cannot start with '_' or '-'"
        )));
    }
    let permis = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-');
    if nom.len() > 100 || !nom.chars().all(permis) || nom == "default" {
        return Err(refus(
            "Invalid name: only lower case alphanumeric characters, '-' and '_' are allowed."
                .into(),
        ));
    }
    if app.store.index_names().contains(&nom) {
        return Err(a.erreur(
            StatusCode::CONFLICT,
            &format!("An index with name={nom} already exists"),
        ));
    }
    let metriques = match a.param("datatype") {
        "" | "event" => false,
        "metric" => true,
        t => {
            return Err(refus(format!(
                "datatype={t} is not valid. Accepted value=event|metric"
            )));
        }
    };
    let limites = crate::administration::limites(&app, &a, &nom)?;
    let panne = |e: anyhow::Error| a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"));
    let mut cles = BTreeMap::from(
        [
            ("homePath", "db"),
            ("coldPath", "colddb"),
            ("thawedPath", "thaweddb"),
        ]
        .map(|(k, dir)| (k.to_string(), format!("$SPLUNK_DB/{nom}/{dir}"))),
    );
    cles.extend(limites.clone());
    if metriques {
        cles.insert("datatype".into(), "metric".into());
    }
    ecrire_stanza(&conf_index(&app), &nom, Some(&cles)).map_err(panne)?;
    app.store.regler(&nom, |c| c.metriques = metriques);
    crate::administration::regler(&app, &nom, &limites);
    app.store.ensure_index(&nom).map_err(panne)?;
    app.audit(AuditEvent::new(&a.id.username, "indexes_edit", "granted").avec("object", &nom));
    Ok(a.objet(StatusCode::CREATED, INDEX, entree_index(&app, &a, &nom)))
}

async fn supprimer_index(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "indexes_edit")?;
    if protege(&nom) {
        return Err(a.erreur(
            StatusCode::NOT_FOUND,
            &format!("cannot remove idx={nom}, is internal"),
        ));
    }
    let panne = |e: anyhow::Error| a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"));
    let (store, cible) = (app.store.clone(), nom.clone());
    let existait = tokio::task::spawn_blocking(move || store.delete_index(&cible))
        .await
        .map_err(|e| panne(e.into()))?
        .map_err(panne)?;
    if !existait {
        return Err(a.inconnu(&nom));
    }
    let conf = conf_index(&app);
    if conf.is_file() {
        ecrire_stanza(&conf, &nom, None).map_err(panne)?;
    }
    app.audit(AuditEvent::new(&a.id.username, "indexes_edit", "removed").avec("object", &nom));
    Ok(a.liste(INDEX, index_visibles(&app, &a)))
}

async fn rouler(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "indexes_edit")?;
    if !app.store.index_names().contains(&nom) {
        return Err(a.inconnu(&nom));
    }
    let store = app.store.clone();
    let issue = tokio::task::spawn_blocking({
        let nom = nom.clone();
        move || store.roll(&nom)
    })
    .await;
    match issue {
        Ok(Ok(())) => Ok(a.objet(StatusCode::OK, INDEX, entree_index(&app, &a, &nom))),
        Ok(Err(e)) => Err(a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))),
        Err(e) => Err(a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())),
    }
}

// -------------------------------------------------------- connaissances

/// State of the summaries of each accelerated data model, named as by Splunk.
async fn entrees_resumes(app: &AppState, a: &Appel) -> std::result::Result<Vec<Entree>, Response> {
    let store = app.store.clone();
    let noeud = app.noeud.clone();
    let lire = move || -> anyhow::Result<_> {
        let mut l = etat_des_resumes::etats(&store)?;
        let muets = noeud.completer_les_etats(&mut l);
        Ok((l, muets))
    };
    let (etats, muets) = tokio::task::spawn_blocking(lire)
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r)
        .map_err(|e| a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")))?;
    let mut par_modele: BTreeMap<String, Vec<Etat>> = BTreeMap::new();
    for e in etats {
        par_modele.entry(e.modele.clone()).or_default().push(e);
    }
    let modeles = &app.contexte.connaissances().modeles;
    let entree = |(modele, l): (String, Vec<Etat>)| {
        let somme = |f: fn(&Etat) -> u64| l.iter().map(f).sum::<u64>();
        let evenements = somme(|e| e.etendue.evenements);
        let faits = somme(|e| e.etendue.resumes);
        let refus = |e: &Etat| Some(format!("{}: {}", e.racine, e.refus.as_ref()?));
        let mut refus: Vec<String> = l.iter().filter_map(refus).collect();
        let muet = |uri: &String| format!("Unable to reach the indexer {uri}");
        refus.extend(muets.iter().map(muet));
        let de = modeles.0.get(&modele).map_or("search", |m| &m.app);
        let id = format!("DM_{de}_{modele}");
        Entree {
            proprietaire: crate::objets::PERSONNE.into(),
            app: de.into(),
            ..Entree::systeme(
                format!("tstats:{id}"),
                json!({
                    "summary.id": id,
                    "summary.buckets": somme(|e| e.etendue.buckets),
                    "summary.complete": faits as f64 / evenements.max(1) as f64,
                    "summary.size": somme(|e| e.etendue.octets),
                    "summary.last_error": refus.join("; "),
                }),
            )
        }
    };
    Ok(par_modele.into_iter().map(entree).collect())
}

async fn resumes(State(app): App, a: Appel) -> Reponse {
    let l = entrees_resumes(&app, &a).await?;
    Ok(a.liste("/services/admin/summarization", l))
}

async fn resume(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let l = entrees_resumes(&app, &a).await?;
    un(&a, "/services/admin/summarization", l, &nom)
}

async fn tags(State(app): App, a: Appel) -> Reponse {
    let c = app.contexte.connaissances();
    let t = &c.tags.0;
    let noms: BTreeSet<&String> = t.values().flat_map(|v| v.values()).flatten().collect();
    let entrees = noms.into_iter().map(Entree::nue).collect();
    Ok(a.liste("/services/search/tags", entrees))
}

async fn un_tag(State(app): App, AxPath(tag): AxPath<String>, a: Appel) -> Reponse {
    let mut entrees = Vec::new();
    for (champ, valeurs) in &app.contexte.connaissances().tags.0 {
        for (valeur, _) in valeurs.iter().filter(|(_, t)| t.contains(&tag)) {
            entrees.push(Entree::nue(format!("{champ}::{valeur}")));
        }
    }
    if entrees.is_empty() {
        return Err(a.inconnu(&tag));
    }
    Ok(a.liste(&format!("/services/search/tags/{tag}"), entrees))
}

async fn tags_du_champ(State(app): App, AxPath(champ): AxPath<String>, a: Appel) -> Reponse {
    let c = app.contexte.connaissances();
    let t = &c.tags.0;
    let entrees = t
        .get(&champ)
        .into_iter()
        .flatten()
        .flat_map(|(v, tags)| tags.iter().map(move |t| Entree::nue(format!("{v}::{t}"))))
        .collect();
    Ok(a.liste(&format!("/services/search/fields/{champ}/tags"), entrees))
}

fn entrees_eventtypes(app: &AppState) -> Vec<Entree> {
    let c = app.contexte.connaissances();
    c.eventtypes
        .iter()
        .map(|e| Entree {
            proprietaire: crate::objets::PERSONNE.into(),
            app: "search".into(),
            ..Entree::systeme(
                e.nom.clone(),
                json!({
                    "search": e.recherche,
                    "description": e.description,
                    "priority": e.priorite,
                    "color": if e.couleur.is_empty() { "none" } else { &e.couleur },
                    "disabled": false,
                    "tags": c.tags.de("eventtype", &e.nom).collect::<Vec<_>>(),
                }),
            )
        })
        .collect()
}

async fn eventtypes(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste("/services/saved/eventtypes", entrees_eventtypes(&app)))
}

async fn eventtype(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(
        &a,
        "/services/saved/eventtypes",
        entrees_eventtypes(&app),
        &nom,
    )
}

const TABLES: &str = "/services/data/lookup-table-files";

fn entrees_tables(app: &AppState, a: &Appel) -> Vec<Entree> {
    let ecrit = a.id.can("output_file");
    let retire = a.id.can("upload_lookup_files");
    app.contexte
        .table_names()
        .into_iter()
        .filter_map(|nom| {
            let t = app.contexte.table(&nom)?;
            // `etc/apps/<app>/lookups/<name>.csv`, or `etc/system/lookups/...`.
            let fichier = app.contexte.fichier_de_table(&nom)?;
            let de = fichier.parent()?.parent()?.file_name()?.to_str()?;
            let meta = fichier.metadata().ok();
            let date = meta.as_ref().and_then(|m| m.modified().ok());
            let date = date.and_then(|d| d.duration_since(std::time::UNIX_EPOCH).ok());
            let chemin = fichier.to_string_lossy();
            let mut contenu = json!({
                "fields_array": t.columns,
                "disabled": false,
                "eai:appName": de,
                "eai:data": chemin,
                "eai:userName": crate::objets::PERSONNE,
                "eai:acl": {
                    "app": de,
                    "owner": crate::objets::PERSONNE,
                    "sharing": if de == "system" { "system" } else { "global" },
                    "can_list": true,
                    "can_write": ecrit,
                    "modifiable": ecrit,
                    "removable": retire,
                    "perms": null,
                },
            });
            if let (Some(m), Some(d)) = (meta, date) {
                contenu["size"] = m.len().into();
                contenu["lastModifiedTime"] = d.as_secs().into();
            }
            Some(Entree {
                proprietaire: crate::objets::PERSONNE.into(),
                app: de.into(),
                ..Entree::systeme(format!("{nom}.csv"), contenu)
            })
        })
        .collect()
}

async fn tables(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(TABLES, entrees_tables(&app, &a)))
}

async fn table(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(&a, TABLES, entrees_tables(&app, &a), &nom)
}

async fn supprimer_table(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "upload_lookup_files")?;
    let table = nom.strip_suffix(".csv").unwrap_or(&nom);
    match app.contexte.remove_table(table) {
        Ok(true) => Ok(a.liste(TABLES, entrees_tables(&app, &a))),
        Ok(false) => Err(a.inconnu(&nom)),
        Err(e) => Err(a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))),
    }
}

/// Maintenance: bucket retention and saving, every minute. Archiving programs are
/// followed more closely: a bucket that has left makes room for the next.
pub async fn entretien(app: Arc<AppState>) {
    const TOURS: u32 = 12;
    let mut horloge = tokio::time::interval(Duration::from_secs(5));
    horloge.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    for tour in (0..TOURS).cycle() {
        horloge.tick().await;
        let (app, store) = (app.clone(), app.store.clone());
        let _ = tokio::task::spawn_blocking(move || {
            app.deploiement.garder();
            let place = store.suivre_les_gels();
            if tour == 0 {
                urbex_core::bases::mongodb::fermer_les_oisifs();
                store.nettoyer();
            }
            if tour == 0 || place {
                retenir(&store);
            }
            if tour == 0 {
                if let Err(e) = store.commit_et_liberer() {
                    tracing::warn!("enregistrement periodique en echec : {e:#}");
                }
            }
        })
        .await;
    }
}

fn retenir(store: &IndexStore) {
    for nom in store.index_names() {
        if let Err(e) = store.age_buckets(&nom) {
            tracing::warn!("retention de l'index {nom} : {e:#}");
        }
    }
    if let Err(e) = store.age_volumes() {
        tracing::warn!("taille des volumes : {e:#}");
    }
}

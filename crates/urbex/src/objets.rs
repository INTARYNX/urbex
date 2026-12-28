//! Objets des comptes et des applications, dans les fichiers de Splunk :
//! `savedsearches.conf`, `macros.conf` et `data/ui/views/*.xml`, sous
//! `etc/users/<compte>/<application>/local` ou `etc/apps/<application>`.

use crate::api::AppState;
use crate::noeud::Grappe;
use crate::rest::{Appel, Entree, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use urbex_core::config::{booleen, ecrire_stanza, load_conf, ConfFile};
use urbex_core::connaissances::Cles;
use urbex_core::cron::parse_cron;
use urbex_core::langage as moteur;

pub const RECHERCHES: &str = "savedsearches.conf";
pub const MACROS: &str = "macros.conf";
const VUES: &str = "data/ui/views";

/// Proprietaire des objets partages d'une application.
pub const PERSONNE: &str = "nobody";

/// Parametres que l'API nomme autrement que `savedsearches.conf`.
pub const RENOMS: &[(&str, &str)] = &[
    ("is_scheduled", "enableSched"),
    ("alert_type", "counttype"),
    ("alert_comparator", "relation"),
    ("alert_threshold", "quantity"),
];

/// Une stanza de `.conf` : recherche sauvegardee, avec ses parametres sous leur
/// nom d'API, ou macro.
#[derive(Debug, Clone)]
pub struct Recherche {
    pub proprietaire: String,
    pub app: String,
    pub nom: String,
    pub params: BTreeMap<String, String>,
}

impl Recherche {
    pub fn param(&self, nom: &str) -> &str {
        self.params.get(nom).map_or("", |v| v.trim())
    }

    pub fn active(&self, nom: &str) -> bool {
        booleen(self.param(nom))
    }

    fn entree(&self) -> Entree {
        let mut c: Map<String, Value> = self
            .params
            .iter()
            .map(|(k, v)| (k.clone(), v.clone().into()))
            .collect();
        for nom in ["disabled", "is_scheduled"] {
            c.insert(nom.into(), self.active(nom).into());
        }
        let actions: Vec<&str> = self
            .params
            .iter()
            .filter(|(_, v)| booleen(v))
            .filter_map(|(k, _)| k.strip_prefix("action."))
            .filter(|a| !a.contains('.'))
            .collect();
        c.insert("actions".into(), actions.join(",").into());
        Entree {
            nom: self.nom.clone(),
            proprietaire: self.proprietaire.clone(),
            app: self.app.clone(),
            contenu: Some(c.into()),
        }
    }
}

/// Un nom qui devient un nom de fichier ou de repertoire.
fn nom_de_fichier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Un repertoire de configuration : proprietaire, application, chemin.
struct Couche {
    proprietaire: String,
    app: String,
    dir: PathBuf,
}

fn sous_dossiers(dir: &Path) -> Vec<String> {
    let mut noms: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| dir.join(n).is_dir())
        .collect();
    noms.sort();
    noms
}

pub struct Objets {
    etc: PathBuf,
    ecriture: Mutex<()>,
}

impl Objets {
    pub fn new(etc: PathBuf) -> Objets {
        Objets {
            etc,
            ecriture: Mutex::default(),
        }
    }

    pub fn etc(&self) -> &Path {
        &self.etc
    }

    /// Repertoires d'un compte, puis ceux des applications.
    fn couches(&self, comptes: &[String], app: Option<&str>) -> Vec<Couche> {
        let garde = |a: &String| app.is_none_or(|x| x == a);
        let mut out = Vec::new();
        for compte in comptes.iter().filter(|c| nom_de_fichier(c)) {
            let base = self.etc.join("users").join(compte);
            for a in sous_dossiers(&base).into_iter().filter(garde) {
                out.push(Couche {
                    proprietaire: compte.clone(),
                    dir: base.join(&a).join("local"),
                    app: a,
                });
            }
        }
        let base = self.etc.join("apps");
        for a in sous_dossiers(&base).into_iter().filter(garde) {
            for couche in ["local", "default"] {
                out.push(Couche {
                    proprietaire: PERSONNE.into(),
                    app: a.clone(),
                    dir: base.join(&a).join(couche),
                });
            }
        }
        out
    }

    /// Stanza d'un `.conf` vue par un compte : la sienne, puis celle d'une
    /// application, puis celle du systeme.
    pub fn chercher(&self, fichier: &str, compte: Option<&str>, nom: &str) -> Option<Cles> {
        let comptes: Vec<String> = compte.map(str::to_string).into_iter().collect();
        let mut couches = self.couches(&comptes, None);
        couches.extend(["local", "default"].map(|c| Couche {
            proprietaire: PERSONNE.into(),
            app: "system".into(),
            dir: self.etc.join("system").join(c),
        }));
        let l = self.lire_stanzas(fichier, couches, true);
        l.into_iter().find(|r| r.nom == nom).map(|r| r.params)
    }

    /// Chemins d'un `.conf` du systeme et des applications, le plus fort
    /// d'abord ; a rang egal, l'application `app` passe devant.
    fn systeme(&self, fichier: &str, app: &str) -> Vec<(Option<PathBuf>, PathBuf)> {
        let base = self.etc.join("apps");
        let mut apps = sous_dossiers(&base);
        apps.sort_by_key(|a| a != app);
        let systeme = |c: &str| (None, self.etc.join("system").join(c).join(fichier));
        let mut out = vec![systeme("local")];
        for couche in ["local", "default"] {
            for dir in apps.iter().map(|a| base.join(a)) {
                let f = dir.join(couche).join(fichier);
                out.push((Some(dir), f));
            }
        }
        out.push(systeme("default"));
        out.retain(|(_, f)| f.is_file());
        out
    }

    /// Stanza d'un `.conf` du systeme et des applications, completee par
    /// `[default]`, et le repertoire de l'application qui la declare.
    pub fn stanza(&self, fichier: &str, app: &str, nom: &str) -> Option<(Cles, Option<PathBuf>)> {
        let mut confs = Vec::new();
        for (dir, f) in self.systeme(fichier, app) {
            match load_conf(&f) {
                Ok(c) => confs.push((dir, c)),
                Err(e) => tracing::warn!("{} illisible : {e:#}", f.display()),
            }
        }
        let mut cles = Cles::new();
        let mut dossier = None;
        let mut trouvee = false;
        for stanza in [nom, "default"] {
            for (dir, c) in &confs {
                let Some(s) = c.stanzas.get(stanza) else {
                    continue;
                };
                if stanza == nom {
                    trouvee = true;
                    // `local` peut regler une action qu'une autre application
                    // declare : `default` en dit l'origine.
                    dossier = dir.clone().or(dossier);
                }
                for (k, v) in s {
                    cles.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        trouvee.then_some((cles, dossier))
    }

    /// Noms des stanzas d'un `.conf` du systeme et des applications.
    pub fn noms_de_stanzas(&self, fichier: &str, app: &str) -> BTreeSet<String> {
        let l = self.systeme(fichier, app).into_iter();
        let l = l.filter_map(|(_, f)| load_conf(&f).ok());
        l.flat_map(|c| c.noms().map(str::to_string).collect::<Vec<_>>())
            .collect()
    }

    fn lire_recherches(&self, couches: Vec<Couche>, cache: bool) -> Vec<Recherche> {
        self.lire_stanzas(RECHERCHES, couches, cache)
    }

    /// `cache` : l'objet d'un compte masque celui de l'application.
    fn lire_stanzas(&self, nom: &str, couches: Vec<Couche>, cache: bool) -> Vec<Recherche> {
        let renoms = if nom == RECHERCHES { RENOMS } else { &[] };
        let conf_nom = nom;
        let mut out: Vec<Recherche> = Vec::new();
        for c in couches {
            let fichier = c.dir.join(conf_nom);
            if !fichier.is_file() {
                continue;
            }
            let conf = load_conf(&fichier).unwrap_or_else(|e| {
                tracing::warn!("{} illisible : {e:#}", fichier.display());
                ConfFile::default()
            });
            for nom in conf.noms() {
                let mut params: BTreeMap<String, String> = conf
                    .cles(nom)
                    .into_iter()
                    .map(|(k, v)| {
                        let api = renoms.iter().find(|(_, conf)| *conf == k);
                        (api.map_or(k, |(a, _)| a).to_string(), v.to_string())
                    })
                    .collect();
                let deja = out.iter_mut().find(|r| {
                    r.nom == nom && r.app == c.app && (r.proprietaire == c.proprietaire || cache)
                });
                match deja {
                    // `local` l'emporte sur `default` ; l'objet d'un compte
                    // masque celui de l'application.
                    Some(r) if r.proprietaire == c.proprietaire => {
                        params.append(&mut r.params);
                        r.params = params;
                    }
                    Some(_) => {}
                    None => out.push(Recherche {
                        proprietaire: c.proprietaire.clone(),
                        app: c.app.clone(),
                        nom: nom.to_string(),
                        params,
                    }),
                }
            }
        }
        out
    }

    /// Toutes les recherches sauvegardees, pour le planificateur.
    pub fn toutes(&self) -> Vec<Recherche> {
        let comptes = sous_dossiers(&self.etc.join("users"));
        self.lire_recherches(self.couches(&comptes, None), false)
    }

    /// Couches visibles d'un appel.
    fn visibles(&self, a: &Appel) -> Result<Vec<Couche>, Response> {
        let moi = &a.id.username;
        let comptes = match a.espace.compte.as_deref() {
            Some(PERSONNE) => Vec::new(),
            Some(c) if c != moi && !a.id.can("admin_all_objects") => {
                return Err(interdit(a));
            }
            Some(c) => vec![c.to_string()],
            None => vec![moi.clone()],
        };
        Ok(self.couches(&comptes, a.espace.app.as_deref()))
    }

    /// Repertoire ou un appel ecrit ses objets.
    fn cible(&self, a: &Appel) -> Result<Couche, Response> {
        let moi = a.id.username.clone();
        let compte = a.espace.compte.clone().unwrap_or_else(|| moi.clone());
        let app = a.espace.app.clone().unwrap_or_else(|| "search".into());
        if compte != moi && !a.id.can("admin_all_objects") {
            return Err(interdit(a));
        }
        let connue = app == "search" || self.etc.join("apps").join(&app).is_dir();
        if !nom_de_fichier(&compte) || !nom_de_fichier(&app) || !connue {
            return Err(a.erreur(
                StatusCode::NOT_FOUND,
                &format!("Application does not exist: {app}"),
            ));
        }
        let dir = if compte == PERSONNE {
            self.etc.join("apps").join(&app).join("local")
        } else {
            self.etc
                .join("users")
                .join(&compte)
                .join(&app)
                .join("local")
        };
        Ok(Couche {
            proprietaire: compte,
            app,
            dir,
        })
    }
}

pub fn interdit(a: &Appel) -> Response {
    a.erreur(
        StatusCode::FORBIDDEN,
        "You do not have permission to perform this operation.",
    )
}

fn panne(a: &Appel, e: impl std::fmt::Display) -> Response {
    a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())
}

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    let mut routes = Router::new();
    for base in [CHEMIN_MACROS, "/services/admin/macros"] {
        routes = routes
            .route(base, get(lister_macros).post(creer_macro))
            .route(
                &format!("{base}/{{name}}"),
                get(lire_macro).post(modifier_macro).delete(supprimer_macro),
            );
    }
    routes
        .route("/services/data/ui/views", get(lister_vues).post(creer_vue))
        .route(
            "/services/data/ui/views/{name}",
            get(lire_vue).post(modifier_vue).delete(supprimer_vue),
        )
        .route("/services/saved/searches", get(lister).post(creer))
        .route(
            "/services/saved/searches/{name}",
            get(lire).post(modifier).delete(supprimer),
        )
        .route("/services/saved/searches/{name}/dispatch", post(lancer))
}

// ----------------------------------------------------------------- vues

fn balise_label(xml: &str) -> Option<String> {
    let debut = xml.find("<label>")? + "<label>".len();
    let fin = debut + xml[debut..].find("</label>")?;
    Some(
        xml[debut..fin]
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

fn vues(app: &AppState, a: &Appel) -> Result<Vec<Entree>, Response> {
    let mut out: Vec<Entree> = Vec::new();
    for c in app.objets.visibles(a)? {
        let dir = c.dir.join(VUES);
        let mut noms: Vec<String> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".xml").map(str::to_string))
            .collect();
        noms.sort();
        for nom in noms {
            if out.iter().any(|e| e.nom == nom && e.app == c.app) {
                continue;
            }
            let Ok(xml) = std::fs::read_to_string(dir.join(format!("{nom}.xml"))) else {
                continue;
            };
            let label = balise_label(&xml).unwrap_or_else(|| nom.clone());
            out.push(Entree {
                nom,
                proprietaire: c.proprietaire.clone(),
                app: c.app.clone(),
                contenu: Some(json!({
                    "label": label,
                    "isDashboard": true,
                    "isVisible": true,
                    "disabled": false,
                    "eai:data": xml,
                })),
            });
        }
    }
    Ok(out)
}

fn trouver_vue(app: &AppState, a: &Appel, nom: &str) -> Result<Entree, Response> {
    let mut l = vues(app, a)?.into_iter();
    l.find(|e| e.nom == nom).ok_or_else(|| a.inconnu(nom))
}

async fn lister_vues(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste("/services/data/ui/views", vues(&app, &a)?))
}

async fn lire_vue(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let e = trouver_vue(&app, &a, &nom)?;
    Ok(a.objet(StatusCode::OK, "/services/data/ui/views", e))
}

fn ecrire_vue(app: &AppState, a: &Appel, nom: &str, code: StatusCode) -> Reponse {
    let Some(xml) = a.params.get("eai:data") else {
        return Err(a.erreur(
            StatusCode::BAD_REQUEST,
            "The following required arguments are missing: eai:data.",
        ));
    };
    let dir = app.objets.cible(a)?.dir.join(VUES);
    let _verrou = app.objets.ecriture.lock().unwrap();
    let temporaire = dir.join(format!("{nom}.tmp"));
    std::fs::create_dir_all(&dir)
        .and_then(|_| std::fs::write(&temporaire, xml))
        .and_then(|_| std::fs::rename(&temporaire, dir.join(format!("{nom}.xml"))))
        .map_err(|e| panne(a, e))?;
    let e = trouver_vue(app, a, nom)?;
    Ok(a.objet(code, "/services/data/ui/views", e))
}

async fn creer_vue(State(app): App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    if !nom_de_fichier(&nom) {
        return Err(a.erreur(
            StatusCode::BAD_REQUEST,
            "The view name must contain only letters, digits, '_', '-' or '.'.",
        ));
    }
    let cible = app.objets.cible(&a)?.dir;
    if cible.join(VUES).join(format!("{nom}.xml")).exists() {
        return Err(a.erreur(
            StatusCode::CONFLICT,
            &format!(
                "Unable to create view with name '{nom}'. A view with that name already exists."
            ),
        ));
    }
    ecrire_vue(&app, &a, &nom, StatusCode::CREATED)
}

async fn modifier_vue(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    trouver_vue(&app, &a, &nom)?;
    ecrire_vue(&app, &a, &nom, StatusCode::OK)
}

async fn supprimer_vue(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let fichier = app
        .objets
        .cible(&a)?
        .dir
        .join(VUES)
        .join(format!("{nom}.xml"));
    if !nom_de_fichier(&nom) || !fichier.is_file() {
        return Err(a.inconnu(&nom));
    }
    std::fs::remove_file(fichier).map_err(|e| panne(&a, e))?;
    Ok(a.liste("/services/data/ui/views", Vec::new()))
}

// ------------------------------------------------ recherches sauvegardees

fn recherches(app: &AppState, a: &Appel) -> Result<Vec<Recherche>, Response> {
    let couches = app.objets.visibles(a)?;
    Ok(app.objets.lire_recherches(couches, true))
}

pub fn trouver(app: &AppState, a: &Appel, nom: &str) -> Result<Recherche, Response> {
    let mut l = recherches(app, a)?.into_iter();
    l.find(|r| r.nom == nom).ok_or_else(|| a.inconnu(nom))
}

async fn lister(State(app): App, a: Appel) -> Reponse {
    let l = recherches(&app, &a)?;
    let entrees = l.iter().map(Recherche::entree).collect();
    Ok(a.liste("/services/saved/searches", entrees))
}

async fn lire(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let r = trouver(&app, &a, &nom)?;
    Ok(a.objet(StatusCode::OK, "/services/saved/searches", r.entree()))
}

/// Vrai si le texte contient une variable `$nom$`, que `savedsearch` remplit.
fn a_variables(texte: &str) -> bool {
    let nom = |s: &&str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    let l: Vec<&str> = texte.split('$').collect();
    l.len() > 2 && l[1..l.len() - 1].iter().any(nom)
}

/// Refuse ce qui ne pourrait jamais s'executer.
fn valider(app: &Arc<AppState>, a: &Appel, r: &Recherche) -> Result<(), Response> {
    let refus = |texte: String| a.erreur(StatusCode::BAD_REQUEST, &texte);
    if r.param("search").is_empty() {
        return Err(refus(
            "The following required arguments are missing: search.".into(),
        ));
    }
    let grappe = Grappe::du_serveur(app, Some(a.id.clone()));
    // Une recherche a variables `$x$` ne se lit qu'une fois remplie.
    if !a_variables(r.param("search")) {
        moteur::verifier(&grappe, &moteur::completer(r.param("search")))
            .map_err(|e| refus(e.to_string()))?;
    }
    if r.active("is_scheduled") {
        a.exiger(app, "schedule_search")?;
        parse_cron(r.param("cron_schedule")).map_err(|e| {
            refus(format!(
                "Invalid cron_schedule=\"{}\": {e}",
                r.param("cron_schedule")
            ))
        })?;
    }
    crate::alertes::valider(app, r).map_err(refus)?;
    if r.param("alert_type") == "custom" {
        let suite = r.param("alert_condition").trim_start_matches('|');
        moteur::verifier(&grappe, &format!("| loadjob 1 | {suite}"))
            .map_err(|e| refus(format!("alert_condition: {e}")))?;
    }
    Ok(())
}

/// Reporte les parametres recus, puis ecrit la recherche dans son `.conf`.
fn ecrire(app: &Arc<AppState>, a: &Appel, mut r: Recherche, code: StatusCode) -> Reponse {
    for (k, v) in &a.params {
        if matches!(k.as_str(), "name" | "output_mode") {
            continue;
        }
        if k == "actions" {
            r.params
                .retain(|k, _| !k.strip_prefix("action.").is_some_and(|x| !x.contains('.')));
            for action in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                r.params.insert(format!("action.{action}"), "1".into());
            }
            continue;
        }
        if k.is_empty() || k.contains(['=', '\n', '\r', '[', '#']) {
            return Err(a.erreur(
                StatusCode::BAD_REQUEST,
                &format!("Argument \"{k}\" is not supported by this handler."),
            ));
        }
        r.params.insert(k.clone(), v.clone());
    }
    valider(app, a, &r)?;
    let cible = app.objets.cible(a)?;
    let cles: BTreeMap<String, String> = r
        .params
        .iter()
        .map(|(k, v)| {
            let conf = RENOMS.iter().find(|(api, _)| api == k);
            (conf.map_or(k.as_str(), |(_, c)| c).to_string(), v.clone())
        })
        .collect();
    {
        let _verrou = app.objets.ecriture.lock().unwrap();
        ecrire_stanza(&cible.dir.join(RECHERCHES), &r.nom, Some(&cles)).map_err(|e| panne(a, e))?;
    }
    r.proprietaire = cible.proprietaire;
    r.app = cible.app;
    app.alertes.oublier(&r.proprietaire, &r.app, &r.nom);
    Ok(a.objet(code, "/services/saved/searches", r.entree()))
}

async fn creer(State(app): App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    if nom.is_empty()
        || nom.len() > 200
        || nom.contains(['\n', '\r', '[', ']', '\\'])
        || nom == "default"
    {
        return Err(a.erreur(StatusCode::BAD_REQUEST, "Invalid saved search name."));
    }
    let cible = app.objets.cible(&a)?;
    let existe = recherches(&app, &a)?
        .iter()
        .any(|r| r.nom == nom && r.app == cible.app && r.proprietaire == cible.proprietaire);
    if existe {
        return Err(a.erreur(
            StatusCode::CONFLICT,
            &format!("Unable to create saved search with name '{nom}'. A saved search with that name already exists."),
        ));
    }
    let r = Recherche {
        proprietaire: cible.proprietaire,
        app: cible.app,
        nom,
        params: BTreeMap::new(),
    };
    ecrire(&app, &a, r, StatusCode::CREATED)
}

async fn modifier(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let r = trouver(&app, &a, &nom)?;
    ecrire(&app, &a, r, StatusCode::OK)
}

async fn supprimer(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    retirer(&app, &a, RECHERCHES, &nom)?;
    let c = app.objets.cible(&a)?;
    app.alertes.oublier(&c.proprietaire, &c.app, &nom);
    Ok(a.liste("/services/saved/searches", Vec::new()))
}

/// Retire une stanza du `.conf` ou l'appel ecrit.
fn retirer(app: &AppState, a: &Appel, fichier: &str, nom: &str) -> Result<(), Response> {
    let fichier = app.objets.cible(a)?.dir.join(fichier);
    let conf = load_conf(&fichier).unwrap_or_default();
    if !conf.stanzas.contains_key(nom) || nom == "default" {
        return Err(a.inconnu(nom));
    }
    let _verrou = app.objets.ecriture.lock().unwrap();
    ecrire_stanza(&fichier, nom, None).map_err(|e| panne(a, e))
}

// --------------------------------------------------------------- macros

const CHEMIN_MACROS: &str = "/services/data/macros";

/// Cles de `macros.conf`.
const CLES_MACRO: &[&str] = &[
    "args",
    "definition",
    "description",
    "disabled",
    "errormsg",
    "iseval",
    "validation",
];

fn macros(app: &AppState, a: &Appel) -> Result<Vec<Recherche>, Response> {
    let couches = app.objets.visibles(a)?;
    Ok(app.objets.lire_stanzas(MACROS, couches, true))
}

fn entree_macro(m: &Recherche) -> Entree {
    let mut c: Map<String, Value> = Map::new();
    for (k, v) in &m.params {
        c.insert(k.clone(), v.clone().into());
    }
    c.insert("disabled".into(), m.active("disabled").into());
    c.insert("eai:appName".into(), m.app.clone().into());
    c.insert("eai:userName".into(), m.proprietaire.clone().into());
    Entree {
        nom: m.nom.clone(),
        proprietaire: m.proprietaire.clone(),
        app: m.app.clone(),
        contenu: Some(c.into()),
    }
}

async fn lister_macros(State(app): App, a: Appel) -> Reponse {
    let l = macros(&app, &a)?;
    Ok(a.liste(CHEMIN_MACROS, l.iter().map(entree_macro).collect()))
}

fn trouver_macro(app: &AppState, a: &Appel, nom: &str) -> Result<Recherche, Response> {
    let mut l = macros(app, a)?.into_iter();
    l.find(|m| m.nom == nom).ok_or_else(|| a.inconnu(nom))
}

async fn lire_macro(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let m = trouver_macro(&app, &a, &nom)?;
    Ok(a.objet(StatusCode::OK, CHEMIN_MACROS, entree_macro(&m)))
}

fn ecrire_macro(app: &AppState, a: &Appel, mut m: Recherche, code: StatusCode) -> Reponse {
    let refus = |t: String| a.erreur(StatusCode::BAD_REQUEST, &t);
    for (k, v) in &a.params {
        if matches!(k.as_str(), "name" | "output_mode") {
            continue;
        }
        if !CLES_MACRO.contains(&k.as_str()) {
            return Err(refus(format!(
                "Argument \"{k}\" is not supported by this handler."
            )));
        }
        m.params.insert(k.clone(), v.clone());
    }
    if !m.params.contains_key("definition") {
        return Err(refus(
            "The following required arguments are missing: definition.".into(),
        ));
    }
    // `nom(2)` : deux arguments.
    let attendus = m
        .nom
        .split_once('(')
        .and_then(|(_, n)| n.strip_suffix(')')?.parse::<usize>().ok())
        .unwrap_or(0);
    let recus = m.param("args").split(',').filter(|x| !x.trim().is_empty());
    let recus = recus.count();
    if recus != attendus {
        return Err(refus(format!(
            "Number of arguments provided ({recus}) does not match with the number implied by the macro name ({attendus})"
        )));
    }
    let cible = app.objets.cible(a)?;
    {
        let _verrou = app.objets.ecriture.lock().unwrap();
        ecrire_stanza(&cible.dir.join(MACROS), &m.nom, Some(&m.params)).map_err(|e| panne(a, e))?;
    }
    m.proprietaire = cible.proprietaire;
    m.app = cible.app;
    Ok(a.objet(code, CHEMIN_MACROS, entree_macro(&m)))
}

/// `nom` ou `nom(2)`.
fn nom_de_macro(nom: &str) -> bool {
    let (base, arite) = match nom.split_once('(') {
        Some((b, n)) => (b, n.strip_suffix(')')),
        None => (nom, Some("0")),
    };
    !base.is_empty()
        && base.len() <= 200
        && base != "default"
        && base
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
        && arite.is_some_and(|n| n.parse::<u8>().is_ok())
}

async fn creer_macro(State(app): App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    if !nom_de_macro(&nom) {
        return Err(a.erreur(StatusCode::BAD_REQUEST, "Invalid macro name."));
    }
    let cible = app.objets.cible(&a)?;
    let existe = macros(&app, &a)?
        .iter()
        .any(|m| m.nom == nom && m.app == cible.app && m.proprietaire == cible.proprietaire);
    if existe {
        return Err(a.erreur(
            StatusCode::CONFLICT,
            &format!(
                "Unable to create macro with name '{nom}'. A macro with that name already exists."
            ),
        ));
    }
    let m = Recherche {
        proprietaire: cible.proprietaire,
        app: cible.app,
        nom,
        params: BTreeMap::new(),
    };
    ecrire_macro(&app, &a, m, StatusCode::CREATED)
}

async fn modifier_macro(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let m = trouver_macro(&app, &a, &nom)?;
    ecrire_macro(&app, &a, m, StatusCode::OK)
}

async fn supprimer_macro(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    retirer(&app, &a, MACROS, &nom)?;
    Ok(a.liste(CHEMIN_MACROS, Vec::new()))
}

/// Lance la recherche, sans ses actions, et rend le sid.
async fn lancer(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "search")?;
    let r = trouver(&app, &a, &nom)?;
    let sid = crate::recherche::lancer(
        &app,
        &a.id,
        HashMap::from([
            ("search".to_string(), moteur::completer(r.param("search"))),
            (
                "earliest_time".to_string(),
                r.param("dispatch.earliest_time").to_string(),
            ),
            (
                "latest_time".to_string(),
                r.param("dispatch.latest_time").to_string(),
            ),
        ]),
    )
    .0;
    if crate::rest::mode(&a.params) == "json" {
        return Ok((StatusCode::CREATED, Json(json!({ "sid": sid }))).into_response());
    }
    Ok(crate::recherche::sid_xml(&sid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_objet_prive_masque_celui_de_l_application() {
        let etc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-objets/etc");
        let _ = std::fs::remove_dir_all(&etc);
        let ecrire = |chemin: &str, texte: &str| {
            let f = etc.join(chemin).join(RECHERCHES);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, texte).unwrap();
        };
        ecrire(
            "apps/web/default",
            "[a]\nsearch = x\nenableSched = 1\n[b]\nsearch = y\n",
        );
        ecrire("apps/web/local", "[a]\nsearch = z\n");
        ecrire("users/bob/web/local", "[b]\nsearch = prive\n");
        let o = Objets::new(etc);
        let l = o.lire_recherches(o.couches(&["bob".into()], None), true);
        assert_eq!(l.len(), 2);
        let de = |nom: &str| l.iter().find(|r| r.nom == nom).unwrap();
        assert_eq!(
            (de("a").param("search"), de("a").active("is_scheduled")),
            ("z", true)
        );
        assert_eq!(
            (de("b").param("search"), de("b").proprietaire.as_str()),
            ("prive", "bob")
        );
        // Le planificateur voit les deux « b ».
        assert_eq!(o.toutes().len(), 3);
    }

    #[test]
    fn un_nom_ne_sort_pas_de_son_repertoire() {
        for n in ["", "..", "../x", "a/b", "a\\b", ".cache"] {
            assert!(!nom_de_fichier(n), "{n}");
        }
        assert!(nom_de_fichier("urbex_front-1"));
    }
}

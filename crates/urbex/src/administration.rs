//! Administration par l'API : roles de `authorize.conf`, limites des index et
//! place sur les disques. Un changement vaut tout de suite, sans redemarrage.

use crate::api::{entree_index, un, AppState, INDEX};
use crate::objets::{nom_de_fichier, panne};
use crate::rest::{Appel, Entree, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use urbex_core::audit::AuditEvent;
use urbex_core::auth::{Comptes, Droits};
use urbex_core::config::{dossier_d_archive, ecrire_stanza, load_conf, ConfFile, ConfTree};
use urbex_core::langage::verifier_filtre;

type App = State<Arc<AppState>>;
type Cles = BTreeMap<String, String>;

const ROLES: &str = "/services/authorization/roles";

/// Capacites qu'urbex controle.
const CAPACITES: &[&str] = &[
    "admin_all_objects",
    "change_authentication",
    "edit_deployment_server",
    "edit_monitor",
    "edit_roles",
    "edit_scripted",
    "edit_search_server",
    "edit_splunktcp",
    "edit_splunktcp_ssl",
    "edit_splunktcp_token",
    "edit_tcp",
    "edit_token_http",
    "edit_udp",
    "edit_user",
    "indexes_edit",
    "install_apps",
    "list_deployment_server",
    "list_indexer_cluster",
    "list_inputs",
    "list_introspection",
    "list_token_http",
    "output_file",
    "restart_splunkd",
    "run_collect",
    "schedule_search",
    "search",
    "upload_lookup_files",
];

/// Parametres d'un role, et cles de `authorize.conf`. Les trois derniers sont
/// des motifs d'index.
const LISTES: [(&str, &str); 4] = [
    ("imported_roles", "importRoles"),
    ("srchIndexesAllowed", "srchIndexesAllowed"),
    ("srchIndexesDisallowed", "srchIndexesDisallowed"),
    ("srchIndexesDefault", "srchIndexesDefault"),
];

/// Limites d'un index que l'API change.
pub const LIMITES: [&str; 2] = ["frozenTimePeriodInSecs", "maxTotalDataSizeMB"];

/// Tailles de `homePath` et de `coldPath` ; 0 : sans limite.
const TAILLES: [&str; 2] = ["homePath.maxDataSizeMB", "coldPath.maxDataSizeMB"];

/// Dossier ou vont les buckets geles ; vide, ils sont supprimes.
const ARCHIVE: &str = "coldToFrozenDir";

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(ROLES, get(roles).post(creer_role))
        .route(
            &format!("{ROLES}/{{nom}}"),
            get(role).post(modifier_role).delete(supprimer_role),
        )
        .route("/services/authorization/capabilities", get(capacites))
        .route("/services/server/status/partitions-space", get(disques))
        .route(SCRIPTS, get(scripts).post(autoriser))
        .route(
            &format!("{SCRIPTS}/{{nom}}"),
            get(script).post(autoriser_un).delete(retirer),
        )
}

// ---------------------------------------------------------------- roles

fn entrees_roles(app: &AppState) -> Vec<Entree> {
    let filtre = |d: &Droits| {
        let l: Vec<&str> = d.filtres.iter().map(|(_, f)| f.as_str()).collect();
        l.join(" OR ")
    };
    let c = app.comptes.read().unwrap();
    c.roles
        .values()
        .map(|r| {
            Entree::systeme(
                r.nom.clone(),
                json!({
                    "capabilities": r.propres.capacites,
                    "srchFilter": filtre(&r.propres),
                    "srchIndexesAllowed": r.propres.index_permis,
                    "srchIndexesDisallowed": r.propres.index_interdits,
                    "srchIndexesDefault": r.propres.index_defaut,
                    "imported_roles": r.herites,
                    "imported_capabilities": r.importes.capacites,
                    "imported_srchFilter": filtre(&r.importes),
                    "imported_srchIndexesAllowed": r.importes.index_permis,
                    "imported_srchIndexesDisallowed": r.importes.index_interdits,
                    "imported_srchIndexesDefault": r.importes.index_defaut,
                }),
            )
        })
        .collect()
}

async fn roles(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(ROLES, entrees_roles(&app)))
}

async fn role(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(&a, ROLES, entrees_roles(&app), &nom)
}

/// Les capacites connues, et celles que des roles portent deja.
fn capacites_connues(c: &Comptes) -> BTreeSet<String> {
    let portees = c.roles.values().flat_map(|r| r.propres.capacites.iter());
    let connues = CAPACITES.iter().map(|c| c.to_string());
    portees.cloned().chain(connues).collect()
}

async fn capacites(State(app): App, a: Appel) -> Reponse {
    let l = capacites_connues(&app.comptes.read().unwrap());
    let e = Entree::systeme("capabilities", json!({ "capabilities": l }));
    Ok(a.objet(StatusCode::OK, "/services/authorization/capabilities", e))
}

/// Vrai si un compte peut encore gerer les autres : sans lui, personne ne
/// pourrait revenir en arriere par l'API. Un compte d'annuaire ne suffit pas :
/// l'annuaire peut disparaitre.
pub fn reste_gouvernable(c: &Comptes) -> bool {
    c.comptes.values().any(|x| c.identite(x).can("edit_user"))
}

pub const SANS_ADMINISTRATEUR: &str =
    "This change would leave no account able to manage users (capability edit_user).";

fn fichier_des_roles(app: &AppState) -> PathBuf {
    app.objets.etc().join("system/local/authorize.conf")
}

/// Stanza d'un fichier, vide s'il manque.
fn stanza(fichier: &Path, nom: &str) -> anyhow::Result<Cles> {
    if !fichier.is_file() {
        return Ok(Cles::new());
    }
    Ok(load_conf(fichier)?.stanzas.remove(nom).unwrap_or_default())
}

fn liste(v: &str) -> BTreeSet<String> {
    let l = v.split([';', ',']).map(|x| x.trim().to_string());
    l.filter(|x| !x.is_empty()).collect()
}

/// Cles que demandent les parametres recus.
fn cles_du_role(a: &Appel, c: &Comptes, nom: &str) -> Result<Cles, String> {
    let mut cles = Cles::new();
    for (k, v) in &a.params {
        if v.contains(['\n', '\r']) {
            return Err("Line breaks are not allowed.".into());
        }
        if let Some((_, cle)) = LISTES.iter().find(|(p, _)| p == k) {
            let l = liste(v);
            if k == "imported_roles" {
                if let Some(r) = l.iter().find(|r| !c.roles.contains_key(*r)) {
                    return Err(format!("Role={r} does not exist."));
                }
                let tourne = |r: &String| c.roles[r].lignee.contains(nom);
                if let Some(r) = l.iter().find(|r| *r == nom || tourne(r)) {
                    return Err(format!("The role '{nom}' cannot inherit from '{r}'."));
                }
            }
            let l: Vec<String> = l.into_iter().collect();
            cles.insert(cle.to_string(), l.join(";"));
            continue;
        }
        match k.as_str() {
            "name" | "output_mode" => {}
            "capabilities" => {
                let voulues = liste(v);
                let connues = capacites_connues(c);
                if let Some(x) = voulues.iter().find(|x| !connues.contains(*x)) {
                    return Err(format!("The capability '{x}' does not exist."));
                }
                let vide = BTreeSet::new();
                let avant = c.roles.get(nom).map_or(&vide, |r| &r.propres.capacites);
                // Une capacite retiree peut venir d'un autre fichier : la dire.
                for x in avant.difference(&voulues) {
                    cles.insert(x.clone(), "disabled".into());
                }
                for x in voulues.difference(avant) {
                    cles.insert(x.clone(), "enabled".into());
                }
            }
            "srchFilter" => {
                let v = v.trim();
                if !matches!(v, "" | "*") {
                    verifier_filtre(v).map_err(|e| format!("Invalid srchFilter: {e}"))?;
                }
                cles.insert("srchFilter".into(), v.into());
            }
            _ => {
                return Err(format!(
                    "Argument \"{k}\" is not supported by this handler."
                ))
            }
        }
    }
    Ok(cles)
}

/// Note un role et l'applique aux sessions ouvertes. `cles` absentes : le
/// role est supprime.
fn appliquer(app: &AppState, a: &Appel, nom: &str, cles: Option<Cles>) -> Result<(), Response> {
    let f = fichier_des_roles(app);
    let s = format!("role_{nom}");
    let cles = match cles {
        None => None,
        Some(neuves) => {
            let mut l = stanza(&f, &s).map_err(|e| panne(a, format!("{e:#}")))?;
            l.extend(neuves);
            Some(l)
        }
    };
    let arbre = ConfTree::load_etc(app.objets.etc()).map_err(|e| panne(a, format!("{e:#}")))?;
    let mut conf: ConfFile = arbre.merged("authorize.conf");
    match &cles {
        Some(l) => conf.stanzas.entry(s.clone()).or_default().extend(l.clone()),
        None => drop(conf.stanzas.remove(&s)),
    }
    let lus = Comptes::lire("", &conf).map_err(|e| panne(a, format!("{e:#}")))?;
    let mut comptes = app.comptes.write().unwrap();
    let suivants = comptes.avec_roles(lus.roles);
    if !reste_gouvernable(&suivants) {
        return Err(a.erreur(StatusCode::BAD_REQUEST, SANS_ADMINISTRATEUR));
    }
    ecrire_stanza(&f, &s, cles.as_ref()).map_err(|e| panne(a, format!("{e:#}")))?;
    *comptes = suivants;
    Ok(())
}

pub fn auditer(app: &AppState, a: &Appel, action: &str, nom: &str) {
    app.audit(AuditEvent::new(&a.id.username, action, "succeeded").avec("object", nom));
}

async fn creer_role(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "edit_roles")?;
    let nom = a.param("name").to_string();
    let refus = |t: &str| a.erreur(StatusCode::BAD_REQUEST, t);
    if !nom_de_fichier(&nom) || nom.to_lowercase() != nom {
        return Err(refus(
            "Invalid role name: use lower case letters, digits, '_', '-' and '.' only.",
        ));
    }
    let _verrou = app.objets.ecriture.lock().unwrap();
    let cles = {
        let c = app.comptes.read().unwrap();
        if c.roles.contains_key(&nom) {
            let t = format!("Role with name={nom} already exists");
            return Err(a.erreur(StatusCode::CONFLICT, &t));
        }
        cles_du_role(&a, &c, &nom).map_err(|t| refus(&t))?
    };
    appliquer(&app, &a, &nom, Some(cles))?;
    auditer(&app, &a, "create_role", &nom);
    let e = entrees_roles(&app).into_iter().find(|e| e.nom == nom);
    let e = e.ok_or_else(|| a.inconnu(&nom))?;
    Ok(a.objet(StatusCode::CREATED, ROLES, e))
}

async fn modifier_role(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "edit_roles")?;
    let _verrou = app.objets.ecriture.lock().unwrap();
    let cles = {
        let c = app.comptes.read().unwrap();
        if !c.roles.contains_key(&nom) {
            return Err(a.inconnu(&nom));
        }
        cles_du_role(&a, &c, &nom).map_err(|t| a.erreur(StatusCode::BAD_REQUEST, &t))?
    };
    appliquer(&app, &a, &nom, Some(cles))?;
    auditer(&app, &a, "edit_role", &nom);
    un(&a, ROLES, entrees_roles(&app), &nom)
}

async fn supprimer_role(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "edit_roles")?;
    let refus = |t: String| a.erreur(StatusCode::BAD_REQUEST, &t);
    let _verrou = app.objets.ecriture.lock().unwrap();
    {
        let c = app.comptes.read().unwrap();
        if !c.roles.contains_key(&nom) {
            return Err(a.inconnu(&nom));
        }
        if let Some(x) = c.tous().find(|x| x.roles.contains(&nom)) {
            return Err(refus(format!(
                "The role '{nom}' is used by the user '{}'.",
                x.nom
            )));
        }
        if let Some(r) = c.roles.values().find(|r| r.herites.contains(&nom)) {
            return Err(refus(format!(
                "The role '{nom}' is inherited by the role '{}'.",
                r.nom
            )));
        }
    }
    // Un role que declare un autre fichier reviendrait au demarrage.
    let mut arbre =
        ConfTree::load_etc(app.objets.etc()).map_err(|e| panne(&a, format!("{e:#}")))?;
    arbre.oublier(Path::new("system/local/authorize.conf"));
    let ailleurs = arbre.merged("authorize.conf");
    if ailleurs.stanzas.contains_key(&format!("role_{nom}")) {
        return Err(refus(format!(
            "The role '{nom}' comes with urbex or an app: it cannot be deleted."
        )));
    }
    appliquer(&app, &a, &nom, None)?;
    auditer(&app, &a, "delete_role", &nom);
    Ok(a.liste(ROLES, Vec::new()))
}

// ---------------------------------------------------------------- index

/// Limites et archive recues, verifiees. Le dossier d'archive est cree.
pub fn limites(app: &AppState, a: &Appel, nom: &str) -> Result<Cles, Response> {
    let mut cles = Cles::new();
    for (k, min) in LIMITES
        .map(|k| (k, 1))
        .into_iter()
        .chain(TAILLES.map(|k| (k, 0)))
    {
        let v = a.param(k);
        if v.is_empty() {
            continue;
        }
        // Au-dela, un calcul en octets ou en millisecondes deborderait.
        if !v
            .parse::<u64>()
            .is_ok_and(|n| (min..=u32::MAX.into()).contains(&n))
        {
            let t = format!("Invalid value for '{k}': use a whole number, {min} or more.");
            return Err(a.erreur(StatusCode::BAD_REQUEST, &t));
        }
        cles.insert(k.into(), v.into());
    }
    if a.params.contains_key(ARCHIVE) {
        // Vide, la cle s'ecrit quand meme : elle couvre celle d'un autre fichier.
        let v = a.param(ARCHIVE);
        if !v.is_empty() {
            preparer_archive(app, nom, v).map_err(|e| {
                let t = format!("Invalid value for '{ARCHIVE}': {e}.");
                a.erreur(StatusCode::BAD_REQUEST, &t)
            })?;
        }
        cles.insert(ARCHIVE.into(), v.into());
    }
    Ok(cles)
}

fn archive(app: &AppState, nom: &str, v: &str) -> Result<PathBuf, String> {
    let etc = app.objets.etc();
    let home = etc.parent().unwrap_or(Path::new("."));
    dossier_d_archive(v, nom, home, app.store.racine())
}

/// Cree le dossier d'archive : une faute se voit maintenant, pas au premier gel.
fn preparer_archive(app: &AppState, nom: &str, v: &str) -> Result<(), String> {
    let dir = archive(app, nom, v)?;
    // Windows ne distingue pas les majuscules.
    let bas = |p: &Path| {
        let p = std::path::absolute(p).unwrap_or_else(|_| p.into());
        PathBuf::from(p.to_string_lossy().to_lowercase())
    };
    if bas(&dir).starts_with(bas(app.objets.etc())) {
        return Err("this folder holds the configuration".into());
    }
    let mut noms = app.store.index_names();
    noms.push(nom.into());
    for n in noms {
        let c = app.store.config_for(&n);
        for p in [&c.home_path, &c.cold_path, &c.thawed_path] {
            if bas(&dir).starts_with(bas(p)) {
                return Err("this folder belongs to an index".into());
            }
        }
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))
}

/// Applique des limites deja verifiees a l'index en marche.
pub fn regler(app: &AppState, nom: &str, cles: &Cles) {
    let n = |k: &str| cles.get(k).and_then(|v| v.parse::<u64>().ok());
    app.store.regler(nom, |c| {
        if let Some(s) = n(LIMITES[0]) {
            c.frozen_secs = s as i64;
        }
        if let Some(mo) = n(LIMITES[1]) {
            c.max_total_bytes = mo * 1024 * 1024;
        }
        if let Some(mo) = n(TAILLES[0]) {
            c.max_home_bytes = mo * 1024 * 1024;
        }
        if let Some(mo) = n(TAILLES[1]) {
            c.max_cold_bytes = mo * 1024 * 1024;
        }
        if let Some(v) = cles.get(ARCHIVE) {
            c.frozen_dir = archive(app, nom, v).ok().filter(|_| !v.is_empty());
        }
    });
}

pub async fn modifier_index(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, "indexes_edit")?;
    if !app.store.index_names().contains(&nom) || !a.id.droits.lit(&nom) {
        return Err(a.inconnu(&nom));
    }
    let connu = |k: &str| {
        LIMITES.contains(&k)
            || TAILLES.contains(&k)
            || matches!(k, ARCHIVE | "name" | "output_mode")
    };
    if let Some(k) = a.params.keys().find(|k| !connu(k)) {
        let t = format!("Argument \"{k}\" is not supported by this handler.");
        return Err(a.erreur(StatusCode::BAD_REQUEST, &t));
    }
    let cles = limites(&app, &a, &nom)?;
    if !cles.is_empty() {
        let _verrou = app.objets.ecriture.lock().unwrap();
        let echec = |e: anyhow::Error| panne(&a, format!("{e:#}"));
        let arbre = ConfTree::load_etc(app.objets.etc()).map_err(echec)?;
        let dossier = arbre
            .application("indexes.conf", &nom)
            .unwrap_or_else(|| PathBuf::from("apps/search"));
        let f = app.objets.etc().join(dossier).join("local/indexes.conf");
        let mut l = stanza(&f, &nom).map_err(echec)?;
        l.extend(cles.clone());
        ecrire_stanza(&f, &nom, Some(&l)).map_err(echec)?;
        regler(&app, &nom, &cles);
        app.audit(AuditEvent::new(&a.id.username, "indexes_edit", "granted").avec("object", &nom));
    }
    Ok(a.objet(StatusCode::OK, INDEX, entree_index(&app, &a, &nom)))
}

// --------------------------------------------------------------- scripts

/// Applications dont les tableaux executent leur JavaScript : une stanza
/// `[urbex:<application>]` du `app.conf` de `system/local`. Une application ne
/// peut pas s'autoriser elle-meme dans le sien.
const SCRIPTS: &str = "/services/configs/conf-app";
const AUTORISE: &str = "dashboard_scripts";

fn autorisations(app: &AppState, a: &Appel) -> Result<Vec<Entree>, Response> {
    let f = app.objets.etc().join("system/local/app.conf");
    if !f.is_file() {
        return Ok(Vec::new());
    }
    let conf = load_conf(&f).map_err(|e| panne(a, format!("{e:#}")))?;
    let l = conf
        .stanzas
        .into_iter()
        .filter(|(nom, _)| nom.starts_with("urbex:"));
    Ok(l.map(|(nom, cles)| Entree::systeme(nom, json!(cles)))
        .collect())
}

async fn scripts(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(SCRIPTS, autorisations(&app, &a)?))
}

async fn script(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(&a, SCRIPTS, autorisations(&app, &a)?, &nom)
}

fn ecrire_autorisation(
    app: &AppState,
    a: &Appel,
    nom: &str,
    cles: Option<&Cles>,
) -> Result<(), Response> {
    a.exiger(app, "admin_all_objects")?;
    let _verrou = app.objets.ecriture.lock().unwrap();
    let existe = autorisations(app, a)?.iter().any(|e| e.nom == nom);
    if cles.is_none() && !existe {
        return Err(a.inconnu(nom));
    }
    let f = app.objets.etc().join("system/local/app.conf");
    ecrire_stanza(&f, nom, cles).map_err(|e| panne(a, format!("{e:#}")))?;
    auditer(app, a, "edit_dashboard_scripts", nom);
    Ok(())
}

async fn autoriser(state: App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    autoriser_un(state, AxPath(nom), a).await
}

async fn autoriser_un(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let refus = |t: &str| Err(a.erreur(StatusCode::BAD_REQUEST, t));
    if !nom.strip_prefix("urbex:").is_some_and(nom_de_fichier) {
        return refus("Only stanzas named 'urbex:<app>' are supported here.");
    }
    let connu = |k: &str| matches!(k, "name" | "output_mode") || k == AUTORISE;
    if a.params.keys().any(|k| !connu(k)) || !matches!(a.param(AUTORISE), "0" | "1") {
        return refus("The only supported argument is 'dashboard_scripts', with the value 0 or 1.");
    }
    let cles = Cles::from([(AUTORISE.into(), a.param(AUTORISE).into())]);
    ecrire_autorisation(&app, &a, &nom, Some(&cles))?;
    un(&a, SCRIPTS, autorisations(&app, &a)?, &nom)
}

async fn retirer(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    ecrire_autorisation(&app, &a, &nom, None)?;
    Ok(a.liste(SCRIPTS, autorisations(&app, &a)?))
}

// --------------------------------------------------------------- disques

/// Place des disques qui portent les index, en Mo.
async fn disques(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, "list_introspection")?;
    let mo = |o: u64| format!("{:.3}", o as f64 / 1048576.0);
    let mut vus = BTreeSet::new();
    let mut l = Vec::new();
    for dir in app.store.emplacements() {
        let Ok(s) = fs4::statvfs(&dir) else {
            continue;
        };
        // Deux dossiers d'un meme disque ont la meme taille et la meme place.
        if !vus.insert((s.total_space(), s.free_space())) {
            continue;
        }
        l.push(Entree::systeme(
            l.len().to_string(),
            json!({
                "mount_point": dir,
                "capacity": mo(s.total_space()),
                "free": mo(s.free_space()),
                "available": mo(s.available_space()),
            }),
        ));
    }
    Ok(a.liste("/services/server/status/partitions-space", l))
}

//! Bases externes par l'API : `db_connections.conf`, `identities.conf` et
//! `db_inputs.conf`, sous les routes `configs/conf-<fichier>` de Splunk. Un
//! changement vaut tout de suite, sans redemarrage.
//!
//! L'etat d'une connexion et d'une entree est sous `db_connect/dbxproxy`,
//! le chemin de DB Connect ; la forme de la reponse est celle d'urbex.

use crate::api::AppState;
use crate::objets::{interdit, nom_de_fichier, panne, PERSONNE};
use crate::rest::{Appel, Entree, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use urbex_core::audit::AuditEvent;
use urbex_core::bases::{fuseau_de_java, Bases};
use urbex_core::config::{booleen, ecrire_stanza, load_conf, ConfFile, ConfTree};
use urbex_core::secrets;

type App = State<Arc<AppState>>;

/// Application des objets crees ici.
const APPLICATION: &str = "apps/splunk_app_db_connect";
/// Un mot de passe ne sort jamais du serveur, meme chiffre.
const MASQUE: &str = "********";

const CONNEXIONS: &str = "db_connections";
const IDENTITES: &str = "identities";
const ENTREES: &str = "db_inputs";

pub fn router() -> Router<Arc<AppState>> {
    let mut routes = Router::new();
    for g in [CONNEXIONS, IDENTITES, ENTREES] {
        let base = format!("/services/configs/conf-{g}");
        routes = routes
            .route(
                &base,
                get(move |State(app): App, a: Appel| async move { lister(&app, &a, g) }).post(
                    move |State(app): App, a: Appel| async move {
                        let nom = a.param("name").to_string();
                        ecrire(&app, &a, g, &nom, true)
                    },
                ),
            )
            .route(
                &format!("{base}/{{nom}}"),
                get(
                    move |State(app): App, AxPath(n): AxPath<String>, a: Appel| async move {
                        lire(&app, &a, g, &n)
                    },
                )
                .post(
                    move |State(app): App, AxPath(n): AxPath<String>, a: Appel| async move {
                        ecrire(&app, &a, g, &n, false)
                    },
                )
                .delete(
                    move |State(app): App, AxPath(n): AxPath<String>, a: Appel| async move {
                        supprimer(&app, &a, g, &n)
                    },
                ),
            );
    }
    let etat = "/services/db_connect/dbxproxy";
    routes
        .route(&format!("{etat}/connections/{{nom}}/status"), get(essayer))
        .route(&format!("{etat}/inputs/{{nom}}/status"), get(suivre))
}

fn chemin(genre: &str) -> String {
    format!("/services/configs/conf-{genre}")
}

fn fichier(genre: &str) -> String {
    format!("{genre}.conf")
}

fn arbre(app: &AppState, a: &Appel) -> Result<ConfTree, Response> {
    ConfTree::load_etc(app.objets.etc()).map_err(|e| panne(a, format!("{e:#}")))
}

fn entree(bases: &Bases, a: &Appel, genre: &str, arbre: &ConfTree, nom: &str) -> Entree {
    let conf = arbre.merged(&fichier(genre));
    let mut c = Map::new();
    for (k, v) in conf.cles(nom) {
        let masque = genre == IDENTITES && k == "password";
        c.insert(k.into(), if masque { MASQUE } else { v }.into());
    }
    let ferme = conf.valeur(nom, "disabled").is_some_and(booleen);
    let app = arbre.application(&fichier(genre), nom).unwrap_or_default();
    let app = app.file_name().unwrap_or_default().to_string_lossy();
    let modifiable = bases.modifiable(genre, nom, &a.id.tous_les_roles);
    c.insert("disabled".into(), ferme.into());
    c.insert("eai:appName".into(), app.clone().into());
    c.insert("eai:userName".into(), PERSONNE.into());
    c.insert(
        "eai:acl".into(),
        json!({
            "app": app,
            "owner": PERSONNE,
            "sharing": "app",
            "can_list": true,
            "can_write": modifiable,
            "modifiable": modifiable,
            "removable": modifiable,
            "perms": null,
        }),
    );
    Entree {
        nom: nom.to_string(),
        proprietaire: PERSONNE.into(),
        app: app.into_owned(),
        contenu: Some(Value::Object(c)),
    }
}

fn lister(app: &AppState, a: &Appel, genre: &str) -> Reponse {
    let arbre = arbre(app, a)?;
    let bases = app.contexte.bases();
    let roles = Some(&a.id.tous_les_roles);
    let conf = arbre.merged(&fichier(genre));
    let noms = conf.noms().filter(|n| bases.permis(genre, n, roles));
    let l = noms.map(|n| entree(&bases, a, genre, &arbre, n)).collect();
    Ok(a.liste(&chemin(genre), l))
}

/// Refuse un objet absent, ou que le compte ne peut pas lire.
fn exiger(bases: &Bases, a: &Appel, g: &str, conf: &ConfFile, nom: &str) -> Result<(), Response> {
    let connu = conf.noms().any(|n| n == nom);
    if connu && bases.permis(g, nom, Some(&a.id.tous_les_roles)) {
        return Ok(());
    }
    Err(a.inconnu(nom))
}

fn rendre(app: &AppState, a: &Appel, genre: &str, nom: &str, code: StatusCode) -> Reponse {
    let arbre = arbre(app, a)?;
    let e = entree(&app.contexte.bases(), a, genre, &arbre, nom);
    Ok(a.objet(code, &chemin(genre), e))
}

fn lire(app: &AppState, a: &Appel, genre: &str, nom: &str) -> Reponse {
    let conf = arbre(app, a)?.merged(&fichier(genre));
    exiger(&app.contexte.bases(), a, genre, &conf, nom)?;
    rendre(app, a, genre, nom, StatusCode::OK)
}

fn auditer(app: &AppState, a: &Appel, genre: &str, action: &str, nom: &str) {
    let e = AuditEvent::new(&a.id.username, &format!("{genre}_{action}"), "granted");
    app.audit(e.avec("object", nom));
}

/// Relit la configuration : recherches et entrees suivent aussitot.
fn recharger(app: &AppState, a: &Appel) -> Result<(), Response> {
    let arbre = arbre(app, a)?;
    let mut bases =
        Bases::charger(app.objets.etc(), &arbre).map_err(|e| panne(a, format!("{e:#}")))?;
    {
        let mut courantes = app.contexte.bases.write().unwrap();
        bases.autorite = courantes.autorite.take();
        bases.verifier = courantes.verifier;
        *courantes = bases;
    }
    let conf = arbre.merged(&fichier(ENTREES));
    app.releveurs.lock().unwrap().appliquer(&conf);
    Ok(())
}

/// Cree un objet, ou en change les cles recues.
fn ecrire(app: &AppState, a: &Appel, genre: &str, nom: &str, creer: bool) -> Reponse {
    let refus = |t: &str| a.erreur(StatusCode::BAD_REQUEST, t);
    let _verrou = app.objets.ecriture.lock().unwrap();
    let arbre = arbre(app, a)?;
    let bases = app.contexte.bases();
    let mut conf = arbre.merged(&fichier(genre));
    if creer {
        if !nom_de_fichier(nom) || nom == "default" {
            return Err(refus(
                "Invalid name: use letters, digits, '_', '-' and '.' only.",
            ));
        }
        if !bases.modifiable(genre, nom, &a.id.tous_les_roles) {
            return Err(interdit(a));
        }
        if conf.noms().any(|n| n == nom) {
            let t = format!("An object with name={nom} already exists");
            return Err(a.erreur(StatusCode::CONFLICT, &t));
        }
    } else {
        exiger(&bases, a, genre, &conf, nom)?;
        if !bases.modifiable(genre, nom, &a.id.tous_les_roles) {
            return Err(interdit(a));
        }
    }

    let mut cles = BTreeMap::new();
    for (k, v) in &a.params {
        if matches!(k.as_str(), "name" | "output_mode") {
            continue;
        }
        let permise = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-');
        if k.is_empty() || !k.chars().all(permise) {
            let t = format!("Argument \"{k}\" is not supported by this handler.");
            return Err(refus(&t));
        }
        let mut v = v.trim().to_string();
        if genre == IDENTITES && k == "password" {
            if v.is_empty() || v == MASQUE {
                continue;
            }
            // Jamais en clair sur le disque.
            v = secrets::secret(app.objets.etc())
                .and_then(|s| secrets::chiffrer(&s, &v))
                .map_err(|e| panne(a, format!("{e:#}")))?;
        }
        cles.insert(k.clone(), v);
    }

    let avant: BTreeMap<String, String> = stanza(&conf, nom);
    let voulue = conf.stanzas.entry(nom.to_string()).or_default();
    voulue.extend(cles.clone());
    valider(app, a, genre, &conf, nom).map_err(|t| refus(&t))?;

    let dossier = arbre
        .application(&fichier(genre), nom)
        .unwrap_or_else(|| PathBuf::from(APPLICATION));
    let local = app.objets.etc().join(dossier).join("local");
    let local = local.join(fichier(genre));
    let mut ecrites = match local.is_file() {
        true => stanza(&load_conf(&local).map_err(|e| panne(a, e))?, nom),
        false => BTreeMap::new(),
    };
    ecrites.extend(cles);
    ecrire_stanza(&local, nom, Some(&ecrites)).map_err(|e| panne(a, e))?;

    // La position d'une autre base ou d'une autre colonne ne veut rien dire.
    let depart = [
        "connection",
        "mode",
        "tail_rising_column_name",
        "tail_rising_column_number",
        "tail_rising_column_init_ckpt_value",
    ];
    let apres = stanza(&conf, nom);
    if genre == ENTREES && (creer || depart.iter().any(|k| avant.get(*k) != apres.get(*k))) {
        app.releveurs.lock().unwrap().oublier(nom);
    }
    recharger(app, a)?;
    auditer(app, a, genre, if creer { "create" } else { "edit" }, nom);
    let code = if creer {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    rendre(app, a, genre, nom, code)
}

fn stanza(conf: &ConfFile, nom: &str) -> BTreeMap<String, String> {
    let l = conf.stanzas.get(nom).into_iter().flatten();
    l.map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Refuse ce qui ne pourrait jamais marcher, et ce que le compte n'a pas le
/// droit de nommer : une entree tourne avec les droits du systeme.
fn valider(
    app: &AppState,
    a: &Appel,
    genre: &str,
    conf: &ConfFile,
    nom: &str,
) -> Result<(), String> {
    let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default().trim();
    let voulu = |cle: &str| match v(cle) {
        "" => Err(format!(
            "The following required arguments are missing: {cle}."
        )),
        v => Ok(v),
    };
    let bases = app.contexte.bases();
    let roles = Some(&a.id.tous_les_roles);
    match genre {
        IDENTITES => {
            voulu("username")?;
            voulu("password")?;
        }
        CONNEXIONS => {
            let t = voulu("connection_type")?;
            if !matches!(t, "postgres" | "generic_mssql" | "mssql" | "clickhouse") {
                return Err(format!(
                    "The connection type '{t}' is not supported: use postgres, generic_mssql or clickhouse."
                ));
            }
            voulu("host")?;
            if !v("port").is_empty() && !v("port").parse::<u16>().is_ok_and(|p| p > 0) {
                return Err(format!("Invalid port: {}", v("port")));
            }
            let tz = v("timezone");
            if !tz.is_empty() && fuseau_de_java(tz).is_none() {
                return Err(format!("Unknown time zone: {tz}"));
            }
            let i = voulu("identity")?;
            let identites = ConfTree::load_etc(app.objets.etc()).map_err(|e| e.to_string())?;
            let identites = identites.merged(&fichier(IDENTITES));
            if !identites.noms().any(|n| n == i) || !bases.permis(IDENTITES, i, roles) {
                return Err(format!(
                    "The identity '{i}' does not exist or you do not have permission to use it."
                ));
            }
        }
        _ => {
            bases
                .connexion(voulu("connection")?, roles)
                .map_err(|e| e.to_string())?;
            let index = v("index");
            let connu = app.store.index_names().iter().any(|i| i == index);
            if !matches!(index, "" | "default") && (index.starts_with('_') || !connu) {
                return Err(format!("The index '{index}' does not exist."));
            }
            let r = app.releveurs.lock().unwrap();
            r.verifier(conf, nom).map_err(|e| format!("{e:#}"))?;
        }
    }
    Ok(())
}

fn supprimer(app: &AppState, a: &Appel, genre: &str, nom: &str) -> Reponse {
    let _verrou = app.objets.ecriture.lock().unwrap();
    let arbre = arbre(app, a)?;
    let bases = app.contexte.bases();
    let conf = arbre.merged(&fichier(genre));
    exiger(&bases, a, genre, &conf, nom)?;
    if !bases.modifiable(genre, nom, &a.id.tous_les_roles) {
        return Err(interdit(a));
    }
    let conflit = |t: String| a.erreur(StatusCode::CONFLICT, &t);
    // Ce qui s'en sert cesserait de marcher.
    let usages: &[(&str, &str)] = match genre {
        IDENTITES => &[(CONNEXIONS, "identity")],
        CONNEXIONS => &[
            (ENTREES, "connection"),
            ("db_outputs", "connection"),
            ("db_lookups", "connection"),
        ],
        _ => &[],
    };
    for (g, cle) in usages {
        let c = arbre.merged(&fichier(g));
        let usage = c
            .noms()
            .find(|n| c.valeur(n, cle).map(str::trim) == Some(nom));
        if let Some(u) = usage {
            let t = format!("'{nom}' is used by [{u}] in {g}.conf.");
            return Err(conflit(t));
        }
    }
    let dossier = arbre.application(&fichier(genre), nom).unwrap_or_default();
    let dossier = app.objets.etc().join(dossier);
    let livree = dossier.join("default").join(fichier(genre));
    if livree.is_file() && load_conf(&livree).is_ok_and(|c| c.stanzas.contains_key(nom)) {
        let t = format!("'{nom}' comes with its app: disable it instead.");
        return Err(conflit(t));
    }
    let local = dossier.join("local").join(fichier(genre));
    ecrire_stanza(&local, nom, None).map_err(|e| panne(a, e))?;
    if genre == ENTREES {
        app.releveurs.lock().unwrap().oublier(nom);
    }
    recharger(app, a)?;
    auditer(app, a, genre, "delete", nom);
    Ok(a.liste(&chemin(genre), Vec::new()))
}

/// Ouvre la connexion, et y joue `SELECT 1`.
async fn essayer(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let bases = app.contexte.bases();
    let roles = a.id.tous_les_roles.clone();
    let cible = nom.clone();
    let debut = std::time::Instant::now();
    let r = tokio::task::spawn_blocking(move || {
        bases
            .ouvrir(&cible, Some(&roles), 10)?
            .lire("SELECT 1 AS n", 1)
    })
    .await
    .map_err(|e| panne(&a, e))?;
    r.map_err(|e| a.erreur(StatusCode::BAD_REQUEST, &format!("{e:#}")))?;
    let ms = debut.elapsed().as_millis() as u64;
    let e = Entree::systeme(nom, json!({ "status": "ok", "ms": ms }));
    Ok(a.objet(
        StatusCode::OK,
        "/services/db_connect/dbxproxy/connections",
        e,
    ))
}

async fn suivre(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let conf = arbre(&app, &a)?.merged(&fichier(ENTREES));
    exiger(&app.contexte.bases(), &a, ENTREES, &conf, &nom)?;
    let bilan = app.releveurs.lock().unwrap().bilan(&nom);
    let e = Entree::systeme(nom, json!(bilan));
    Ok(a.objet(StatusCode::OK, "/services/db_connect/dbxproxy/inputs", e))
}

//! Data models : lecture, ecriture et acceleration, par les routes de Splunk.
//!
//! Un modele est un fichier `data/models/<nom>.json` d'une application, et une
//! stanza de `datamodels.conf`. urbex ne connait que les modeles partages.

use crate::api::{un, AppState};
use crate::objets::{panne, PERSONNE};
use crate::rest::{Appel, Entree, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use urbex_core::audit::AuditEvent;
use urbex_core::config::{ecrire_stanza, load_conf};
use urbex_core::datamodel::{self, Modele};

const CHEMIN: &str = "/services/datamodel/model";

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(CHEMIN, get(lister).post(creer)).route(
        &format!("{CHEMIN}/{{nom}}"),
        get(lire).post(modifier).delete(supprimer),
    )
}

/// Repertoire de l'application d'un modele.
fn dossier(app: &AppState, de: &str) -> PathBuf {
    match de {
        "system" => app.objets.etc().join("system"),
        de => app.objets.dossier(de),
    }
}

fn fichier(nom: &str) -> String {
    format!("data/models/{nom}.json")
}

fn entree(app: &AppState, a: &Appel, m: &Modele) -> Entree {
    let ecrit = a.id.can("admin_all_objects");
    let base = dossier(app, &m.app);
    let present = |couche: &str| base.join(couche).join(fichier(&m.nom)).is_file();
    Entree {
        proprietaire: PERSONNE.into(),
        app: m.app.clone(),
        ..Entree::systeme(
            m.nom.clone(),
            json!({
                "description": m.json.to_string(),
                "acceleration": json!({
                    "enabled": m.acceleration,
                    "earliest_time": m.depuis,
                })
                .to_string(),
                "disabled": false,
                "eai:acl": {
                    "app": m.app,
                    "owner": PERSONNE,
                    "sharing": if m.app == "system" { "system" } else { "global" },
                    "can_list": true,
                    "can_write": ecrit,
                    "modifiable": ecrit,
                    // Celui que livre l'application reste.
                    "removable": ecrit && present("local") && !present("default"),
                    "perms": null,
                },
            }),
        )
    }
}

fn entrees(app: &AppState, a: &Appel) -> Vec<Entree> {
    let c = app.contexte.connaissances();
    c.modeles.0.values().map(|m| entree(app, a, m)).collect()
}

async fn lister(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(CHEMIN, entrees(&app, &a)))
}

async fn lire(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(&a, CHEMIN, entrees(&app, &a), &nom)
}

fn refus(a: &Appel, texte: impl AsRef<str>) -> Response {
    a.erreur(StatusCode::BAD_REQUEST, texte.as_ref())
}

/// Une demande d'ecriture, verifiee : rien n'est encore change.
struct Demande {
    /// Le texte a ecrire et le modele qu'il decrit.
    texte: Option<(String, Modele)>,
    /// Acceleration, et debut de ce qui est resume.
    acceleration: Option<(bool, String)>,
}

fn demande(a: &Appel, nom: &str) -> Result<Demande, Response> {
    let json = |cle: &str| -> Result<Option<Value>, Response> {
        if !a.params.contains_key(cle) {
            return Ok(None);
        }
        let v = serde_json::from_str::<Value>(a.param(cle)).ok();
        let v = v.filter(Value::is_object);
        let refus = || refus(a, format!("Value of argument '{cle}' must be a valid json"));
        v.map(Some).ok_or_else(refus)
    };
    let texte = match json("description")? {
        None => None,
        Some(mut v) => {
            v["modelName"] = nom.into();
            let texte = serde_json::to_string_pretty(&v).map_err(|e| panne(a, e))?;
            let m = Modele::lire(nom, &texte).and_then(|m| m.verifier().map(|_| m));
            Some((texte, m.map_err(|e| refus(a, format!("{e:#}")))?))
        }
    };
    let acceleration = json("acceleration")?.map(|v| {
        let depuis = v["earliest_time"].as_str().unwrap_or_default().trim();
        (datamodel::vrai(&v["enabled"]), depuis.to_string())
    });
    if let Some((_, depuis)) = &acceleration {
        if depuis.contains(char::is_control) {
            return Err(refus(a, "Invalid value for earliest_time."));
        }
    }
    Ok(Demande {
        texte,
        acceleration,
    })
}

/// Change des fichiers du `local` d'une application, puis relit la
/// configuration ; en cas d'echec, ils reviennent comme avant.
fn changer(
    app: &AppState,
    a: &Appel,
    de: &str,
    nom: &str,
    f: impl FnOnce(&PathBuf, &PathBuf) -> anyhow::Result<()>,
) -> Result<(), Response> {
    let casse = |e: anyhow::Error| panne(a, format!("{e:#}"));
    let _verrou = app.objets.ecriture.lock().unwrap();
    let local = dossier(app, de).join("local");
    let (modele, conf) = (local.join(fichier(nom)), local.join("datamodels.conf"));
    let garder = |f: &PathBuf| -> anyhow::Result<Option<Vec<u8>>> {
        match std::fs::read(f) {
            Ok(o) => Ok(Some(o)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    };
    let avant = [
        (&modele, garder(&modele).map_err(casse)?),
        (&conf, garder(&conf).map_err(casse)?),
    ];
    let Err(e) = f(&modele, &conf).and_then(|_| crate::apps::recharger(app)) else {
        return Ok(());
    };
    for (chemin, octets) in avant {
        let remis = match octets {
            Some(o) => std::fs::write(chemin, o),
            None if chemin.is_file() => std::fs::remove_file(chemin),
            None => Ok(()),
        };
        remis.map_err(|e| casse(e.into()))?;
    }
    crate::apps::recharger(app).map_err(casse)?;
    Err(casse(e))
}

fn ecrire(app: &AppState, a: &Appel, de: &str, nom: &str, d: &Demande) -> Result<(), Response> {
    changer(app, a, de, nom, |modele, conf| {
        if let Some((texte, _)) = &d.texte {
            std::fs::create_dir_all(modele.parent().unwrap())?;
            // Un fichier coupe ferait disparaitre le modele.
            let tmp = modele.with_extension("tmp");
            std::fs::write(&tmp, texte)?;
            std::fs::rename(&tmp, modele)?;
        }
        if let Some((active, depuis)) = &d.acceleration {
            let mut cles = match conf.is_file() {
                true => load_conf(conf)?.stanzas.remove(nom).unwrap_or_default(),
                false => Default::default(),
            };
            cles.insert("acceleration".into(), active.to_string());
            cles.insert("acceleration.earliest_time".into(), depuis.clone());
            std::fs::create_dir_all(conf.parent().unwrap())?;
            ecrire_stanza(conf, nom, Some(&cles))?;
        }
        Ok(())
    })
}

/// Reponse d'une verification sans ecriture (`provisional=true`).
fn provisoire(app: &AppState, a: &Appel, code: StatusCode, d: &Demande) -> Option<Response> {
    if !datamodel::vrai(&a.param("provisional").into()) {
        return None;
    }
    let (_, m) = d.texte.as_ref()?;
    Some(a.objet(code, CHEMIN, entree(app, a, m)))
}

async fn creer(State(app): App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    let permis = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
    if nom.is_empty() || nom.len() > 200 || nom.starts_with('.') || !nom.chars().all(permis) {
        return Err(refus(&a, "Invalid name: must contain only alphanumeric ASCII, '-', '.', and '_' characters; and must not start with '.'."));
    }
    let d = demande(&a, &nom)?;
    if d.texte.is_none() {
        return Err(refus(
            &a,
            "The following required arguments are missing: description.",
        ));
    }
    if let Some(r) = provisoire(&app, &a, StatusCode::CREATED, &d) {
        return Ok(r);
    }
    let cible = app.objets.cible(&a)?;
    if cible.proprietaire != PERSONNE {
        return Err(refus(
            &a,
            "Private data models are not supported by urbex: create it in the space 'nobody'.",
        ));
    }
    if app.contexte.connaissances().modeles.0.contains_key(&nom) {
        return Err(a.erreur(
            StatusCode::CONFLICT,
            &format!("A data model with the name '{nom}' already exists."),
        ));
    }
    ecrire(&app, &a, &cible.app, &nom, &d)?;
    noter(&app, &a, "created", &nom);
    rendre(&app, &a, StatusCode::CREATED, &nom)
}

fn noter(app: &AppState, a: &Appel, issue: &str, nom: &str) {
    app.audit(AuditEvent::new(&a.id.username, "datamodel_edit", issue).avec("object", nom));
}

fn rendre(app: &AppState, a: &Appel, code: StatusCode, nom: &str) -> Reponse {
    let c = app.contexte.connaissances();
    let m = c.modeles.0.get(nom).ok_or_else(|| a.inconnu(nom))?;
    Ok(a.objet(code, CHEMIN, entree(app, a, m)))
}

/// Application d'un modele que l'appelant peut changer.
fn modifiable(app: &AppState, a: &Appel, nom: &str) -> Result<String, Response> {
    let c = app.contexte.connaissances();
    let m = c.modeles.0.get(nom).ok_or_else(|| a.inconnu(nom))?;
    a.exiger(app, "admin_all_objects")?;
    Ok(m.app.clone())
}

async fn modifier(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let d = demande(&a, &nom)?;
    if let Some(r) = provisoire(&app, &a, StatusCode::OK, &d) {
        return Ok(r);
    }
    let de = modifiable(&app, &a, &nom)?;
    ecrire(&app, &a, &de, &nom, &d)?;
    noter(&app, &a, "edited", &nom);
    rendre(&app, &a, StatusCode::OK, &nom)
}

async fn supprimer(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let de = modifiable(&app, &a, &nom)?;
    if dossier(&app, &de)
        .join("default")
        .join(fichier(&nom))
        .is_file()
    {
        return Err(refus(
            &a,
            format!("The data model '{nom}' comes with the app '{de}' and cannot be deleted."),
        ));
    }
    changer(&app, &a, &de, &nom, |modele, conf| {
        std::fs::remove_file(modele)?;
        if conf.is_file() {
            ecrire_stanza(conf, &nom, None)?;
        }
        Ok(())
    })?;
    noter(&app, &a, "removed", &nom);
    Ok(a.liste(CHEMIN, entrees(&app, &a)))
}

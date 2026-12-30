//! Menus des applications, `data/ui/nav/*.xml`, en lecture : leurs pages, dans
//! leur ordre, et celle d'accueil. Un fichier prive ou `local` passe devant.

use crate::api::AppState;
use crate::objets::PERSONNE;
use crate::rest::{Appel, Entree, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use urbex_core::metadata::{permis, Metadata};

const DOSSIER: &str = "data/ui/nav";
const CHEMIN: &str = "/services/data/ui/nav";

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(CHEMIN, get(lister))
        .route(&format!("{CHEMIN}/{{name}}"), get(lire))
}

fn menus(app: &AppState, a: &Appel) -> Result<Vec<Entree>, Response> {
    let demandee = a.espace.app.as_deref();
    let mut vus = BTreeSet::new();
    let mut metas: BTreeMap<String, Metadata> = BTreeMap::new();
    let mut out = Vec::new();
    for c in app.objets.visibles_de(a, demandee)? {
        let mut noms: Vec<String> = std::fs::read_dir(c.dir.join(DOSSIER))
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".xml").map(str::to_string))
            .collect();
        noms.sort();
        for nom in noms {
            if vus.contains(&(c.app.clone(), nom.clone())) {
                continue;
            }
            let prive = c.proprietaire != PERSONNE;
            let meta = metas
                .entry(c.app.clone())
                .or_insert_with(|| Metadata::charger(&app.objets.dossier(&c.app)));
            let lire = meta.acces(&format!("nav/{nom}")).lire;
            let lisible =
                prive || a.id.can("admin_all_objects") || permis(&lire, &a.id.tous_les_roles);
            let fichier = c.dir.join(DOSSIER).join(format!("{nom}.xml"));
            let Some(xml) = std::fs::read_to_string(fichier).ok().filter(|_| lisible) else {
                continue;
            };
            vus.insert((c.app.clone(), nom.clone()));
            out.push(Entree {
                nom,
                proprietaire: c.proprietaire.clone(),
                app: c.app.clone(),
                contenu: Some(json!({
                    "disabled": false,
                    "eai:appName": c.app,
                    "eai:data": xml,
                    "eai:userName": a.id.username,
                    "rootNode": "nav",
                })),
            });
        }
    }
    out.sort_by(|x, y| (&x.nom, &x.app).cmp(&(&y.nom, &y.app)));
    Ok(out)
}

async fn lister(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(CHEMIN, menus(&app, &a)?))
}

async fn lire(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let mut l = menus(&app, &a)?.into_iter();
    let e = l.find(|e| e.nom == nom).ok_or_else(|| a.inconnu(&nom))?;
    Ok(a.objet(StatusCode::OK, CHEMIN, e))
}

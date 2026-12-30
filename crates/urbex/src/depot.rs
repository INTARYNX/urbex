//! `receivers/simple` : le corps de l'appel est un fichier a indexer, comme le
//! lirait une entree. Il suit les regles de `props.conf`.

use crate::api::AppState;
use crate::rest::{Appel, Entree, Reponse};
use axum::body::Body;
use axum::extract::{FromRequest, Request, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use serde_json::json;
use std::sync::{Arc, Weak};
use urbex_core::entrees::{Donnees, Sortie};
use urbex_core::ingest::EventMeta;

const ADRESSE: &str = "/services/receivers/simple";
/// Le fichier tient en memoire.
const MAX: usize = 512 << 20;

/// Le pipeline des entrees ; il s'arrete sans attendre ceux qui le designent.
pub type Depot = Weak<dyn Sortie>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(ADRESSE, post(recevoir))
}

async fn recevoir(State(app): State<Arc<AppState>>, requete: Request) -> Reponse {
    let (tete, corps) = requete.into_parts();
    let vide = Request::from_parts(tete, Body::empty());
    let a = Appel::from_request(vide, &app).await?;
    // Le droit que demande Splunk pour cette route.
    a.exiger(&app, "edit_tcp")?;
    let ou = |nom: &str, defaut: &str| match a.param(nom) {
        "" => defaut.to_string(),
        v => v.to_string(),
    };
    let meta = EventMeta {
        index: ou("index", "main"),
        host: ou("host", &app.noeud.nom),
        source: ou("source", "www"),
        sourcetype: ou("sourcetype", "web_input"),
    };
    if !app.store.index_names().contains(&meta.index) {
        let t = format!("The index '{}' does not exist.", meta.index);
        return Err(a.erreur(StatusCode::BAD_REQUEST, &t));
    }
    let octets = axum::body::to_bytes(corps, MAX).await.map_err(|_| {
        let t = format!("The data exceeds {} MB.", MAX >> 20);
        a.erreur(StatusCode::PAYLOAD_TOO_LARGE, &t)
    })?;
    if octets.iter().all(u8::is_ascii_whitespace) {
        return Err(a.erreur(StatusCode::BAD_REQUEST, "There is no data."));
    }
    let n = octets.len();
    let d = Donnees {
        texte: app.analyse.pour(&meta).decoder(&octets, true),
        meta: meta.clone(),
        ..Default::default()
    };
    drop(octets);
    let sortie = app.depot.upgrade();
    let ecrit = tokio::task::spawn_blocking(move || {
        let s = sortie.ok_or_else(|| anyhow::anyhow!("the server is stopping"))?;
        s.envoyer(&d)?;
        s.enregistrer()
    });
    match ecrit.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let t = format!("The data was not indexed: {e:#}");
            return Err(a.erreur(StatusCode::INTERNAL_SERVER_ERROR, &t));
        }
        Err(e) => {
            tracing::error!("depot : {e}");
            return Err(a.erreur(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The data was not indexed.",
            ));
        }
    }
    let contenu = json!({
        "_index": meta.index, "bytes": n, "host": meta.host,
        "source": meta.source, "sourcetype": meta.sourcetype,
    });
    Ok(a.objet(StatusCode::OK, ADRESSE, Entree::systeme("simple", contenu)))
}

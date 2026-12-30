//! Fichiers qu'une app publie : `appserver/static`, aux adresses de Splunk Web.
//!
//! Le navigateur les demande sans session, comme sur Splunk : ils ne doivent
//! rien contenir de secret.

use crate::api::AppState;
use axum::extract::{Path as AxPath, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::hash::{DefaultHasher, Hasher};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use urbex_core::config::application_active;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/static/app/{app}/{*fichier}", get(sans_langue))
        .route("/{langue}/static/app/{app}/{*fichier}", get(avec_langue))
}

async fn sans_langue(
    state: State<Arc<AppState>>,
    AxPath((app, fichier)): AxPath<(String, String)>,
    h: HeaderMap,
) -> Response {
    servir(state, app, fichier, h).await
}

async fn avec_langue(
    state: State<Arc<AppState>>,
    AxPath((_, app, fichier)): AxPath<(String, String, String)>,
    h: HeaderMap,
) -> Response {
    servir(state, app, fichier, h).await
}

async fn servir(
    State(state): State<Arc<AppState>>,
    app: String,
    fichier: String,
    h: HeaderMap,
) -> Response {
    let lu = match chemin(state.objets.etc(), &app, &fichier) {
        Some(c) => tokio::fs::read(c).await.ok(),
        None => None,
    };
    let Some(octets) = lu else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut empreinte = DefaultHasher::new();
    empreinte.write(&octets);
    let etag = format!("\"{:016x}\"", empreinte.finish());
    let deja = h.get(IF_NONE_MATCH).is_some_and(|v| v == etag.as_str());
    let entetes = [
        (CONTENT_TYPE, genre(&fichier)),
        // Un fichier corrige se voit au chargement suivant.
        (CACHE_CONTROL, "no-cache"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // Ouverte seule, une page d'app n'atteint pas la session du front.
        (CONTENT_SECURITY_POLICY, "sandbox"),
        (ETAG, &etag),
    ];
    if deja {
        return (StatusCode::NOT_MODIFIED, entetes).into_response();
    }
    (entetes, octets).into_response()
}

/// Fichier publie par une app ; rien si le chemin sort de son dossier
/// ou si l'app est coupee.
fn chemin(etc: &Path, app: &str, fichier: &str) -> Option<PathBuf> {
    let simple = |p: &str| {
        !p.is_empty()
            && !p.contains(['\\', ':'])
            && Path::new(p)
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
    };
    if !simple(app) || app.contains('/') || !simple(fichier) {
        return None;
    }
    let dossier = etc.join("apps").join(app);
    application_active(&dossier).then(|| dossier.join("appserver/static").join(fichier))
}

pub fn genre(fichier: &str) -> &'static str {
    let fin = fichier.rsplit_once('.').map_or("", |f| f.1);
    match fin.to_ascii_lowercase().as_str() {
        "css" => "text/css; charset=UTF-8",
        "js" => "application/javascript; charset=UTF-8",
        "json" => "application/json",
        "html" | "htm" => "text/html; charset=UTF-8",
        "txt" | "csv" => "text/plain; charset=UTF-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_fichier_ne_sort_pas_du_dossier_de_son_app() {
        let etc = Path::new("etc");
        assert!(chemin(etc, "web", "css/a.css").is_some());
        for (app, f) in [
            ("web", "../../local/passwords.conf"),
            ("..", "a.css"),
            ("web/..", "a.css"),
            ("web", "/etc/passwd"),
            ("web", "..\\..\\x"),
            ("web", "C:x"),
            ("web", ""),
        ] {
            assert!(chemin(etc, app, f).is_none(), "{app} {f}");
        }
    }
}

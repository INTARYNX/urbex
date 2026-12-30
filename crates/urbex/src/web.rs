//! The front, served by urbex (`web.conf`, `startwebserver`): its pages, and behind
//! them the routes of the management port.

use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use tower::ServiceExt;

mod loges {
    include!(concat!(env!("OUT_DIR"), "/loges.rs"));
}
pub use loges::{CONFIGURATION, FRONT};

/// True if the address is served by the management port.
fn de_gestion(chemin: &str) -> bool {
    let mut l = chemin.trim_start_matches('/').split('/');
    let premier = l.next().unwrap_or_default();
    matches!(premier, "services" | "servicesNS" | "saml")
        || (premier == "static" && l.next() == Some("app"))
        || (l.next() == Some("static") && l.next() == Some("app"))
}

/// A page of the front; any other address returns `index.html`, which knows how to
/// read it.
fn page(chemin: &str) -> Response {
    let nom = chemin.trim_start_matches('/');
    let trouver = |n: &str| FRONT.iter().find(|f| f.0 == n);
    let fige = nom.starts_with("assets/");
    let f = match trouver(nom) {
        None if fige => None,
        f => f.or_else(|| trouver("index.html")),
    };
    let Some((nom, octets)) = f else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let garde = match fige {
        // Their name changes with their content.
        true => "public, max-age=31536000, immutable",
        false => "no-cache",
    };
    let entetes = [
        (CONTENT_TYPE, crate::statique::genre(nom)),
        (CACHE_CONTROL, garde),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (X_FRAME_OPTIONS, "SAMEORIGIN"),
    ];
    (entetes, Body::from(*octets)).into_response()
}

pub fn router(gestion: Router) -> Router {
    Router::new().fallback(move |r: Request| async move {
        if de_gestion(r.uri().path()) {
            return gestion.oneshot(r).await.into_response();
        }
        match *r.method() {
            Method::GET | Method::HEAD => page(r.uri().path()),
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_adresses_du_front_et_de_la_gestion_se_separent() {
        for c in [
            "/services/auth/login",
            "/servicesNS/nobody/search/x",
            "/saml/acs",
            "/static/app/web/a.css",
            "/en-US/static/app/web/a.css",
        ] {
            assert!(de_gestion(c), "{c}");
        }
        for c in ["/", "/assets/a.js", "/en-US/app/web/activite", "/servicesx"] {
            assert!(!de_gestion(c), "{c}");
        }
        assert_eq!(page("/assets/absent.js").status(), StatusCode::NOT_FOUND);
    }
}

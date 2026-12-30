//! urbex without installation: `urbex portable`, or the program launched without an
//! argument. Everything fits in a folder placed next to it.
//!
//! The browser opens already logged in. Its address carries a ticket sealed with a
//! key that only exists in this folder: it is valid for one minute, once.

use crate::api::AppState;
use crate::rest::Params;
use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{Form, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use hmac::Mac;
use serde_json::json;
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use urbex_core::audit::AuditEvent;
use urbex_core::auth::{hacher, Comptes};
use urbex_core::config::ServerSettings;
use urbex_core::time::now_millis;

const TICKET_MS: i64 = 60_000;
/// Ports already chosen, kept from one restart to the next: `management web`.
const PORTS: &str = "URBEX_PORTABLE_PORTS";
const ROUTE: &str = "/services/auth/portable";

const WEB: &str = "\
# urbex portable. Ports taken by another program are replaced at startup.
[settings]
startwebserver = 1
httpport = 8000
";
const SERVEUR: &str = "\
[general]
sessionTimeout = 7d
";

fn sceau(cle: &str, ms: i64) -> String {
    let mut m = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(cle.as_bytes())
        .expect("toute longueur de cle convient");
    m.update(format!("ticket {ms}").as_bytes());
    let o = m.finalize().into_bytes();
    o.iter().map(|b| format!("{b:02x}")).collect()
}

fn ticket(cle: &str, ms: i64) -> String {
    format!("{ms}.{}", sceau(cle, ms))
}

/// The tickets of one execution.
pub struct Tickets {
    cle: String,
    servis: Mutex<HashMap<i64, i64>>,
}

impl Tickets {
    fn honorer(&self, ticket: &str, ici: i64) -> bool {
        let Some((ms, s)) = ticket.split_once('.') else {
            return false;
        };
        let Ok(ms) = ms.parse::<i64>() else {
            return false;
        };
        // Two fingerprints: comparing them teaches nothing about the expected seal.
        let attendu = sceau(&self.cle, ms);
        if hors_delai(ms, ici) || sceau(&attendu, 0) != sceau(s, 0) {
            return false;
        }
        let mut l = self.servis.lock().unwrap();
        l.retain(|ms, _| !hors_delai(*ms, ici));
        l.insert(ms, ici).is_none()
    }
}

fn hors_delai(ms: i64, ici: i64) -> bool {
    !(0..=TICKET_MS).contains(&(ici - ms))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(ROUTE, get(ouvert).post(entrer))
}

/// Tells the front how to log in.
async fn ouvert(State(app): State<Arc<AppState>>) -> Response {
    let oui = app.tickets.is_some();
    (
        [(CACHE_CONTROL, "no-store")],
        Json(json!({ "enabled": oui })),
    )
        .into_response()
}

async fn entrer(State(app): State<Arc<AppState>>, Form(corps): Form<Params>) -> Response {
    let donne = corps.get("ticket").map_or("", String::as_str);
    let valable = app
        .tickets
        .as_ref()
        .is_some_and(|t| t.honorer(donne, now_millis()));
    let compte = {
        let c = app.comptes.read().unwrap();
        let admin = |r: &[String]| r.iter().any(|r| r == "admin");
        let mut l = c.comptes.values().filter(|c| admin(&c.roles));
        l.next().map(|c| c.nom.clone())
    };
    let Some(nom) = compte.filter(|_| valable) else {
        app.audit(AuditEvent::new("portable", "login attempt", "failed"));
        let m = json!({ "messages": [{ "type": "WARN", "text": "This link has expired: open urbex again." }] });
        return (StatusCode::FORBIDDEN, Json(m)).into_response();
    };
    app.audit(AuditEvent::new(&nom, "login attempt", "succeeded"));
    let cle = app.ouvrir_session(&nom, None);
    (
        [(CACHE_CONTROL, "no-store")],
        Json(json!({ "sessionKey": cle })),
    )
        .into_response()
}

/// Writes a file, unless it already has this content.
fn poser(f: &Path, contenu: &[u8]) -> Result<()> {
    if std::fs::read(f).is_ok_and(|c| c == contenu) {
        return Ok(());
    }
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(f, contenu).with_context(|| f.display().to_string())
}

/// The configuration of a folder: that of the program, and at the first start
/// settings and an account. Its password is drawn at random and forgotten.
fn garnir(etc: &Path) -> Result<()> {
    for (nom, octets) in crate::web::CONFIGURATION {
        poser(&etc.join("system/default").join(nom), octets)?;
    }
    let local = etc.join("system/local");
    if etc.join("passwd").exists() {
        return Ok(());
    }
    for (nom, texte) in [("web.conf", WEB), ("server.conf", SERVEUR)] {
        if !local.join(nom).exists() {
            poser(&local.join(nom), texte.as_bytes())?;
        }
    }
    let graine = local.join("user-seed.conf");
    if !graine.exists() {
        let h = hacher(&crate::api::cle_aleatoire())?;
        let texte = format!("[user_info]\nUSERNAME = admin\nHASHED_PASSWORD = {h}\n");
        poser(&graine, texte.as_bytes())?;
        Comptes::amorcer(etc)?;
        std::fs::remove_file(&graine)?;
    }
    Ok(())
}

/// The first free port from that of an address.
fn libre(adresse: &str, pris: Option<u16>) -> Result<String> {
    let (hote, port) = adresse
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?)))
        .ok_or_else(|| anyhow!("invalid address in web.conf: {adresse}"))?;
    (port..=port.saturating_add(99))
        .filter(|p| Some(*p) != pris)
        // On Windows, another program may hold the port without forbidding it.
        .filter(|p| {
            let ici = std::net::SocketAddr::from(([127, 0, 0, 1], *p));
            std::net::TcpStream::connect_timeout(&ici, Duration::from_millis(200)).is_err()
        })
        .map(|p| format!("{hote}:{p}"))
        .find(|a| std::net::TcpListener::bind(a).is_ok())
        .ok_or_else(|| anyhow!("no free port from {port}"))
}

fn port(adresse: &str) -> u16 {
    let p = adresse.rsplit_once(':').and_then(|a| a.1.parse().ok());
    p.unwrap_or_default()
}

fn ouvrir_le_navigateur(adresse: &str) {
    use std::process::{Command, Stdio};
    let (programme, args): (&str, &[&str]) = if cfg!(windows) {
        ("rundll32", &["url.dll,FileProtocolHandler"])
    } else if cfg!(target_os = "macos") {
        ("open", &[])
    } else {
        ("xdg-open", &[])
    };
    let mut c = Command::new(programme);
    c.args(args).arg(adresse);
    c.stdout(Stdio::null()).stderr(Stdio::null());
    if let Err(e) = c.spawn() {
        tracing::warn!("navigateur : {programme} : {e}");
    }
}

/// A folder ready to serve.
pub struct Portable {
    pub etc: PathBuf,
    pub data: PathBuf,
    rep: PathBuf,
    cle: String,
    navigateur: bool,
    /// Tenu tant qu'urbex tourne.
    _verrou: File,
}

/// Prepares the folder. Nothing if urbex already runs there: the browser is
/// reopened.
pub fn preparer(dir: Option<PathBuf>, navigateur: bool) -> Result<Option<Portable>> {
    let rep = match dir {
        Some(d) => d,
        None => {
            let exe = std::env::current_exe()?;
            exe.parent().unwrap_or(Path::new(".")).join("urbex-data")
        }
    };
    let rep = std::path::absolute(rep)?;
    let marche = rep.join("var/run/urbex");
    std::fs::create_dir_all(&marche).with_context(|| {
        format!(
            "cannot write in {}: move urbex to a folder of yours, or use --dir",
            rep.display()
        )
    })?;
    let verrou = File::create(marche.join("lock"))?;
    let fiche = marche.join("portable.json");
    if verrou.try_lock().is_err() {
        let texte = std::fs::read_to_string(&fiche).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&texte).unwrap_or_default();
        let (Some(url), Some(cle)) = (v["url"].as_str(), v["key"].as_str()) else {
            bail!("urbex is already starting in {}", rep.display());
        };
        println!("urbex is already running: {url}");
        if navigateur {
            ouvrir_le_navigateur(&format!("{url}#ticket={}", ticket(cle, now_millis())));
        }
        return Ok(None);
    }
    let _ = std::fs::remove_file(&fiche);
    let etc = rep.join("etc");
    garnir(&etc)?;
    Ok(Some(Portable {
        data: rep.join("var/lib/splunk"),
        etc,
        rep,
        cle: crate::api::cle_aleatoire(),
        navigateur,
        _verrou: verrou,
    }))
}

impl Portable {
    pub fn tickets(&self) -> Tickets {
        Tickets {
            cle: self.cle.clone(),
            servis: Mutex::default(),
        }
    }

    /// Chooses free ports, then announces urbex as soon as it answers.
    pub fn installer(&self, s: &mut ServerSettings) -> Result<()> {
        let choisis = std::env::var(PORTS).ok();
        let relance = choisis.is_some();
        match choisis.as_deref().and_then(|p| p.split_once(' ')) {
            Some((gestion, web)) => {
                s.bind = gestion.to_string();
                s.web = Some(web.to_string());
            }
            None => {
                let web = s.web.as_deref().unwrap_or("127.0.0.1:8000");
                let web = libre(web, None)?;
                s.bind = libre(&s.bind, Some(port(&web)))?;
                s.web = Some(web);
            }
        }
        let web = s.web.clone().unwrap_or_default();
        // A single thread reads and writes the environment before and after the service.
        std::env::set_var(PORTS, format!("{} {web}", s.bind));
        let schema = if s.web_tls { "https" } else { "http" };
        let url = format!("{schema}://127.0.0.1:{}/", port(&web));
        let fiche = json!({ "url": url, "key": self.cle });
        let (cle, rep) = (self.cle.clone(), self.rep.clone());
        let navigateur = self.navigateur && !relance;
        std::thread::spawn(move || {
            let debut = Instant::now();
            let ici = std::net::SocketAddr::from(([127, 0, 0, 1], port(&web)));
            while std::net::TcpStream::connect_timeout(&ici, Duration::from_millis(300)).is_err() {
                if debut.elapsed() > Duration::from_secs(60) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if let Err(e) = poser(
                &rep.join("var/run/urbex/portable.json"),
                fiche.to_string().as_bytes(),
            ) {
                tracing::warn!("{e:#}");
            }
            if relance {
                return;
            }
            println!("\n  urbex is running at {url}");
            println!("  Data and settings: {}", rep.display());
            println!("  Close this window, or press Ctrl+C, to stop it.\n");
            if navigateur {
                ouvrir_le_navigateur(&format!("{url}#ticket={}", ticket(&cle, now_millis())));
            }
        });
        Ok(())
    }
}

/// Launched by a double-click, the window would close on the error.
pub fn montrer_l_erreur(e: &anyhow::Error) {
    use std::io::IsTerminal;
    eprintln!("\n  urbex could not start: {e:#}\n");
    if cfg!(windows) && std::io::stdin().is_terminal() {
        eprintln!("  Press Enter to close this window.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_ticket_ne_sert_qu_une_fois_et_une_minute() {
        let t = Tickets {
            cle: "k".into(),
            servis: Mutex::default(),
        };
        let bon = ticket("k", 1_000_000);
        assert!(!t.honorer(&ticket("autre", 1_000_000), 1_000_000));
        assert!(!t.honorer(&bon, 1_000_000 + TICKET_MS + 1));
        // Date in the future: not emitted by this clock.
        assert!(!t.honorer(&bon, 999_999));
        assert!(t.honorer(&bon, 1_000_500));
        assert!(!t.honorer(&bon, 1_000_600));
        for faux in ["", ".", "1000000", "1000000.", "x.y"] {
            assert!(!t.honorer(faux, 1_000_000), "{faux}");
        }
    }

    #[test]
    fn un_port_pris_est_remplace() {
        let pris = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = pris.local_addr().unwrap();
        let choisi = libre(&a.to_string(), None).unwrap();
        assert!(port(&choisi) > a.port());
        let suivant = libre(&choisi, Some(port(&choisi))).unwrap();
        assert_ne!(choisi, suivant);
    }
}

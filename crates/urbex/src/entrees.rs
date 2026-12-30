//! Entrees de donnees par l'API : fichiers surveilles, ports TCP et UDP,
//! scripts, jetons de la collecte HTTP, sous les routes `data/inputs` de Splunk. Un
//! changement va dans `inputs.conf` et vaut tout de suite.

use crate::api::{guid_neuf, AppState};
use crate::objets::{panne, PERSONNE};
use crate::rest::{Appel, Entree, Params, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use urbex_core::audit::AuditEvent;
use urbex_core::config::{booleen, ecrire_stanza, load_conf, ConfFile, ConfTree, HecConfig};

type App = State<Arc<AppState>>;
type Cles = BTreeMap<String, String>;

const FICHIER: &str = "inputs.conf";
const BASE: &str = "/services/data/inputs";
/// Reglages de la collecte HTTP.
const COLLECTE: &str = "http";
/// Application des jetons et de leurs reglages, comme chez Splunk.
const APP_COLLECTE: &str = "apps/splunk_httpinput";

/// Une sorte d'entree : sa route, ses stanzas et ses parametres.
struct Genre {
    route: &'static str,
    /// Le premier sert a la creation.
    prefixes: &'static [&'static str],
    ecrire: &'static str,
    lister: &'static str,
    /// Parametre de l'API et cle de `inputs.conf`, quand ils different.
    params: &'static [(&'static str, &'static str)],
}

const MONITEURS: Genre = Genre {
    route: "monitor",
    prefixes: &["monitor://"],
    ecrire: "edit_monitor",
    lister: "list_inputs",
    params: &[
        ("blacklist", "blacklist"),
        ("whitelist", "whitelist"),
        ("crc-salt", "crcSalt"),
        ("followTail", "followTail"),
        ("host_regex", "host_regex"),
        ("host_segment", "host_segment"),
        ("ignore-older-than", "ignoreOlderThan"),
        ("recursive", "recursive"),
        ("rename-source", "source"),
        ("time-before-close", "time_before_close"),
    ],
};
const TCP: Genre = Genre {
    route: "tcp/raw",
    prefixes: &["tcp://", "tcp:", "tcp-ssl://", "tcp-ssl:"],
    ecrire: "edit_tcp",
    lister: "list_inputs",
    params: &[
        ("connection_host", "connection_host"),
        ("rawTcpDoneTimeout", "rawTcpDoneTimeout"),
        ("source", "source"),
    ],
};
/// Les ports ou parlent des forwarders Splunk.
const CUITS: Genre = Genre {
    route: "tcp/cooked",
    prefixes: &[
        "splunktcp://",
        "splunktcp:",
        "splunktcp-ssl://",
        "splunktcp-ssl:",
    ],
    ecrire: "edit_splunktcp",
    lister: "list_inputs",
    params: &[("connection_host", "connection_host")],
};
const UDP: Genre = Genre {
    route: "udp",
    prefixes: &["udp://", "udp:"],
    ecrire: "edit_udp",
    lister: "list_inputs",
    params: &[
        ("connection_host", "connection_host"),
        ("no_appending_timestamp", "no_appending_timestamp"),
        ("no_priority_stripping", "no_priority_stripping"),
        ("source", "source"),
    ],
};
const JETONS: Genre = Genre {
    route: "http",
    prefixes: &["http://"],
    ecrire: "edit_token_http",
    lister: "list_token_http",
    params: &[
        ("description", "description"),
        ("source", "source"),
        ("token", "token"),
        ("useACK", "useACK"),
    ],
};

/// Le programme lance reste borne aux dossiers permis a `[script://]`.
const SCRIPTS: Genre = Genre {
    route: "script",
    prefixes: &["script://"],
    ecrire: "edit_scripted",
    lister: "list_inputs",
    params: &[
        ("interval", "interval"),
        ("rename-source", "source"),
        ("source", "source"),
    ],
};

impl Genre {
    fn chemin(&self) -> String {
        format!("{BASE}/{}", self.route)
    }

    /// Nom d'une stanza dans l'API : le chemin, le port, ou `http://<jeton>`.
    fn nom<'a>(&self, stanza: &'a str) -> Option<&'a str> {
        let reste = self.prefixes.iter().find_map(|p| stanza.strip_prefix(p))?;
        Some(match self.route {
            "http" => stanza,
            "monitor" | "script" => reste,
            _ => reste.trim_start_matches(':'),
        })
    }

    fn stanza(&self, conf: &ConfFile, nom: &str) -> Option<String> {
        let trouver = |nom: &str| {
            let mut l = conf.noms().filter(|s| self.nom(s) == Some(nom));
            l.next().map(str::to_string)
        };
        // Splunk code deux fois les `/` d'un nom dans ses liens.
        // Un jeton se designe aussi sans son `http://`.
        trouver(nom)
            .or_else(|| trouver(&urbex_core::connaissances::decoder(nom)))
            .or_else(|| trouver(&format!("http://{nom}")))
    }
}

pub fn router() -> Router<Arc<AppState>> {
    let mut r = Router::new();
    for g in [&MONITEURS, &TCP, &CUITS, &UDP, &SCRIPTS, &JETONS] {
        let base = g.chemin();
        let basculer = move |ferme: bool| {
            post(
                move |State(app): App, AxPath(n): AxPath<String>, a: Appel| async move {
                    let p = Params::from([("disabled".into(), u8::from(ferme).to_string())]);
                    changer(&app, &a, g, &n, &p).await
                },
            )
        };
        r = r
            .route(
                &base,
                get(move |State(app): App, a: Appel| async move { lister(&app, &a, g) })
                    .post(move |State(app): App, a: Appel| async move { creer(&app, &a, g).await }),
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
                        changer(&app, &a, g, &n, &a.params).await
                    },
                )
                .delete(
                    move |State(app): App, AxPath(n): AxPath<String>, a: Appel| async move {
                        supprimer(&app, &a, g, &n).await
                    },
                ),
            )
            .route(&format!("{base}/{{nom}}/enable"), basculer(false))
            .route(&format!("{base}/{{nom}}/disable"), basculer(true));
    }
    let c = format!("{BASE}/http/http");
    let basculer = |ferme: bool| {
        post(move |State(app): App, a: Appel| async move {
            let p = Params::from([("disabled".into(), u8::from(ferme).to_string())]);
            regler_collecte(&app, &a, &p).await
        })
    };
    r.route(
        &c,
        get(|State(app): App, a: Appel| async move {
            permettre_de_lire(&app, &a, &JETONS)?;
            rendre_collecte(&app, &a)
        })
        .post(|State(app): App, a: Appel| async move {
            regler_collecte(&app, &a, &a.params).await
        }),
    )
    .route(&format!("{c}/enable"), basculer(false))
    .route(&format!("{c}/disable"), basculer(true))
}

fn arbre(app: &AppState, a: &Appel) -> Result<ConfTree, Response> {
    ConfTree::load_etc(app.objets.etc()).map_err(|e| panne(a, format!("{e:#}")))
}

fn permettre_de_lire(app: &AppState, a: &Appel, g: &Genre) -> Result<(), Response> {
    match a.id.can(g.ecrire) {
        true => Ok(()),
        false => a.exiger(app, g.lister),
    }
}

/// Vrai si seul un fichier modifiable declare cette stanza.
fn retirable(arbre: &ConfTree, stanza: &str) -> bool {
    match arbre.declarations(FICHIER, stanza).as_slice() {
        [un] => un.parent().is_some_and(|d| d.ends_with("local")),
        _ => false,
    }
}

fn entree(app: &AppState, a: &Appel, g: &Genre, arbre: &ConfTree, stanza: &str) -> Entree {
    let conf = arbre.merged(FICHIER);
    let nom = g.nom(stanza).unwrap_or(stanza);
    let mut c = Map::new();
    c.insert("index".into(), "default".into());
    c.insert("host".into(), "$decideOnStartup".into());
    for (k, v) in conf.cles(stanza) {
        let cache = matches!(k, "sslPassword" | "password");
        if !v.is_empty() {
            c.insert(k.into(), if cache { "********" } else { v }.into());
        }
    }
    let ferme = conf.valeur(stanza, "disabled").is_some_and(booleen);
    c.insert("disabled".into(), ferme.into());
    if g.route == "http" {
        let l = conf.valeur(stanza, "indexes").unwrap_or_default();
        c.insert("indexes".into(), json!(liste(l)));
    } else if g.route == "monitor" {
        if let Some(n) = app.entrees.lock().unwrap().fichiers(nom) {
            c.insert("filecount".into(), n.into());
        }
    } else if g.route == "script" {
        c.insert("group".into(), "exec commands".into());
    } else {
        c.insert("group".into(), "listenerports".into());
        c.insert("SSL".into(), stanza.contains("tcp-ssl:").into());
        if let Some((hote, _)) = nom.rsplit_once(':') {
            c.insert("restrictToHost".into(), hote.into());
        }
    }
    habiller(a, g.ecrire, arbre, stanza, nom, c)
}

/// Ajoute les droits et l'application d'une stanza.
fn habiller(
    a: &Appel,
    capacite: &str,
    arbre: &ConfTree,
    stanza: &str,
    nom: &str,
    mut c: Map<String, Value>,
) -> Entree {
    let app = arbre.application(FICHIER, stanza).unwrap_or_default();
    let app = app.file_name().unwrap_or_default().to_string_lossy();
    let ecrit = a.id.can(capacite);
    c.insert(
        "eai:acl".into(),
        json!({
            "app": app,
            "owner": PERSONNE,
            "sharing": if app == "system" { "system" } else { "app" },
            "can_list": true,
            "can_write": ecrit,
            "modifiable": ecrit,
            "removable": ecrit && retirable(arbre, stanza),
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

fn lister(app: &AppState, a: &Appel, g: &Genre) -> Reponse {
    permettre_de_lire(app, a, g)?;
    let arbre = arbre(app, a)?;
    let conf = arbre.merged(FICHIER);
    let l = conf.noms().filter(|s| g.nom(s).is_some());
    let l = l.map(|s| entree(app, a, g, &arbre, s)).collect();
    Ok(a.liste(&g.chemin(), l))
}

fn rendre(app: &AppState, a: &Appel, g: &Genre, stanza: &str, code: StatusCode) -> Reponse {
    let e = entree(app, a, g, &arbre(app, a)?, stanza);
    Ok(a.objet(code, &g.chemin(), e))
}

fn lire(app: &AppState, a: &Appel, g: &Genre, nom: &str) -> Reponse {
    permettre_de_lire(app, a, g)?;
    let conf = arbre(app, a)?.merged(FICHIER);
    let s = g.stanza(&conf, nom).ok_or_else(|| a.inconnu(nom))?;
    rendre(app, a, g, &s, StatusCode::OK)
}

fn liste(v: &str) -> Vec<String> {
    let l = v.split([';', ',']).map(|x| x.trim().to_string());
    l.filter(|x| !x.is_empty()).collect()
}

/// Un index que ce compte peut remplir. `default` : celui du serveur.
fn index_connu(app: &AppState, nom: &str) -> Result<String, String> {
    match nom {
        "" | "default" => Ok(String::new()),
        n if n.starts_with('_') || !app.store.index_names().iter().any(|i| i == n) => {
            Err(format!("The index '{n}' does not exist."))
        }
        n => Ok(n.to_string()),
    }
}

fn port_valide(v: &str) -> Result<u16, String> {
    let p = v.trim().parse::<u16>().ok().filter(|p| *p > 0);
    p.ok_or_else(|| format!("Invalid port '{v}': use a number from 1 to 65535."))
}

/// Port de gestion, que rien d'autre ne peut prendre.
fn port_de_gestion(app: &AppState) -> u16 {
    let p = app.adresse.rsplit(':').next();
    p.and_then(|p| p.parse().ok()).unwrap_or(0)
}

/// Cles que demandent les parametres recus.
fn cles(app: &AppState, g: &Genre, params: &Params) -> Result<Cles, String> {
    let mut cles = Cles::new();
    for (k, v) in params {
        let v = v.trim();
        if v.contains(char::is_control) {
            return Err("Line breaks are not allowed.".into());
        }
        let a_part = matches!(
            k.as_str(),
            "name" | "output_mode" | "restrictToHost" | "check-path" | "check-index"
        );
        if a_part {
            continue;
        }
        let (cle, v) = match k.as_str() {
            "disabled" => ("disabled", u8::from(booleen(v)).to_string()),
            "index" => ("index", index_connu(app, v)?),
            "sourcetype" | "host" => (k.as_str(), v.to_string()),
            "indexes" if g.route == "http" => {
                let l = liste(v);
                for i in &l {
                    index_connu(app, i)?;
                }
                ("indexes", l.join(","))
            }
            k => match g.params.iter().find(|(p, _)| *p == k) {
                Some((_, cle)) => (*cle, v.to_string()),
                None => {
                    return Err(format!(
                        "Argument \"{k}\" is not supported by this handler."
                    ))
                }
            },
        };
        cles.insert(cle.to_string(), v);
    }
    Ok(cles)
}

/// Stanza d'une entree a creer.
fn nouvelle(app: &AppState, a: &Appel, g: &Genre, conf: &ConfFile) -> Result<String, String> {
    let nom = a.param("name");
    if nom.is_empty() {
        return Err("The following required arguments are missing: name.".into());
    }
    if nom.contains(char::is_control) {
        return Err("Line breaks are not allowed.".into());
    }
    let stanza = match g.route {
        "monitor" => {
            let absolu = nom.starts_with(['/', '\\', '$']) || nom.get(1..3) == Some(":\\");
            if !absolu && nom.get(1..3) != Some(":/") {
                return Err(format!("The path '{nom}' is not absolute."));
            }
            if booleen(a.param("check-path")) && !existe(nom) {
                return Err(format!("The path '{nom}' does not exist on the server."));
            }
            nom.to_string()
        }
        "script" => {
            // `./bin/x` dependrait de l'application ou la stanza s'ecrit.
            if !(nom.starts_with(['$', '/', '\\']) || matches!(nom.get(1..3), Some(":\\" | ":/"))) {
                return Err(format!("The path '{nom}' is not absolute."));
            }
            if a.param("interval").is_empty() {
                return Err("The following required arguments are missing: interval.".into());
            }
            nom.to_string()
        }
        "http" => {
            let nom = nom.strip_prefix("http://").unwrap_or(nom);
            let permis = |c: char| c.is_alphanumeric() || " _-.".contains(c);
            if nom.is_empty() || !nom.chars().all(permis) {
                return Err(
                    "Invalid name: use letters, digits, spaces, '_', '-' and '.' only.".into(),
                );
            }
            nom.to_string()
        }
        _ => {
            let (hote, port) = nom.rsplit_once(':').unwrap_or(("", nom));
            let port = port_valide(port)?;
            let tcp = g.route != "udp";
            let hec = HecConfig::lire(conf).map(|h| h.port);
            if tcp && (port == port_de_gestion(app) || Some(port) == hec) {
                return Err(format!("The port {port} is already used by urbex."));
            }
            // Un port UDP n'a qu'une stanza ; un port TCP, un seul protocole.
            let pris = conf.noms().find(|s| {
                let genres = if tcp { [&TCP, &CUITS] } else { [&UDP, &UDP] };
                let sien = genres.iter().find(|g| g.nom(s).is_some());
                let nom = sien.and_then(|g| g.nom(s));
                let meme = sien.is_some_and(|x| x.route == g.route) && !s.contains("tcp-ssl:");
                nom.and_then(|n| n.rsplit(':').next()?.parse().ok()) == Some(port)
                    && (!tcp || !meme)
            });
            if let Some(s) = pris {
                return Err(format!("The port {port} is already used by [{s}]."));
            }
            match (a.param("restrictToHost"), hote) {
                ("", "") => port.to_string(),
                ("", h) | (h, _) => format!("{h}:{port}"),
            }
        }
    };
    if let Some(s) = conf.noms().find(|s| {
        let sien = g.prefixes.iter().find_map(|p| s.strip_prefix(p));
        sien.is_some_and(|n| n.trim_start_matches(':') == stanza)
    }) {
        return Err(format!("An input named [{s}] already exists."));
    }
    Ok(format!("{}{stanza}", g.prefixes[0]))
}

/// Vrai si un chemin surveille existe, sans regarder apres un joker.
fn existe(chemin: &str) -> bool {
    let joker = [chemin.find('*'), chemin.find("...")];
    let base = match joker.into_iter().flatten().min() {
        Some(i) => chemin[..i].rfind(['/', '\\']).map_or("", |j| &chemin[..=j]),
        None => chemin,
    };
    chemin.starts_with('$') || Path::new(base).exists()
}

/// Ecrit une stanza, verifiee, dans l'application qui la declare.
fn ecrire(
    app: &AppState,
    a: &Appel,
    g: &Genre,
    nom: Option<&str>,
    params: &Params,
) -> Result<String, Response> {
    a.exiger(app, g.ecrire)?;
    let refus = |t: String| a.erreur(StatusCode::BAD_REQUEST, &t);
    let _verrou = app.objets.ecriture.lock().unwrap();
    let mut arbre = arbre(app, a)?;
    let conf = arbre.merged(FICHIER);
    let stanza = match nom {
        Some(n) => g.stanza(&conf, n).ok_or_else(|| a.inconnu(n))?,
        None => nouvelle(app, a, g, &conf).map_err(refus)?,
    };
    if nom.is_some() && params.contains_key("restrictToHost") {
        return Err(refus(
            "Argument \"restrictToHost\" cannot be changed: create another input.".into(),
        ));
    }
    let mut cles = cles(app, g, params).map_err(refus)?;
    if g.route == "http" {
        completer_jeton(&conf, &stanza, &mut cles).map_err(refus)?;
    }
    let neuf = match g.route {
        "http" => APP_COLLECTE,
        _ => "apps/search",
    };
    let ici = arbre
        .application(FICHIER, &stanza)
        .unwrap_or_else(|| PathBuf::from(neuf))
        .join("local")
        .join(FICHIER);
    let seule = ConfFile {
        stanzas: BTreeMap::from([(stanza.clone(), cles.clone())]),
    };
    arbre.insert(ici.clone(), seule);
    if g.route != "http" {
        let v = app.entrees.lock().unwrap();
        v.verifier(&arbre, &stanza)
            .map_err(|e| refus(format!("Invalid input: {e:#}")))?;
    }
    noter(app, a, &ici, &stanza, cles)?;
    if g.route != "http" {
        app.entrees.lock().unwrap().appliquer(&arbre);
    }
    auditer(app, a, g.ecrire, &stanza);
    Ok(stanza)
}

/// Un jeton neuf recoit un GUID ; un jeton ne sert qu'une fois.
fn completer_jeton(conf: &ConfFile, stanza: &str, cles: &mut Cles) -> Result<(), String> {
    let avant = |c: &str| conf.valeur(stanza, c).unwrap_or_default().to_string();
    let token = match cles.get("token").cloned().unwrap_or_else(|| avant("token")) {
        t if t.is_empty() => guid_neuf().to_lowercase(),
        t => t,
    };
    if !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("Invalid token: use letters, digits and '-' only.".into());
    }
    let autre = conf.noms().find(|s| {
        let sien = s.starts_with("http://").then(|| conf.valeur(s, "token"));
        *s != stanza
            && sien
                .flatten()
                .is_some_and(|t| t.eq_ignore_ascii_case(&token))
    });
    if let Some(s) = autre {
        return Err(format!("This token is already used by [{s}]."));
    }
    cles.insert("token".into(), token);
    let apres = |c: &str| cles.get(c).cloned().unwrap_or_else(|| avant(c));
    let (index, permis) = (apres("index"), liste(&apres("indexes")));
    if !(index.is_empty() || permis.is_empty() || permis.contains(&index)) {
        return Err(format!(
            "The index '{index}' must be one of the allowed indexes."
        ));
    }
    Ok(())
}

fn noter(app: &AppState, a: &Appel, ici: &Path, nom: &str, cles: Cles) -> Result<(), Response> {
    let f = app.objets.etc().join(ici);
    let mut l = match f.is_file() {
        true => load_conf(&f)
            .map_err(|e| panne(a, format!("{e:#}")))?
            .stanzas
            .remove(nom)
            .unwrap_or_default(),
        false => Cles::new(),
    };
    l.extend(cles);
    ecrire_stanza(&f, nom, Some(&l)).map_err(|e| panne(a, format!("{e:#}")))
}

fn auditer(app: &AppState, a: &Appel, action: &str, nom: &str) {
    app.audit(AuditEvent::new(&a.id.username, action, "granted").avec("object", nom));
}

/// La collecte suit la configuration ecrite.
async fn suivre(app: &AppState, a: &Appel) -> Result<(), Response> {
    let r = app.hec.appliquer().await;
    r.map_err(|e| panne(a, format!("{e:#}")))
}

async fn creer(app: &AppState, a: &Appel, g: &Genre) -> Reponse {
    let s = ecrire(app, a, g, None, &a.params)?;
    if g.route == "http" {
        suivre(app, a).await?;
    }
    rendre(app, a, g, &s, StatusCode::CREATED)
}

async fn changer(app: &AppState, a: &Appel, g: &Genre, nom: &str, params: &Params) -> Reponse {
    let s = ecrire(app, a, g, Some(nom), params)?;
    if g.route == "http" {
        suivre(app, a).await?;
    }
    rendre(app, a, g, &s, StatusCode::OK)
}

fn retirer(app: &AppState, a: &Appel, g: &Genre, nom: &str) -> Result<(), Response> {
    a.exiger(app, g.ecrire)?;
    let _verrou = app.objets.ecriture.lock().unwrap();
    let mut lu = arbre(app, a)?;
    let s = g.stanza(&lu.merged(FICHIER), nom);
    let s = s.ok_or_else(|| a.inconnu(nom))?;
    if !retirable(&lu, &s) {
        let t = format!("[{s}] is declared in several files or comes with its app: disable it.");
        return Err(a.erreur(StatusCode::CONFLICT, &t));
    }
    for f in lu.declarations(FICHIER, &s) {
        ecrire_stanza(&app.objets.etc().join(f), &s, None)
            .map_err(|e| panne(a, format!("{e:#}")))?;
    }
    if g.route != "http" {
        lu = arbre(app, a)?;
        app.entrees.lock().unwrap().appliquer(&lu);
    }
    auditer(app, a, g.ecrire, &s);
    Ok(())
}

async fn supprimer(app: &AppState, a: &Appel, g: &Genre, nom: &str) -> Reponse {
    retirer(app, a, g, nom)?;
    if g.route == "http" {
        suivre(app, a).await?;
    }
    Ok(a.liste(&g.chemin(), Vec::new()))
}

// ------------------------------------------------------------- collecte

fn rendre_collecte(app: &AppState, a: &Appel) -> Reponse {
    let arbre = arbre(app, a)?;
    let conf = arbre.merged(FICHIER);
    let h = HecConfig::reglages(&conf);
    let c = json!({
        "disabled": HecConfig::lire(&conf).is_none(),
        "port": h.port.to_string(),
        "enableSSL": u8::from(h.tls).to_string(),
    });
    let c = c.as_object().cloned().unwrap_or_default();
    let e = habiller(a, JETONS.ecrire, &arbre, COLLECTE, COLLECTE, c);
    Ok(a.objet(StatusCode::OK, &JETONS.chemin(), e))
}

fn noter_collecte(app: &AppState, a: &Appel, params: &Params) -> Result<(), Response> {
    a.exiger(app, JETONS.ecrire)?;
    let refus = |t: String| a.erreur(StatusCode::BAD_REQUEST, &t);
    let _verrou = app.objets.ecriture.lock().unwrap();
    let arbre = arbre(app, a)?;
    let conf = arbre.merged(FICHIER);
    let mut cles = Cles::new();
    for (k, v) in params {
        let v = match k.as_str() {
            "output_mode" | "name" => continue,
            "port" => port_valide(v).map_err(refus)?.to_string(),
            "disabled" | "enableSSL" => u8::from(booleen(v)).to_string(),
            _ => {
                return Err(refus(format!(
                    "Argument \"{k}\" is not supported by this handler."
                )))
            }
        };
        cles.insert(k.clone(), v);
    }
    let mut apres = conf.clone();
    let l = apres.stanzas.entry(COLLECTE.into()).or_default();
    l.extend(cles.clone());
    if let Some(h) = HecConfig::lire(&apres) {
        let prise = conf.noms().find(|s| {
            let port = TCP.nom(s).and_then(|n| n.rsplit(':').next()?.parse().ok());
            port == Some(h.port) && !conf.valeur(s, "disabled").is_some_and(booleen)
        });
        if h.port == port_de_gestion(app) || prise.is_some() {
            return Err(refus(format!(
                "The port {} is already used by urbex.",
                h.port
            )));
        }
        app.hec
            .libre(h.port)
            .map_err(|e| refus(format!("The port {} is not available: {e}", h.port)))?;
    }
    let ici = arbre
        .application(FICHIER, COLLECTE)
        .unwrap_or_else(|| PathBuf::from(APP_COLLECTE))
        .join("local")
        .join(FICHIER);
    noter(app, a, &ici, COLLECTE, cles)?;
    auditer(app, a, JETONS.ecrire, COLLECTE);
    Ok(())
}

async fn regler_collecte(app: &AppState, a: &Appel, params: &Params) -> Reponse {
    noter_collecte(app, a, params)?;
    suivre(app, a).await?;
    rendre_collecte(app, a)
}

//! Serveur de deploiement : les forwarders, de Splunk ou d'urbex, viennent y
//! chercher leurs applications. Le protocole n'a pas de compte : comme chez
//! Splunk avant la version 10, qui atteint le port de gestion peut le parler.
//! Il est donc muet tant qu'aucune classe n'est definie.

use crate::administration::auditer;
use crate::api::{un, AppState};
use crate::apps::{archive, garder, Atelier};
use crate::objets::panne;
use crate::rest::{Appel, Entree, Reponse, ACTIONS};
use anyhow::{bail, Context, Result};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, FromRequest, Path as AxPath, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use urbex_core::config::{booleen, ecrire_stanza, load_conf, ConfTree};
use urbex_core::deploiement::classes::{depot, stanza_de, Application, Machine, Plan, Reglages};
use urbex_core::deploiement::paquet::{self, Paquet};
use urbex_core::deploiement::{nom_valide, xml, APPEL, BILAN, BONJOUR, CONF};
use urbex_core::time::{locale, now_millis};

const RACINE: &str = "/services/deployment/server";
const VOIR: &str = "list_deployment_server";
const REGLER: &str = "edit_deployment_server";

/// Une machine muette depuis plus longtemps sort de la liste.
const OUBLI_MS: i64 = 7 * 86_400_000;
const MACHINES_MAX: usize = 100_000;
const ARCHIVE_MAX: usize = 128 << 20;

type App = State<Arc<AppState>>;
type Cles = BTreeMap<String, String>;

/// Ce qu'un client dit avoir fait d'une application.
#[derive(Clone, Serialize, Deserialize)]
struct Fait {
    classe: String,
    action: String,
    reussi: bool,
    raison: String,
    somme: String,
    ms: i64,
}

#[derive(Serialize, Deserialize)]
struct Fiche {
    machine: Machine,
    version: String,
    build: String,
    port: String,
    paquet: String,
    instance: String,
    vu: i64,
    faits: BTreeMap<String, Fait>,
}

/// La configuration en service : le plan, et le paquet de chaque application.
#[derive(Default)]
struct Vivant {
    plan: Plan,
    paquets: HashMap<PathBuf, Paquet>,
    /// Applications illisibles : leurs clients gardent ce qu'ils ont.
    en_panne: BTreeSet<PathBuf>,
    charge: i64,
}

pub struct Deploiement {
    /// Ou sont les paquets.
    dossier: PathBuf,
    vivant: RwLock<Arc<Vivant>>,
    clients: Mutex<BTreeMap<String, Fiche>>,
    /// La liste des machines, gardee d'un demarrage a l'autre.
    registre: PathBuf,
    a_garder: AtomicBool,
    /// Un seul rechargement a la fois.
    charge: Mutex<()>,
}

impl Deploiement {
    pub fn new(data: &Path) -> Deploiement {
        let registre = data.join("deployment/clients.json");
        let clients = match std::fs::read(&registre) {
            Ok(o) => serde_json::from_slice(&o).unwrap_or_else(|e| {
                tracing::warn!("{} : {e}", registre.display());
                BTreeMap::new()
            }),
            Err(_) => BTreeMap::new(),
        };
        Deploiement {
            dossier: data.join("deployment/bundles"),
            vivant: RwLock::default(),
            clients: Mutex::new(clients),
            registre,
            a_garder: AtomicBool::new(false),
            charge: Mutex::default(),
        }
    }

    fn vivant(&self) -> Arc<Vivant> {
        self.vivant.read().unwrap().clone()
    }

    /// Ecrit la liste des machines si elle a change.
    pub fn garder(&self) {
        if !self.a_garder.swap(false, Ordering::SeqCst) {
            return;
        }
        let ecrire = || -> Result<()> {
            let l = serde_json::to_vec(&*self.clients.lock().unwrap())?;
            let tmp = self.registre.with_extension("tmp");
            std::fs::create_dir_all(self.registre.parent().unwrap_or(Path::new(".")))?;
            std::fs::write(&tmp, l)?;
            Ok(std::fs::rename(&tmp, &self.registre)?)
        };
        if let Err(e) = ecrire() {
            tracing::warn!("{} : {e:#}", self.registre.display());
        }
    }

    /// Relit `serverclass.conf` et refait les paquets. Une erreur garde tout
    /// ce qui etait en service.
    pub fn recharger(&self, etc: &Path) -> Result<()> {
        let _un = self.charge.lock().unwrap();
        let arbre = ConfTree::load_etc(etc)?;
        let mut plan = Plan::lire(&arbre.merged(CONF), etc).context(CONF)?;
        let cle = arbre.merged("server.conf");
        let cle = cle.get("deployment", "pass4SymmKey").unwrap_or_default();
        if plan.actif && !cle.trim().is_empty() {
            tracing::error!(
                "server.conf : [deployment] pass4SymmKey demande une signature qu'urbex ne sait \
                 pas verifier ; aucune application n'est distribuee"
            );
            plan.actif = false;
        }
        let avant = self.vivant();
        let mut neuf = Vivant {
            charge: now_millis(),
            ..Vivant::default()
        };
        for a in plan.classes.iter().flat_map(|c| &c.applications) {
            if !plan.actif
                || neuf.paquets.contains_key(&a.dossier)
                || neuf.en_panne.contains(&a.dossier)
            {
                continue;
            }
            if !a.dossier.is_dir() {
                tracing::warn!("application a distribuer absente : {}", a.dossier.display());
                continue;
            }
            match paquet::faire(&a.nom, &a.dossier, &self.dossier) {
                Ok(p) => drop(neuf.paquets.insert(a.dossier.clone(), p)),
                Err(e) => {
                    tracing::error!("application {} non distribuee : {e:#}", a.nom);
                    match avant.paquets.get(&a.dossier) {
                        Some(p) => drop(neuf.paquets.insert(a.dossier.clone(), p.clone())),
                        None => drop(neuf.en_panne.insert(a.dossier.clone())),
                    }
                }
            }
        }
        neuf.plan = plan;
        let gardes: BTreeSet<PathBuf> = neuf
            .paquets
            .values()
            .flat_map(|p| [p.fichier.clone(), p.compresse()])
            .collect();
        *self.vivant.write().unwrap() = Arc::new(neuf);
        // Un paquet en cours d'envoi se refuse a l'effacement sous Windows.
        for f in std::fs::read_dir(&self.dossier).into_iter().flatten() {
            let f = f?.path();
            if !gardes.contains(&f) {
                let _ = std::fs::remove_file(f);
            }
        }
        Ok(())
    }
}

impl Vivant {
    fn somme(&self, a: &Application) -> Option<u64> {
        self.paquets.get(&a.dossier).map(|p| p.somme)
    }

    /// La liste d'une machine, ou rien si elle ne peut pas etre juste : le
    /// client retirerait ce qui y manque.
    fn reponse(&self, m: &Machine) -> Option<String> {
        let voulues = self.plan.pour(m);
        let mut l = voulues.iter().flat_map(|(_, a)| a);
        if self.charge == 0 || l.any(|a| self.en_panne.contains(&a.dossier)) {
            return None;
        }
        Some(self.plan.reponse(m, |a| self.somme(a)))
    }
}

pub fn router() -> Router<Arc<AppState>> {
    let r = |s: &str| format!("{RACINE}{s}");
    Router::new()
        .route("/services/broker/connect/{*machine}", post(connecter))
        .route("/services/broker/channel/subscribe/{*canal}", post(abonner))
        .route("/services/broker/phonehome/{id}", post(appeler))
        .route("/services/streams/deployment", post(livrer).get(livrer))
        .route(&r("/clients"), get(clients))
        .route(&r("/clients/{nom}"), get(client).delete(oublier))
        .route(&r("/serverclasses"), get(classes).post(creer_classe))
        .route(&r("/serverclasses/_reload"), post(recharger))
        .route(
            &r("/serverclasses/{nom}"),
            get(classe).post(regler_classe).delete(retirer_classe),
        )
        .route(&r("/applications"), get(applications))
        .route(
            &r("/applications/{nom}"),
            get(application).post(regler_application),
        )
        .route(&r("/config"), get(config))
        .route(&r("/config/_reload"), post(recharger))
        .route(&r("/upload"), post(deposer))
}

// ----------------------------------------------------------- protocole

fn reponse_xml(code: StatusCode, corps: String) -> Response {
    let entetes = [
        (header::CONTENT_TYPE, "text/xml; charset=UTF-8"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (code, entetes, corps).into_response()
}

const TETE: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

fn refuser(code: StatusCode, texte: &str) -> Response {
    let corps = format!(
        "{TETE}<response>\n  <messages>\n    <msg type=\"WARN\">{}</msg>\n  </messages>\n</response>\n",
        xml(texte)
    );
    reponse_xml(code, corps)
}

fn ferme() -> Response {
    refuser(StatusCode::NOT_FOUND, "This server deploys nothing.")
}

/// Un texte venu du reseau, borne.
fn borner(s: &str) -> String {
    let l = s.chars().filter(|c| !c.is_control());
    l.take(256).collect()
}

/// `/connect/<nom>/<hote>/<build>/<systeme>/<port>/<version>/<guid>/<paquet>/<instance>/…`
async fn connecter(
    State(app): App,
    ConnectInfo(de): ConnectInfo<SocketAddr>,
    requete: Request,
) -> Response {
    let d = &app.deploiement;
    if !d.vivant().plan.actif {
        return ferme();
    }
    // Decoupe avant de decoder : un nom peut contenir une barre.
    let chemin = requete.uri().path();
    let reste = chemin.split("/connect/").nth(1).unwrap_or_default();
    let mut l = reste
        .split('/')
        .map(|p| borner(&urbex_core::connaissances::decoder(p)));
    let mut suivant = || l.next().unwrap_or_default();
    let ip = de.ip().to_canonical();
    let dns = tokio::task::spawn_blocking(move || urbex_core::entrees::reseau::nom_dns(ip));
    let dns = dns.await.ok().flatten().unwrap_or_default();
    let (nom, hote, build, systeme) = (suivant(), suivant(), suivant(), suivant());
    let (port, version, guid) = (suivant(), suivant(), suivant());
    let f = Fiche {
        machine: Machine {
            nom,
            ip: ip.to_string(),
            dns,
            hote,
            guid,
            systeme,
        },
        version,
        build,
        port,
        paquet: suivant(),
        instance: suivant(),
        vu: now_millis(),
        faits: BTreeMap::new(),
    };
    if f.machine.nom.is_empty() || f.machine.hote.is_empty() {
        return refuser(StatusCode::BAD_REQUEST, "Incomplete client description.");
    }
    let m = &f.machine;
    let id = format!(
        "connection_{}_{}_{}_{}_{}_{}_{}",
        m.ip, f.port, m.dns, m.hote, m.systeme, m.guid, m.nom
    );
    let id: String = id
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() || "_-.:".contains(c) => c,
            _ => '-',
        })
        .collect();
    noter(&mut d.clients.lock().unwrap(), &id, f);
    d.a_garder.store(true, Ordering::SeqCst);
    reponse_xml(
        StatusCode::OK,
        format!("{TETE}<msg status=\"ok\">{id}</msg>\n"),
    )
}

/// Range une machine, a la place de celle qu'elle etait sous une autre adresse.
fn noter(clients: &mut BTreeMap<String, Fiche>, id: &str, mut f: Fiche) {
    let limite = f.vu - OUBLI_MS;
    let meme = |x: &Machine| {
        (&x.guid, &x.hote, &x.nom) == (&f.machine.guid, &f.machine.hote, &f.machine.nom)
    };
    let ancien = clients
        .iter()
        .find(|(_, x)| meme(&x.machine))
        .map(|(id, _)| id.clone());
    if let Some(a) = ancien.and_then(|id| clients.remove(&id)) {
        f.faits = a.faits;
    }
    clients.retain(|_, x| x.vu > limite);
    if clients.len() >= MACHINES_MAX {
        let vieux = clients.iter().min_by_key(|(_, x)| x.vu);
        if let Some(id) = vieux.map(|(id, _)| id.clone()) {
            clients.remove(&id);
        }
    }
    clients.insert(id.to_string(), f);
}

async fn abonner(State(app): App) -> Response {
    if !app.deploiement.vivant().plan.actif {
        return ferme();
    }
    // Les reponses suivent chaque appel : rien a retenir.
    reponse_xml(StatusCode::OK, format!("{TETE}<msg status=\"ok\"/>\n"))
}

async fn appeler(State(app): App, AxPath(id): AxPath<String>, corps: String) -> Response {
    let d = &app.deploiement;
    let vivant = d.vivant();
    if !vivant.plan.actif {
        return ferme();
    }
    let recus = match publies(&corps) {
        Ok(l) => l,
        Err(e) => return refuser(StatusCode::BAD_REQUEST, &format!("{e:#}")),
    };
    let machine = {
        let mut clients = d.clients.lock().unwrap();
        let Some(f) = clients.get_mut(&id) else {
            // Le client se reconnecte de lui-meme a cette reponse.
            return reponse_xml(
                StatusCode::OK,
                "<messages status=\"not_connected\"/>\n".into(),
            );
        };
        f.vu = now_millis();
        for (_, texte) in recus.iter().filter(|(c, _)| c == BILAN) {
            d.a_garder.store(true, Ordering::SeqCst);
            if let Err(e) = bilan(f, texte) {
                tracing::warn!("bilan illisible de {} : {e:#}", f.machine.hote);
            }
        }
        f.machine.clone()
    };
    let mut x = String::new();
    for (canal, _) in &recus {
        let texte = match canal.as_str() {
            BONJOUR => format!(
                "{TETE}<tenancy>\n  <status>ok</status>\n  <tenantId>default</tenantId>\n  \
                 <phoneHomeTopic>{APPEL}</phoneHomeTopic>\n  <token>default</token>\n</tenancy>\n"
            ),
            APPEL => match vivant.reponse(&machine) {
                Some(t) => t,
                None => continue,
            },
            _ => continue,
        };
        let nom = if canal == BONJOUR {
            "tenantService"
        } else {
            "ds_default"
        };
        x += &format!(
            "  <message connectionId=\"connection_{nom}\" hostname=\"direct\" \
             ipAddress=\"127.0.0.1\" connName=\"{nom}\" channel=\"{canal}/reply/{}/{}\">{}</message>\n",
            xml(&machine.hote),
            xml(&machine.nom),
            xml(&texte)
        );
    }
    let corps = match x.is_empty() {
        true => "<messages status=\"ok\"/>\n".into(),
        false => format!("<messages status=\"ok\">\n{x}</messages>\n"),
    };
    reponse_xml(StatusCode::OK, corps)
}

/// Messages publies par un client : canal et texte.
fn publies(corps: &str) -> Result<Vec<(String, String)>> {
    let doc = roxmltree::Document::parse(corps).context("Unreadable message")?;
    let l = doc.root_element().children();
    Ok(l.filter(|n| n.has_tag_name("publish"))
        .take(32)
        .map(|n| {
            let canal = n.attribute("channel").unwrap_or_default();
            (canal.to_string(), n.text().unwrap_or_default().to_string())
        })
        .collect())
}

/// `<metric>scName=…, appName=…, event=install, status=ok, reason='', checksum=…`
fn bilan(f: &mut Fiche, texte: &str) -> Result<()> {
    let doc = roxmltree::Document::parse(texte)?;
    let l = doc.descendants().filter(|n| n.has_tag_name("metric"));
    for m in l.take(1000) {
        let m = m.text().unwrap_or_default();
        // La raison est libre : elle s'arrete a l'apostrophe fermante.
        let raison = m.split_once("reason='").map_or("", |(_, r)| r);
        let raison = raison.split_once("', ").map_or(raison, |(r, _)| r);
        let v = |cle: &str| {
            let v = m.split(", ").find_map(|p| p.trim().strip_prefix(cle));
            borner(v.unwrap_or_default())
        };
        let (app, action) = (v("appName="), v("event="));
        if !nom_valide(&app) {
            continue;
        }
        let reussi = v("status=") == "ok";
        if action == "uninstall" && reussi {
            f.faits.remove(&app);
            continue;
        }
        let fait = Fait {
            classe: v("scName="),
            action,
            reussi,
            raison: borner(raison.trim_end_matches('\'')),
            somme: v("checksum="),
            ms: now_millis(),
        };
        f.faits.insert(app, fait);
    }
    Ok(())
}

/// Envoie un paquet : `name=<locataire>:<classe>:<application>`.
async fn livrer(
    State(app): App,
    Query(q): Query<HashMap<String, String>>,
    h: HeaderMap,
) -> Response {
    let vivant = app.deploiement.vivant();
    if !vivant.plan.actif {
        return ferme();
    }
    let nom = q.get("name").map_or("", String::as_str);
    let paquet = || {
        let mut p = nom.splitn(3, ':').skip(1);
        let (c, a) = (p.next()?, p.next()?);
        let c = vivant.plan.classes.iter().find(|x| x.nom == c)?;
        let a = c.applications.iter().find(|x| x.nom == a)?;
        vivant.paquets.get(&a.dossier)
    };
    let Some(p) = paquet() else {
        let t = format!("File: {} does not exist on the server.", borner(nom));
        return refuser(StatusCode::NOT_FOUND, &t);
    };
    let gz = h
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("gzip"));
    let fichier = if gz { p.compresse() } else { p.fichier.clone() };
    let ouvrir = async {
        let f = tokio::fs::File::open(&fichier).await?;
        let taille = f.metadata().await?.len();
        std::io::Result::Ok((f, taille))
    };
    let (f, taille) = match ouvrir.await {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("{} : {e}", fichier.display());
            return refuser(StatusCode::SERVICE_UNAVAILABLE, "The bundle is not ready.");
        }
    };
    let nom = p.fichier.file_name().unwrap_or_default().to_string_lossy();
    let mut r = Response::builder()
        .header(header::CONTENT_TYPE, "octet-stream")
        .header(header::CONTENT_LENGTH, taille)
        .header("File-Name", nom.as_ref());
    if gz {
        r = r.header(header::CONTENT_ENCODING, "gzip");
    }
    let flux = tokio_util::io::ReaderStream::with_capacity(f, 64 << 10);
    r.body(Body::from_stream(flux))
        .unwrap_or_else(|e| refuser(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))
}

// ---------------------------------------------------------------- listes

fn date(ms: i64) -> String {
    locale(ms).format("%a %b %e %H:%M:%S %Y").to_string()
}

fn reglages_json(r: &Reglages) -> Value {
    json!({
        "restartSplunkd": r.relancer,
        "restartSplunkWeb": r.relancer_web,
        "issueReload": r.recharger,
        "restartIfNeeded": r.relancer_si_besoin,
        "stateOnClient": r.etat,
        "excludeFromUpdate": r.exclus.join(","),
    })
}

fn entrees_clients(app: &AppState) -> Vec<Entree> {
    let vivant = app.deploiement.vivant();
    let clients = app.deploiement.clients.lock().unwrap();
    let limite = now_millis() - OUBLI_MS;
    let l = clients.iter().filter(|(_, f)| f.vu > limite);
    l.map(|(id, f)| {
        let m = &f.machine;
        let mut apps = Map::new();
        let mut classes = Map::new();
        for (c, l) in vivant.plan.pour(m) {
            classes.insert(c.nom.clone(), reglages_json(&c.reglages));
            for a in l {
                let somme = vivant.somme(a).map_or("0".into(), |s| s.to_string());
                let e = apps.entry(a.nom.clone()).or_insert_with(|| {
                    let mut e = reglages_json(&a.reglages);
                    let fait = f.faits.get(&a.nom);
                    // Un echec porte la somme du paquet recu, pas la bonne.
                    let fait = fait.filter(|x| !x.reussi || x.somme == somme);
                    let action = fait.map_or("", |x| x.action.as_str());
                    e["action"] = match action {
                        "download" => "Download",
                        "install" => "Install",
                        "uninstall" => "Uninstall",
                        a => a,
                    }
                    .into();
                    let resultat = fait.map(|x| if x.reussi { "Ok" } else { "Fail" });
                    e["result"] = resultat.unwrap_or_default().into();
                    e["failedReason"] = fait.map_or("", |x| x.raison.as_str()).into();
                    e["timestamp"] = fait.map(|x| date(x.ms)).unwrap_or_default().into();
                    e["checksum"] = somme.into();
                    e["serverclasses"] = json!([]);
                    e
                });
                if let Some(l) = e["serverclasses"].as_array_mut() {
                    l.push(c.nom.clone().into());
                }
            }
        }
        // Ce qui n'a pas pu etre retire, et n'est plus demande.
        for (nom, x) in f.faits.iter().filter(|(_, x)| x.action == "uninstall") {
            apps.entry(nom.clone()).or_insert_with(|| {
                json!({
                    "action": "Uninstall",
                    "result": "Fail",
                    "failedReason": x.raison,
                    "timestamp": date(x.ms),
                    "checksum": x.somme,
                    "serverclasses": [x.classe],
                })
            });
        }
        let c = json!({
            "applications": apps,
            "serverClasses": classes,
            "build": f.build,
            "clientName": m.nom,
            "dns": m.dns,
            "guid": m.guid,
            "hostname": m.hote,
            "id": id,
            "instanceId": m.guid,
            "instanceName": f.instance,
            "ip": m.ip,
            "lastPhoneHomeTime": f.vu / 1000,
            "mgmt": f.port,
            "name": m.nom,
            "package": f.paquet,
            "splunkVersion": f.version,
            "utsname": m.systeme,
            ACTIONS: { "remove": "" },
        });
        Entree::systeme(if m.guid.is_empty() { id } else { &m.guid }, c)
    })
    .collect()
}

async fn clients(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, VOIR)?;
    Ok(a.liste(&format!("{RACINE}/clients"), entrees_clients(&app)))
}

async fn client(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, VOIR)?;
    un(
        &a,
        &format!("{RACINE}/clients"),
        entrees_clients(&app),
        &nom,
    )
}

/// Oublie une machine disparue. Elle revient si elle rappelle.
async fn oublier(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, REGLER)?;
    let connue = {
        let mut l = app.deploiement.clients.lock().unwrap();
        let avant = l.len();
        l.retain(|id, f| f.machine.guid != nom && *id != nom);
        l.len() < avant
    };
    app.deploiement.a_garder.store(true, Ordering::SeqCst);
    if !connue {
        return Err(a.inconnu(&nom));
    }
    auditer(&app, &a, "remove_deployment_client", &nom);
    Ok(a.liste(&format!("{RACINE}/clients"), entrees_clients(&app)))
}

fn entrees_classes(app: &AppState, a: &Appel) -> Result<Vec<Entree>, Response> {
    let etc = app.objets.etc();
    let casse = |e: anyhow::Error| panne(a, format!("{e:#}"));
    let arbre = ConfTree::load_etc(etc).map_err(casse)?;
    let conf = arbre.merged(CONF);
    let vivant = app.deploiement.vivant();
    let droit = a.id.can(REGLER);
    let l = vivant.plan.classes.iter().map(|c| {
        let mut e = reglages_json(&c.reglages);
        let stanza = conf.cles(&format!("serverClass:{}", c.nom));
        for liste in ["whitelist", "blacklist"] {
            let mut n = 0;
            for (k, v) in &stanza {
                let numero = k.strip_prefix(liste).and_then(|k| k.strip_prefix('.'));
                let Some(x) = numero.filter(|_| !v.is_empty()) else {
                    continue;
                };
                n += usize::from(x.bytes().all(|c| c.is_ascii_digit()));
                e[*k] = (*v).into();
            }
            e[format!("{liste}-size")] = n.into();
        }
        for k in ["machineTypesFilter", "filterType"] {
            e[k] = stanza.get(k).copied().unwrap_or_default().into();
        }
        e["repositoryLocation"] = c.depot.to_string_lossy().into();
        e["loadTime"] = (vivant.charge / 1000).into();
        if droit {
            e[ACTIONS] = json!({ "edit": "", "remove": "" });
        }
        Entree::systeme(&c.nom, e)
    });
    Ok(l.collect())
}

async fn classes(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, VOIR)?;
    Ok(a.liste(
        &format!("{RACINE}/serverclasses"),
        entrees_classes(&app, &a)?,
    ))
}

async fn classe(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, VOIR)?;
    let l = entrees_classes(&app, &a)?;
    un(&a, &format!("{RACINE}/serverclasses"), l, &nom)
}

fn entrees_applications(app: &AppState, a: &Appel) -> Vec<Entree> {
    let vivant = app.deploiement.vivant();
    let droit = a.id.can(REGLER);
    let mut l: BTreeMap<String, Value> = BTreeMap::new();
    let vide = |nom: &str| {
        let mut e = json!({
            "archive": "", "checksum": "0", "size": "-1", "loadtime": "",
            "restartSplunkd": false, "restartSplunkWeb": false, "issueReload": false,
            "restartIfNeeded": false, "stateOnClient": "enabled", "excludeFromUpdate": "",
            "serverclasses": [],
            // Propre a urbex : faux si une classe la demande sans qu'elle existe.
            "present": vivant.plan.depot.join(nom).is_dir(),
        });
        if droit {
            e[ACTIONS] = json!({ "edit": "" });
        }
        e
    };
    // Avant la premiere classe, le depot est celui par defaut.
    let par_defaut = match vivant.plan.depot.as_os_str().is_empty() {
        true => app.objets.etc().join("deployment-apps"),
        false => vivant.plan.depot.clone(),
    };
    for nom in depot(&par_defaut) {
        l.insert(nom.clone(), vide(&nom));
    }
    for c in &vivant.plan.classes {
        for x in &c.applications {
            let e = l.entry(x.nom.clone()).or_insert_with(|| vide(&x.nom));
            if let (Some(e), Value::Object(r)) = (e.as_object_mut(), reglages_json(&x.reglages)) {
                for (k, v) in r {
                    // Dans plusieurs classes, un seul « oui » suffit.
                    let deja = e.get(&k) == Some(&Value::Bool(true));
                    if !deja {
                        e.insert(k, v);
                    }
                }
            }
            e["present"] = x.dossier.is_dir().into();
            if let Some(p) = vivant.paquets.get(&x.dossier) {
                e["archive"] = p.fichier.to_string_lossy().into();
                e["checksum"] = p.somme.to_string().into();
                e["size"] = p.taille.to_string().into();
                e["loadtime"] = date(vivant.charge).into();
            }
            if let Some(l) = e["serverclasses"].as_array_mut() {
                l.push(c.nom.clone().into());
            }
        }
    }
    l.into_iter().map(|(n, e)| Entree::systeme(n, e)).collect()
}

async fn applications(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, VOIR)?;
    let l = entrees_applications(&app, &a);
    Ok(a.liste(&format!("{RACINE}/applications"), l))
}

async fn application(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, VOIR)?;
    let l = entrees_applications(&app, &a);
    un(&a, &format!("{RACINE}/applications"), l, &nom)
}

fn reponse_config(app: &AppState, a: &Appel) -> Response {
    let v = app.deploiement.vivant();
    let c = json!({
        "disabled": !v.plan.actif,
        "loadTime": v.charge / 1000,
        "repositoryLocation": v.plan.depot.to_string_lossy(),
    });
    let e = Entree::systeme("config", c);
    a.objet(StatusCode::OK, &format!("{RACINE}/config"), e)
}

async fn config(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, VOIR)?;
    Ok(reponse_config(&app, &a))
}

// --------------------------------------------------------------- reglages

/// Fait un changement hors du fil asynchrone, un a la fois.
async fn changer(
    app: Arc<AppState>,
    a: Appel,
    f: impl FnOnce(&AppState, &Appel) -> Reponse + Send + 'static,
) -> Reponse {
    a.exiger(&app, REGLER)?;
    tokio::task::spawn_blocking(move || {
        let _verrou = app.objets.ecriture.lock().unwrap();
        f(&app, &a)
    })
    .await
    .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
}

fn refus(a: &Appel, e: impl std::fmt::Display) -> Response {
    a.erreur(StatusCode::BAD_REQUEST, &e.to_string())
}

/// Relit le depot, apres un changement des applications a distribuer.
async fn recharger(State(app): App, a: Appel) -> Reponse {
    changer(app, a, |app, a| {
        app.deploiement
            .recharger(app.objets.etc())
            .map_err(|e| refus(a, format!("{e:#}")))?;
        auditer(app, a, "reload_deployment_server", "config");
        Ok(reponse_config(app, a))
    })
    .await
}

/// Cles qu'un appel change ; `None` les efface. Donner une entree de l'une des
/// listes remplace les deux, comme Splunk.
fn demandees(a: &Appel, listes: bool) -> Result<BTreeMap<String, Option<String>>> {
    let mut out = BTreeMap::new();
    for (k, v) in &a.params {
        let v = v.trim();
        let numero = ["whitelist.", "blacklist."]
            .iter()
            .find_map(|p| k.strip_prefix(p))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()));
        let connue = match k.as_str() {
            "name" | "output_mode" | "count" | "serverclass" | "unmap" => continue,
            "restartSplunkd" | "restartSplunkWeb" | "issueReload" | "restartIfNeeded"
            | "stateOnClient" | "excludeFromUpdate" => true,
            "machineTypesFilter" | "filterType" => listes,
            _ => listes && numero,
        };
        if !connue {
            bail!("Argument \"{k}\" is not supported by this handler.");
        }
        if v.contains(char::is_control) {
            bail!("Line breaks are not allowed.");
        }
        out.insert(k.clone(), (!v.is_empty()).then(|| v.to_string()));
    }
    Ok(out)
}

fn de_liste(cle: &str) -> bool {
    cle.starts_with("whitelist.") || cle.starts_with("blacklist.")
}

/// Fichier `local` ou se regle une stanza : celui de l'application qui la
/// declare, sinon `system`.
fn fichier_de(app: &AppState, arbre: &ConfTree, stanza: &str) -> PathBuf {
    let d = arbre.application(CONF, stanza);
    let d = d.unwrap_or_else(|| "system".into());
    app.objets.etc().join(d).join("local").join(CONF)
}

/// Change des stanzas, puis recharge. Si la configuration ne se lit plus, tout
/// revient comme avant.
fn ecrire(
    app: &AppState,
    a: &Appel,
    l: &[(PathBuf, String, Option<Cles>)],
) -> Result<(), Response> {
    let casse = |e: anyhow::Error| panne(a, format!("{e:#}"));
    let mut avant: BTreeMap<&PathBuf, Option<Vec<u8>>> = BTreeMap::new();
    for (f, ..) in l {
        let lu = match std::fs::read(f) {
            Ok(o) => Some(o),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(casse(e.into())),
        };
        avant.insert(f, lu);
    }
    let essai = || -> Result<()> {
        for (f, s, cles) in l {
            ecrire_stanza(f, s, cles.as_ref())?;
        }
        app.deploiement.recharger(app.objets.etc())
    };
    let Err(e) = essai() else {
        return Ok(());
    };
    for (f, o) in avant {
        match o {
            Some(o) => std::fs::write(f, o),
            None => std::fs::remove_file(f),
        }
        .map_err(|e| casse(e.into()))?;
    }
    Err(refus(a, format!("{e:#}")))
}

/// La stanza d'un fichier apres un changement.
fn completee(f: &Path, s: &str, neuves: BTreeMap<String, Option<String>>) -> Result<Cles> {
    let mut l = match f.is_file() {
        true => load_conf(f)?.stanzas.remove(s).unwrap_or_default(),
        false => Cles::new(),
    };
    if neuves.keys().any(|k| de_liste(k)) {
        l.retain(|k, _| !de_liste(k));
    }
    for (k, v) in neuves {
        match v {
            Some(v) => drop(l.insert(k, v)),
            None => drop(l.remove(&k)),
        }
    }
    Ok(l)
}

fn arbre(app: &AppState, a: &Appel) -> Result<ConfTree, Response> {
    ConfTree::load_etc(app.objets.etc()).map_err(|e| panne(a, format!("{e:#}")))
}

async fn creer_classe(State(app): App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    changer(app, a, move |app, a| {
        if !nom_valide(&nom) {
            let t = format!(
                "Name \"{nom}\" is invalid.  Acceptable characters are only: letters, numbers, \
                 space, underscore, dash, dot, tilde, and the '@' symbol."
            );
            return Err(refus(a, t));
        }
        let arbre = arbre(app, a)?;
        let conf = arbre.merged(CONF);
        let connues: BTreeSet<&str> = conf.noms().filter_map(stanza_de).map(|s| s.0).collect();
        if connues.contains(nom.as_str()) {
            let t = format!("serverclass={nom} already exists");
            return Err(a.erreur(StatusCode::CONFLICT, &t));
        }
        let stanza = format!("serverClass:{nom}");
        let f = fichier_de(app, &arbre, &stanza);
        let cles = demandees(a, true).map_err(|e| refus(a, e))?;
        let cles = completee(&f, &stanza, cles).map_err(|e| refus(a, format!("{e:#}")))?;
        let mut l = Vec::new();
        if !conf.stanzas.contains_key("global") {
            // Il reste quand la derniere classe part : les clients qui
            // appellent encore retirent alors ce qu'ils en tenaient.
            let ouvert = Cles::from([("disabled".into(), "0".into())]);
            l.push((f.clone(), "global".into(), Some(ouvert)));
        }
        l.push((f, stanza, Some(cles)));
        ecrire(app, a, &l)?;
        auditer(app, a, "create_serverclass", &nom);
        un(
            a,
            &format!("{RACINE}/serverclasses"),
            entrees_classes(app, a)?,
            &nom,
        )
    })
    .await
}

async fn regler_classe(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    changer(app, a, move |app, a| {
        let arbre = arbre(app, a)?;
        let stanza = format!("serverClass:{nom}");
        if !arbre.merged(CONF).stanzas.contains_key(&stanza) {
            return Err(a.inconnu(&nom));
        }
        let f = fichier_de(app, &arbre, &stanza);
        let cles = demandees(a, true).map_err(|e| refus(a, e))?;
        let cles = completee(&f, &stanza, cles).map_err(|e| refus(a, format!("{e:#}")))?;
        ecrire(app, a, &[(f, stanza, Some(cles))])?;
        auditer(app, a, "edit_serverclass", &nom);
        un(
            a,
            &format!("{RACINE}/serverclasses"),
            entrees_classes(app, a)?,
            &nom,
        )
    })
    .await
}

/// Fichiers `local` qui declarent une stanza ; une erreur si elle est livree
/// avec une application.
fn effacable(
    app: &AppState,
    a: &Appel,
    arbre: &ConfTree,
    stanza: &str,
) -> Result<Vec<(PathBuf, String, Option<Cles>)>, Response> {
    let l = arbre.declarations(CONF, stanza).into_iter();
    l.map(|f| {
        let local = f.parent().is_some_and(|d| d.ends_with("local"));
        match local {
            true => Ok((app.objets.etc().join(f), stanza.to_string(), None)),
            false => Err(refus(
                a,
                format!(
                    "[{stanza}] comes from {}: it cannot be removed here.",
                    f.display()
                ),
            )),
        }
    })
    .collect()
}

async fn retirer_classe(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    changer(app, a, move |app, a| {
        let arbre = arbre(app, a)?;
        let conf = arbre.merged(CONF);
        let siennes = conf
            .noms()
            .filter(|s| stanza_de(s).is_some_and(|(c, _)| c == nom));
        let mut l = Vec::new();
        for s in siennes {
            l.extend(effacable(app, a, &arbre, s)?);
        }
        if l.is_empty() {
            return Err(a.inconnu(&nom));
        }
        ecrire(app, a, &l)?;
        auditer(app, a, "remove_serverclass", &nom);
        Ok(a.liste(&format!("{RACINE}/serverclasses"), entrees_classes(app, a)?))
    })
    .await
}

/// Range une application dans une classe, l'y regle, ou l'en retire (`unmap`).
async fn regler_application(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    changer(app, a, move |app, a| {
        let classe = a.param("serverclass").to_string();
        if classe.is_empty() {
            return Err(refus(
                a,
                "The following required arguments are missing: serverclass.",
            ));
        }
        let arbre = arbre(app, a)?;
        let conf = arbre.merged(CONF);
        let stanza = format!("serverClass:{classe}");
        if !conf.stanzas.contains_key(&stanza) {
            return Err(refus(a, format!("serverclass={classe} does not exist")));
        }
        let stanza_app = format!("{stanza}:app:{nom}");
        let l = if booleen(a.param("unmap")) {
            let l = effacable(app, a, &arbre, &stanza_app)?;
            if l.is_empty() {
                return Err(a.inconnu(&nom));
            }
            l
        } else {
            let vivant = app.deploiement.vivant();
            let c = vivant.plan.classes.iter().find(|c| c.nom == classe);
            let ici = c.map_or(&vivant.plan.depot, |c| &c.depot).join(&nom);
            if !nom_valide(&nom) || !ici.is_dir() {
                let t = format!(
                    "Application={nom} cannot be loaded, as path={} does not exist.",
                    ici.display()
                );
                return Err(refus(a, t));
            }
            let f = match conf.stanzas.contains_key(&stanza_app) {
                true => fichier_de(app, &arbre, &stanza_app),
                // Elle suit sa classe.
                false => fichier_de(app, &arbre, &stanza),
            };
            let cles = demandees(a, false).map_err(|e| refus(a, e))?;
            let cles = completee(&f, &stanza_app, cles).map_err(|e| refus(a, format!("{e:#}")))?;
            vec![(f, stanza_app, Some(cles))]
        };
        ecrire(app, a, &l)?;
        auditer(app, a, "edit_deployment_app", &format!("{classe}:{nom}"));
        let l = entrees_applications(app, a);
        un(a, &format!("{RACINE}/applications"), l, &nom)
    })
    .await
}

/// Depose une application dans `etc/deployment-apps`, sans l'installer ici.
/// Propre a urbex. Le corps est l'archive ; `update` remplace, en gardant
/// `local`.
async fn deposer(State(app): App, requete: Request) -> Reponse {
    let (tete, corps) = requete.into_parts();
    let a = Appel::from_request(Request::from_parts(tete, Body::empty()), &app).await?;
    a.exiger(&app, REGLER)?;
    let octets: Bytes = axum::body::to_bytes(corps, ARCHIVE_MAX)
        .await
        .map_err(|_| {
            let t = format!("The archive exceeds {} MB.", ARCHIVE_MAX >> 20);
            a.erreur(StatusCode::PAYLOAD_TOO_LARGE, &t)
        })?;
    changer(app, a, move |app, a| {
        let casse = |e: anyhow::Error| panne(a, format!("{e:#}"));
        let atelier = Atelier::ouvrir(app).map_err(casse)?;
        let neuves = atelier.0.join("neuve");
        let nom = archive::deballer(&octets, &neuves, archive::BORNES)
            .map_err(|e| refus(a, format!("{e:#}")))?;
        if !nom_valide(&nom) || nom.starts_with("_splunk") {
            return Err(refus(a, format!("Invalid app name '{nom}'.")));
        }
        let vivant = app.deploiement.vivant();
        let depot = match vivant.plan.depot.as_os_str().is_empty() {
            true => app.objets.etc().join("deployment-apps"),
            false => vivant.plan.depot.clone(),
        };
        let (neuve, posee) = (neuves.join(&nom), depot.join(&nom));
        let connue = posee.is_dir();
        if connue && !booleen(a.param("update")) {
            let t =
                format!("App \"{nom}\" already exists; use the \"update\" argument to replace it.");
            return Err(a.erreur(StatusCode::CONFLICT, &t));
        }
        let ancienne = atelier.0.join("ancienne");
        let poser = || -> Result<()> {
            std::fs::create_dir_all(&depot)?;
            if connue {
                garder(&posee, &neuve)?;
                std::fs::rename(&posee, &ancienne)?;
            }
            if let Err(e) = std::fs::rename(&neuve, &posee) {
                if connue {
                    std::fs::rename(&ancienne, &posee)?;
                }
                return Err(e.into());
            }
            app.deploiement.recharger(app.objets.etc())
        };
        poser().map_err(casse)?;
        auditer(app, a, "upload_deployment_app", &nom);
        let l = entrees_applications(app, a);
        un(a, &format!("{RACINE}/applications"), l, &nom)
    })
    .await
}

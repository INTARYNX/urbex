//! Applications : `etc/apps/<app>`. Une archive s'installe, se met a jour, se
//! coupe et se retire par l'API ; ce que l'application apporte suit aussitot.

pub mod archive;
mod contenu;

use crate::administration::{auditer, reste_gouvernable, SANS_ADMINISTRATEUR};
use crate::api::{guid_neuf, un, AppState};
use crate::objets::{nom_de_fichier, panne, PERSONNE};
use crate::rest::{Appel, Entree, Reponse, ACTIONS};
use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::extract::{FromRequest, Path as AxPath, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use contenu::{arbre_seul, copier, Fiche};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use urbex_core::auth::Comptes;
use urbex_core::bases::Bases;
use urbex_core::config::{
    application_active, booleen, ecrire_stanza, load_conf, ConfTree, ServerSettings,
};
use urbex_core::connaissances::Connaissances;
use urbex_core::kvstore::KvStore;

const CHEMIN: &str = "/services/apps/local";
/// Une archive envoyee dans le corps de l'appel, propre a urbex : Splunk n'en
/// recoit que par son interface web.
const ENVOI: &str = "/services/apps/upload";
const DROIT: &str = "install_apps";
const ARCHIVE_MAX: usize = 128 << 20;

/// Applications qu'urbex remplit lui-meme.
const PROTEGEES: &[&str] = &[
    "search",
    "splunk_app_db_connect",
    "splunk_httpinput",
    "user-prefs",
];

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    let une = format!("{CHEMIN}/{{nom}}");
    let basculer = |active: bool| {
        post(
            move |State(app): App, AxPath(nom): AxPath<String>, a: Appel| {
                changer(app, a, move |app, a| basculer(app, a, &nom, active))
            },
        )
    };
    Router::new()
        .route(CHEMIN, get(lister).post(creer))
        .route(&une, get(lire).post(modifier).delete(retirer))
        .route(&format!("{une}/enable"), basculer(true))
        .route(&format!("{une}/disable"), basculer(false))
        .route(ENVOI, post(envoyer))
}

fn protegee(nom: &str) -> bool {
    PROTEGEES.iter().any(|p| p.eq_ignore_ascii_case(nom))
}

fn dossiers(app: &AppState) -> Vec<String> {
    let l = std::fs::read_dir(app.objets.etc().join("apps"));
    let mut noms: Vec<String> = l
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| nom_de_fichier(n) && app.objets.dossier(n).is_dir())
        .collect();
    noms.sort_by_key(|n| n.to_lowercase());
    noms
}

fn entree(app: &AppState, a: &Appel, nom: &str) -> Entree {
    let dossier = app.objets.dossier(nom);
    let fiche = Fiche::lire(nom, &dossier);
    let coupee = !application_active(&dossier);
    let droit = a.id.can(DROIT);
    let mut actions = json!({});
    if droit {
        actions["edit"] = "".into();
        if !protegee(nom) {
            actions["remove"] = "".into();
            let bascule = if coupee { "enable" } else { "disable" };
            actions[bascule] = format!("/{bascule}").into();
        }
    }
    let mut c = fiche.json();
    c["core"] = protegee(nom).into();
    c["disabled"] = coupee.into();
    c[ACTIONS] = actions;
    c["eai:acl"] = json!({
        "app": "system",
        "owner": PERSONNE,
        "sharing": "app",
        "can_list": true,
        "can_write": droit,
        "modifiable": droit,
        "removable": false,
        "perms": null,
    });
    Entree {
        nom: nom.to_string(),
        proprietaire: PERSONNE.into(),
        app: "system".into(),
        contenu: Some(c),
    }
}

fn entrees(app: &AppState, a: &Appel) -> Vec<Entree> {
    dossiers(app).iter().map(|n| entree(app, a, n)).collect()
}

async fn lister(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(CHEMIN, entrees(&app, &a)))
}

async fn lire(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(&a, CHEMIN, entrees(&app, &a), &nom)
}

/// Fait un changement hors du fil asynchrone, puis regle la collecte HTTP.
async fn changer(
    app: Arc<AppState>,
    a: Appel,
    f: impl FnOnce(&AppState, &Appel) -> Reponse + Send + 'static,
) -> Reponse {
    a.exiger(&app, DROIT)?;
    let suite = app.clone();
    let r = tokio::task::spawn_blocking(move || {
        let _verrou = app.objets.ecriture.lock().unwrap();
        f(&app, &a)
    })
    .await
    .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))?;
    if let Err(e) = suite.hec.appliquer().await {
        tracing::error!("collecte HTTP apres un changement d'application : {e:#}");
    }
    Ok(r)
}

fn refus(a: &Appel, e: impl std::fmt::Display) -> Response {
    a.erreur(StatusCode::BAD_REQUEST, &e.to_string())
}

// ---------------------------------------------------------- installation

/// Dossier de travail, sur le disque des applications : y passer est un
/// simple renommage. Il s'efface avec sa variable.
pub struct Atelier(pub PathBuf);

impl Atelier {
    pub fn ouvrir(app: &AppState) -> Result<Atelier> {
        let d = app.objets.etc().join(".install").join(guid_neuf());
        std::fs::create_dir_all(&d)?;
        Ok(Atelier(d))
    }
}

impl Drop for Atelier {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!("{} : {e}", self.0.display());
        }
        // Reste s'il sert encore.
        let _ = self.0.parent().map(std::fs::remove_dir);
    }
}

/// Refuse une application qu'on ne peut pas poser sous ce nom.
fn verifier_nom(app: &AppState, nom: &str) -> Result<()> {
    if !nom_de_fichier(nom) || !archive::nom_permis(nom) || nom.eq_ignore_ascii_case("system") {
        bail!("Invalid app name '{nom}': use letters, digits, '_', '-' and '.' only.");
    }
    if protegee(nom) {
        bail!("The app '{nom}' belongs to urbex: it cannot be replaced.");
    }
    // Windows confond les casses, pas Linux : deux noms si proches jamais.
    let proche = dossiers(app)
        .into_iter()
        .find(|d| d != nom && d.to_lowercase() == nom.to_lowercase());
    if let Some(d) = proche {
        bail!("The name '{nom}' differs only by its case from the installed app '{d}'.");
    }
    Ok(())
}

/// Installe une archive ; avec `preview`, dit seulement ce qu'elle contient.
fn installer(app: &AppState, a: &Appel, octets: &[u8]) -> Reponse {
    let atelier = Atelier::ouvrir(app).map_err(|e| panne(a, format!("{e:#}")))?;
    let neuves = atelier.0.join("neuve");
    let nom = archive::deballer(octets, &neuves, archive::BORNES)
        .and_then(|nom| verifier_nom(app, &nom).map(|_| nom))
        .map_err(|e| refus(a, format!("{e:#}")))?;
    let (neuve, posee) = (neuves.join(&nom), app.objets.dossier(&nom));
    let connue = posee.is_dir();
    if booleen(a.param("preview")) {
        let mut c = contenu::decrire(&nom, &neuve).map_err(|e| refus(a, format!("{e:#}")))?;
        c["installed_version"] = match connue {
            true => Fiche::lire(&nom, &posee).version.into(),
            false => Value::Null,
        };
        c["installed"] = connue.into();
        return Ok(a.objet(StatusCode::OK, ENVOI, Entree::systeme(nom, c)));
    }
    if connue && !booleen(a.param("update")) {
        let t = format!("App \"{nom}\" already exists; use the \"update\" argument to replace it.");
        return Err(a.erreur(StatusCode::CONFLICT, &t));
    }
    if connue {
        garder(&posee, &neuve).map_err(|e| panne(a, format!("{e:#}")))?;
    }
    remplacer(app, &atelier, &nom, Some(&neuve)).map_err(|e| refus(a, format!("{e:#}")))?;
    auditer(
        app,
        a,
        if connue { "update_app" } else { "install_app" },
        &nom,
    );
    let code = if connue {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok(a.objet(code, CHEMIN, entree(app, a, &nom)))
}

/// Une mise a jour garde ce qui a ete regle sur place : `local`, ses droits,
/// et les tables que l'archive n'apporte pas.
pub fn garder(posee: &Path, neuve: &Path) -> Result<()> {
    let local = neuve.join("local");
    if local.exists() {
        std::fs::remove_dir_all(&local)?;
    }
    copier(&posee.join("local"), &local, true)?;
    let droits = neuve.join("metadata/local.meta");
    match std::fs::remove_file(&droits) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let anciens = posee.join("metadata/local.meta");
    if anciens.is_file() {
        std::fs::create_dir_all(neuve.join("metadata"))?;
        std::fs::copy(anciens, droits)?;
    }
    copier(&posee.join("lookups"), &neuve.join("lookups"), false)
}

/// Renomme un dossier. Sous Windows, un script qui finit le retient un peu.
fn deplacer(de: &Path, vers: &Path) -> Result<()> {
    let mut essais = 25;
    loop {
        match std::fs::rename(de, vers) {
            Err(_) if essais > 0 => essais -= 1,
            r => {
                return r.with_context(|| {
                    format!("The folder {} is in use: nothing was changed", de.display())
                })
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Met un dossier a la place d'une application, ou la retire. Si le serveur ne
/// pourrait plus demarrer ainsi, tout revient comme avant.
fn remplacer(app: &AppState, atelier: &Atelier, nom: &str, neuve: Option<&Path>) -> Result<()> {
    let (posee, ancienne) = (app.objets.dossier(nom), atelier.0.join("ancienne"));
    let connue = posee.is_dir();
    if connue {
        // Ses entrees s'arretent d'abord : elles tiennent ses fichiers.
        let mut sans = ConfTree::load_etc(app.objets.etc())?;
        sans.oublier_application(nom);
        app.entrees.lock().unwrap().appliquer(&sans);
        if let Err(e) = deplacer(&posee, &ancienne) {
            recharger(app)?;
            return Err(e);
        }
    }
    let pose = match neuve {
        Some(n) => std::fs::create_dir_all(app.objets.etc().join("apps"))
            .map_err(anyhow::Error::from)
            .and_then(|_| deplacer(n, &posee)),
        None => Ok(()),
    };
    let Err(e) = pose.and_then(|_| recharger(app)) else {
        return Ok(());
    };
    if posee.is_dir() {
        deplacer(&posee, &atelier.0.join("refusee"))?;
    }
    if connue {
        deplacer(&ancienne, &posee)?;
    }
    recharger(app)?;
    Err(e)
}

/// Relit la configuration : roles, bases, connaissances, tables et entrees.
/// Echoue, sans rien changer, si le serveur ne pourrait plus demarrer avec.
pub fn recharger(app: &AppState) -> Result<()> {
    const REFUS: &str = "This configuration cannot be loaded";
    let etc = app.objets.etc();
    let arbre = ConfTree::load_etc(etc).context(REFUS)?;
    ServerSettings::load(etc, app.store.racine()).context(REFUS)?;
    let mut bases = Bases::charger(etc, &arbre).context(REFUS)?;
    let tables = KvStore::des_applications(etc).context(REFUS)?;
    {
        let lus = Comptes::lire("", &arbre.merged("authorize.conf")).context(REFUS)?;
        let mut comptes = app.comptes.write().unwrap();
        let suivants = comptes.avec_roles(lus.roles);
        if !reste_gouvernable(&suivants) {
            bail!(SANS_ADMINISTRATEUR);
        }
        *comptes = suivants;
    }
    app.changer_annuaires(&arbre);
    app.changer_saml(&arbre);
    {
        let mut courantes = app.contexte.bases.write().unwrap();
        bases.autorite = courantes.autorite.take();
        bases.verifier = courantes.verifier;
        *courantes = bases;
    }
    app.contexte
        .changer_connaissances(Connaissances::lire(&arbre));
    *app.contexte.kvstore.lock().unwrap() = tables;
    app.entrees.lock().unwrap().appliquer(&arbre);
    let releves = arbre.merged("db_inputs.conf");
    app.releveurs.lock().unwrap().appliquer(&releves);
    Ok(())
}

/// Le corps de l'appel est l'archive ; `preview` et `update` sont dans
/// l'adresse. Les droits passent avant la lecture du corps.
async fn envoyer(State(app): App, requete: Request) -> Reponse {
    let (tete, corps) = requete.into_parts();
    let vide = Request::from_parts(tete, Body::empty());
    let a = Appel::from_request(vide, &app).await?;
    a.exiger(&app, DROIT)?;
    let octets = axum::body::to_bytes(corps, ARCHIVE_MAX)
        .await
        .map_err(|_| {
            let t = format!("The archive exceeds {} MB.", ARCHIVE_MAX >> 20);
            a.erreur(StatusCode::PAYLOAD_TOO_LARGE, &t)
        })?;
    changer(app, a, move |app, a| installer(app, a, &octets)).await
}

/// Comme Splunk : `filename=1` installe l'archive `name`, un chemin du
/// serveur ; sinon une application vide est creee.
async fn creer(State(app): App, a: Appel) -> Reponse {
    changer(app, a, |app, a| {
        let nom = a.param("name");
        if nom.is_empty() {
            return Err(refus(
                a,
                "The following required arguments are missing: name.",
            ));
        }
        if booleen(a.param("filename")) {
            let taille = std::fs::metadata(nom).map(|m| (m.is_file(), m.len()));
            return match taille {
                Ok((true, n)) if n <= ARCHIVE_MAX as u64 => {
                    let octets = std::fs::read(nom).map_err(|e| refus(a, e))?;
                    installer(app, a, &octets)
                }
                Ok((true, _)) => Err(refus(
                    a,
                    format!("The archive exceeds {} MB.", ARCHIVE_MAX >> 20),
                )),
                _ => Err(refus(a, format!("The file '{nom}' does not exist."))),
            };
        }
        verifier_nom(app, nom).map_err(|e| refus(a, e))?;
        if app.objets.dossier(nom).is_dir() {
            let t = format!("App \"{nom}\" already exists.");
            return Err(a.erreur(StatusCode::CONFLICT, &t));
        }
        let stanzas = cles_de_la_fiche(a).map_err(|t| refus(a, t))?;
        let poser = || -> Result<()> {
            let atelier = Atelier::ouvrir(app)?;
            let neuve = atelier.0.join(nom);
            let conf = neuve.join("default/app.conf");
            let nues = BTreeMap::from([("is_visible".to_string(), "1".to_string())]);
            ecrire_stanza(&conf, "ui", Some(&nues))?;
            for (stanza, cles) in &stanzas {
                completer(&conf, stanza, cles)?;
            }
            std::fs::create_dir_all(neuve.join("metadata"))?;
            std::fs::write(
                neuve.join("metadata/default.meta"),
                "[]\naccess = read : [ * ], write : [ admin, power ]\n",
            )?;
            remplacer(app, &atelier, nom, Some(&neuve))
        };
        poser().map_err(|e| panne(a, format!("{e:#}")))?;
        auditer(app, a, "create_app", nom);
        Ok(a.objet(StatusCode::CREATED, CHEMIN, entree(app, a, nom)))
    })
    .await
}

type Cles = BTreeMap<String, String>;

/// Stanzas d'`app.conf` que demandent les parametres recus.
fn cles_de_la_fiche(a: &Appel) -> Result<BTreeMap<&'static str, Cles>, String> {
    let mut out: BTreeMap<&'static str, Cles> = BTreeMap::new();
    for (k, v) in &a.params {
        let v = v.trim();
        if v.contains(char::is_control) {
            return Err("Line breaks are not allowed.".into());
        }
        let (stanza, cle, v) = match k.as_str() {
            "name" | "output_mode" | "filename" | "template" | "configured" => continue,
            "label" => ("ui", "label", v.to_string()),
            "visible" => ("ui", "is_visible", u8::from(booleen(v)).to_string()),
            "author" | "description" | "version" => ("launcher", k.as_str(), v.to_string()),
            _ => {
                return Err(format!(
                    "Argument \"{k}\" is not supported by this handler."
                ))
            }
        };
        out.entry(stanza).or_default().insert(cle.into(), v);
    }
    Ok(out)
}

/// Change des cles d'une stanza sans toucher aux autres.
fn completer(fichier: &Path, stanza: &str, cles: &Cles) -> Result<()> {
    let mut l = match fichier.is_file() {
        true => load_conf(fichier)?
            .stanzas
            .remove(stanza)
            .unwrap_or_default(),
        false => Cles::new(),
    };
    l.extend(cles.clone());
    ecrire_stanza(fichier, stanza, Some(&l))
}

/// Refuse une application absente.
fn exiger_posee(app: &AppState, a: &Appel, nom: &str) -> Result<(), Response> {
    match dossiers(app).iter().any(|d| d == nom) {
        true => Ok(()),
        false => Err(a.inconnu(nom)),
    }
}

/// Change la fiche : nom affiche, version, auteur, description, visibilite.
async fn modifier(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    changer(app, a, move |app, a| {
        exiger_posee(app, a, &nom)?;
        let conf = app.objets.dossier(&nom).join("local/app.conf");
        for (stanza, cles) in cles_de_la_fiche(a).map_err(|t| refus(a, t))? {
            completer(&conf, stanza, &cles).map_err(|e| panne(a, format!("{e:#}")))?;
        }
        auditer(app, a, "edit_app", &nom);
        Ok(a.objet(StatusCode::OK, CHEMIN, entree(app, a, &nom)))
    })
    .await
}

/// Coupe une application, ou la remet en service.
fn basculer(app: &AppState, a: &Appel, nom: &str, active: bool) -> Reponse {
    exiger_posee(app, a, nom)?;
    if protegee(nom) {
        let t = format!("The app '{nom}' belongs to urbex: it cannot be disabled.");
        return Err(refus(a, t));
    }
    let dossier = app.objets.dossier(nom);
    let conf = dossier.join("local/app.conf");
    let avant = application_active(&dossier);
    let noter = |active: bool| {
        let etat = if active { "enabled" } else { "disabled" };
        completer(
            &conf,
            "install",
            &Cles::from([("state".into(), etat.into())]),
        )
    };
    noter(active).map_err(|e| panne(a, format!("{e:#}")))?;
    if let Err(e) = recharger(app) {
        let retour = noter(avant).and_then(|_| recharger(app));
        retour.map_err(|e| panne(a, format!("{e:#}")))?;
        return Err(refus(a, format!("{e:#}")));
    }
    let action = if active { "enable_app" } else { "disable_app" };
    auditer(app, a, action, nom);
    Ok(a.objet(StatusCode::OK, CHEMIN, entree(app, a, nom)))
}

/// Retire une application, avec l'accord donne a ses scripts. Les objets
/// prives des comptes restent dans `etc/users`.
async fn retirer(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    changer(app, a, move |app, a| {
        exiger_posee(app, a, &nom)?;
        if protegee(&nom) {
            let t = format!("The app '{nom}' belongs to urbex: it cannot be removed.");
            return Err(refus(a, t));
        }
        let atelier = Atelier::ouvrir(app).map_err(|e| panne(a, format!("{e:#}")))?;
        remplacer(app, &atelier, &nom, None).map_err(|e| refus(a, format!("{e:#}")))?;
        let accord = app.objets.etc().join("system/local/app.conf");
        if accord.is_file() {
            ecrire_stanza(&accord, &format!("urbex:{nom}"), None)
                .map_err(|e| panne(a, format!("{e:#}")))?;
        }
        auditer(app, a, "remove_app", &nom);
        Ok(a.liste(CHEMIN, entrees(app, a)))
    })
    .await
}

/// Vrai si une application regle ce qui n'est lu qu'au demarrage.
fn demande_un_redemarrage(dossier: &Path) -> bool {
    arbre_seul(dossier).is_ok_and(|a| contenu::au_demarrage(&a))
}

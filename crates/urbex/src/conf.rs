//! Fichiers `.conf` par l'API : `configs/conf-<fichier>`, comme chez Splunk.
//! Une configuration que le serveur ne saurait pas relire est refusee, et rien
//! ne change. Un reglage lu seulement au demarrage est retenu, puis annonce par
//! le message `restart_required`.
//!
//! `conf-app`, et les fichiers des bases, ont leurs propres routes.

use crate::administration::auditer;
use crate::api::{un, AppState};
use crate::objets::{nom_de_fichier, panne, PERSONNE};
use crate::rest::{Appel, Entree, Reponse};
use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use urbex_core::annuaire::{self, Strategie};
use urbex_core::bases::federation::{est_splunk, index_de_splunk};
use urbex_core::bases::mongodb::{designee, serveurs};
use urbex_core::config::{booleen, ecrire_stanza, load_conf, ConfFile, ConfTree, ServerSettings};
use urbex_core::connaissances::{decoder, expression_valide};
use urbex_core::deploiement::classes::Plan;
use urbex_core::saml::{self, Fournisseur};
use urbex_core::secrets;

type App = State<Arc<AppState>>;
type Cles = BTreeMap<String, String>;

const DROIT: &str = "admin_all_objects";
const RELANCER: &str = "restart_splunkd";
/// Un secret ne sort jamais du serveur, meme chiffre.
const MASQUE: &str = "********";

/// Fichiers que ces routes montrent et changent.
const FICHIERS: &[&str] = &[
    "alert_actions",
    "authentication",
    "datamodels",
    "db_lookups",
    "db_outputs",
    "distsearch",
    "eventtypes",
    "federated",
    "indexes",
    "inputs",
    "limits",
    "macros",
    "props",
    "server",
    "tags",
    "transforms",
    "web",
];

const FICHES: &str = "/services/properties";

/// Lus une seule fois, au demarrage du serveur.
pub const AU_DEMARRAGE: &[&str] = &["distsearch", "indexes", "limits", "server", "web"];

/// Debuts des cles de `props.conf` appliquees a chaque recherche ; les autres
/// decoupent et datent les evenements, et ne valent qu'au demarrage.
const DE_RECHERCHE: &[&str] = &[
    "auto_kv_json",
    "category",
    "description",
    "disabled",
    "eval-",
    "extract-",
    "fieldalias-",
    "kv_mode",
    "lookup-",
    "pulldown_type",
    "report-",
];

/// Vrai si une cle de `props.conf` ne sert qu'aux recherches.
pub fn de_recherche(cle: &str) -> bool {
    let cle = cle.to_lowercase();
    DE_RECHERCHE.iter().any(|d| cle.starts_with(d))
}

/// Un reglage change depuis le demarrage : fichier, stanza, cle.
type Reglage = (String, String, String);

/// Reglages qui attendent un redemarrage, avec leur valeur au demarrage.
#[derive(Default)]
pub struct Attente(BTreeMap<Reglage, Option<String>>);

impl Attente {
    /// Une valeur remise comme au demarrage n'attend plus rien.
    fn noter(&mut self, r: Reglage, avant: Option<String>, apres: Option<String>) {
        let depart = self.0.entry(r.clone()).or_insert(avant);
        if *depart == apres {
            self.0.remove(&r);
        }
    }
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(FICHES, get(fichiers))
        .route("/services/configs/{fichier}", get(lister).post(creer))
        .route(
            "/services/configs/{fichier}/{nom}",
            get(lire).post(modifier).delete(supprimer),
        )
        .route(&format!("{FICHES}/{{fichier}}/{{nom}}"), post(ecrire))
        .route(MESSAGES, get(messages))
        .route(&format!("{MESSAGES}/{{nom}}"), get(message))
        .route("/services/server/control/restart", post(relancer))
}

fn refus(a: &Appel, t: impl std::fmt::Display) -> Response {
    a.erreur(StatusCode::BAD_REQUEST, &t.to_string())
}

fn chemin(fichier: &str) -> String {
    format!("/services/configs/conf-{fichier}")
}

fn conf_de(fichier: &str) -> String {
    format!("{fichier}.conf")
}

/// Le fichier d'une adresse `conf-<fichier>`.
fn fichier_de<'a>(a: &Appel, morceau: &'a str) -> Result<&'a str, Response> {
    let f = morceau.strip_prefix("conf-").filter(|f| nom_de_fichier(f));
    f.ok_or_else(|| a.inconnu(morceau))
}

fn arbre(app: &AppState, a: &Appel) -> Result<ConfTree, Response> {
    ConfTree::load_etc(app.objets.etc()).map_err(|e| panne(a, format!("{e:#}")))
}

fn secret(cle: &str) -> bool {
    let c = cle.to_lowercase();
    let l = ["password", "pass4symmkey", "secret", "token"];
    l.iter().any(|s| c.contains(s)) && !c.ends_with("_minlength") && !c.starts_with("use")
}

/// Capacite que Splunk demande pour les objets d'une stanza, en plus de celle
/// des fichiers : elle garde son sens par cette autre porte.
fn droit_de(fichier: &str, stanza: &str) -> Option<&'static str> {
    match fichier {
        "authentication" => Some("change_authentication"),
        "indexes" => Some("indexes_edit"),
        "serverclass" => Some("edit_deployment_server"),
        "inputs" => {
            let genre = stanza.split([':', '/']).next().unwrap_or_default();
            match genre {
                "monitor" | "batch" | "WinEventLog" => Some("edit_monitor"),
                "script" => Some("edit_scripted"),
                "tcp" | "tcp-ssl" | "SSL" => Some("edit_tcp"),
                "splunktcp" => Some("edit_splunktcp"),
                "splunktcp-ssl" => Some("edit_splunktcp_ssl"),
                "splunktcptoken" => Some("edit_splunktcp_token"),
                "udp" => Some("edit_udp"),
                "http" => Some("edit_token_http"),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Dossier dont le `local` l'emporte pour cette stanza : `system`, ou
/// `apps/<application>`.
fn dossier_de(arbre: &ConfTree, fichier: &str, nom: &str) -> PathBuf {
    let d = arbre.application(&conf_de(fichier), nom);
    d.unwrap_or_else(|| "system".into())
}

fn local_de(dossier: &Path, fichier: &str) -> PathBuf {
    dossier.join("local").join(conf_de(fichier))
}

fn entree(arbre: &ConfTree, a: &Appel, fichier: &str, conf: &ConfFile, nom: &str) -> Entree {
    let mut c = Map::new();
    for (k, v) in conf.cles(nom) {
        let masque = secret(k) && !v.is_empty();
        c.insert(k.into(), if masque { MASQUE } else { v }.into());
    }
    let ferme = conf.valeur(nom, "disabled").is_some_and(booleen);
    let dossier = dossier_de(arbre, fichier, nom);
    let app = dossier.file_name().unwrap_or_default().to_string_lossy();
    let sharing = if app == "system" { "system" } else { "app" };
    // Une stanza livree avec une application se change, sans se supprimer.
    let retirable = arbre
        .declarations(&conf_de(fichier), nom)
        .iter()
        .all(|f| *f == local_de(&dossier, fichier));
    let droit = a.id.can(DROIT) && droit_de(fichier, nom).is_none_or(|d| a.id.can(d));
    c.insert("disabled".into(), ferme.into());
    c.insert("eai:appName".into(), app.clone().into());
    c.insert("eai:userName".into(), PERSONNE.into());
    c.insert(
        "eai:acl".into(),
        json!({
            "app": app,
            "owner": PERSONNE,
            "sharing": sharing,
            "can_list": true,
            "can_write": droit,
            "modifiable": droit,
            "removable": droit && retirable,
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

fn entrees(app: &AppState, a: &Appel, fichier: &str) -> Result<Vec<Entree>, Response> {
    // Comme chez Splunk, un fichier inconnu est vide.
    if !FICHIERS.contains(&fichier) {
        return Ok(Vec::new());
    }
    let arbre = arbre(app, a)?;
    let conf = arbre.merged(&conf_de(fichier));
    let l = conf.noms().map(|n| entree(&arbre, a, fichier, &conf, n));
    Ok(l.collect())
}

/// Les fichiers que ces routes connaissent, comme `properties` chez Splunk.
async fn fichiers(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, DROIT)?;
    Ok(a.liste(FICHES, FICHIERS.iter().map(|f| Entree::nue(*f)).collect()))
}

async fn lister(State(app): App, AxPath(f): AxPath<String>, a: Appel) -> Reponse {
    a.exiger(&app, DROIT)?;
    let f = fichier_de(&a, &f)?;
    Ok(a.liste(&chemin(f), entrees(&app, &a, f)?))
}

/// Le nom d'une stanza dans une adresse : ses `/` peuvent etre codes deux fois.
fn nom_reel(conf: &ConfFile, nom: String) -> String {
    match conf.stanzas.contains_key(&nom) {
        true => nom,
        false => decoder(&nom),
    }
}

async fn lire(State(app): App, AxPath((f, nom)): AxPath<(String, String)>, a: Appel) -> Reponse {
    a.exiger(&app, DROIT)?;
    let f = fichier_de(&a, &f)?;
    let nom = nom_reel(&arbre(&app, &a)?.merged(&conf_de(f)), nom);
    un(&a, &chemin(f), entrees(&app, &a, f)?, &nom)
}

/// Fait un changement hors du fil asynchrone, puis regle la collecte HTTP.
async fn changer(
    app: Arc<AppState>,
    a: Appel,
    morceau: String,
    f: impl FnOnce(&AppState, &Appel, &str) -> Reponse + Send + 'static,
) -> Reponse {
    a.exiger(&app, DROIT)?;
    let fichier = fichier_de(&a, &morceau)?.to_string();
    if !FICHIERS.contains(&fichier.as_str()) {
        let t = format!("urbex does not read {fichier}.conf, or not through this handler.");
        return Err(refus(&a, t));
    }
    let suite = app.clone();
    let r = tokio::task::spawn_blocking(move || {
        let _verrou = app.objets.ecriture.lock().unwrap();
        f(&app, &a, &fichier)
    })
    .await
    .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))?;
    if let Err(e) = suite.hec.appliquer().await {
        tracing::error!("collecte HTTP apres un changement de configuration : {e:#}");
    }
    Ok(r)
}

async fn creer(State(app): App, AxPath(f): AxPath<String>, a: Appel) -> Reponse {
    changer(app, a, f, |app, a, f| {
        let nom = a.param("name").to_string();
        let interdit = |c: char| c.is_control() || matches!(c, '[' | ']');
        if nom.is_empty() || nom == "default" || nom.len() > 500 {
            return Err(refus(a, "A stanza needs a name, other than 'default'."));
        }
        // Un motif de `props.conf` peut porter une classe de caracteres.
        if nom.contains(interdit) && (f != "props" || nom.contains(char::is_control)) {
            return Err(refus(
                a,
                "Brackets and line breaks are not allowed in a name.",
            ));
        }
        let arbre = arbre(app, a)?;
        if arbre.merged(&conf_de(f)).stanzas.contains_key(&nom) {
            let t = format!("An object with name={nom} already exists");
            return Err(a.erreur(StatusCode::CONFLICT, &t));
        }
        let dossier = match a.espace.app.as_deref() {
            Some("system") => PathBuf::from("system"),
            // `search` existe toujours, meme sans dossier encore.
            None | Some("search") => PathBuf::from("apps/search"),
            Some(x) if nom_de_fichier(x) && app.objets.dossier(x).is_dir() => {
                Path::new("apps").join(x)
            }
            Some(x) => return Err(a.inconnu(x)),
        };
        let cles = cles_recues(app, a, f)?;
        appliquer(app, a, f, &nom, &dossier, |s| {
            *s = Some(cles.into_iter().filter(|(_, v)| !v.is_empty()).collect())
        })?;
        auditer(app, a, "create_conf", &format!("{f}.conf [{nom}]"));
        rendre(app, a, f, &nom, StatusCode::CREATED)
    })
    .await
}

async fn modifier(
    State(app): App,
    AxPath((f, nom)): AxPath<(String, String)>,
    a: Appel,
) -> Reponse {
    changer(app, a, f, move |app, a, f| {
        let arbre = arbre(app, a)?;
        let conf = arbre.merged(&conf_de(f));
        let nom = nom_reel(&conf, nom);
        if nom == "default" || !conf.stanzas.contains_key(&nom) {
            return Err(a.inconnu(&nom));
        }
        let dossier = dossier_de(&arbre, f, &nom);
        let local = local_de(&dossier, f);
        // Ce que vaut une cle sans ce `local`.
        let mut sans = arbre;
        sans.oublier(&local);
        let sans = sans.merged(&conf_de(f));
        let cles = cles_recues(app, a, f)?;
        appliquer(app, a, f, &nom, &dossier, |s| {
            let s = s.get_or_insert_default();
            for (k, v) in cles {
                // Une cle videe revient a sa valeur livree, ou cachee si elle
                // n'etait pas d'ici.
                let dessous = sans.valeur(&nom, &k).is_some_and(|v| !v.is_empty());
                if !v.is_empty() || (dessous && s.remove(&k).is_none()) {
                    s.insert(k, v);
                } else {
                    s.remove(&k);
                }
            }
        })?;
        auditer(app, a, "edit_conf", &format!("{f}.conf [{nom}]"));
        rendre(app, a, f, &nom, StatusCode::OK)
    })
    .await
}

/// `properties/<fichier>/<stanza>` : la seule adresse ou Splunk trouve une
/// stanza dont le nom contient `%2F`, comme les tags d'un chemin.
async fn ecrire(app: App, AxPath((f, nom)): AxPath<(String, String)>, a: Appel) -> Reponse {
    modifier(app, AxPath((format!("conf-{f}"), nom)), a).await
}

async fn supprimer(
    State(app): App,
    AxPath((f, nom)): AxPath<(String, String)>,
    a: Appel,
) -> Reponse {
    changer(app, a, f, move |app, a, f| {
        let arbre = arbre(app, a)?;
        let conf = arbre.merged(&conf_de(f));
        let nom = nom_reel(&conf, nom);
        if nom == "default" || !conf.stanzas.contains_key(&nom) {
            return Err(a.inconnu(&nom));
        }
        let dossier = dossier_de(&arbre, f, &nom);
        let ici = local_de(&dossier, f);
        if arbre.declarations(&conf_de(f), &nom) != [ici] {
            let t = format!("'{nom}' comes with an app: it can be changed, not deleted.");
            return Err(a.erreur(StatusCode::CONFLICT, &t));
        }
        appliquer(app, a, f, &nom, &dossier, |s| *s = None)?;
        auditer(app, a, "delete_conf", &format!("{f}.conf [{nom}]"));
        Ok(a.liste(&chemin(f), entrees(app, a, f)?))
    })
    .await
}

fn rendre(app: &AppState, a: &Appel, f: &str, nom: &str, code: StatusCode) -> Reponse {
    let arbre = arbre(app, a)?;
    let conf = arbre.merged(&conf_de(f));
    Ok(a.objet(code, &chemin(f), entree(&arbre, a, f, &conf, nom)))
}

/// Les cles d'un appel ; un secret masque ne change rien.
fn cles_recues(app: &AppState, a: &Appel, fichier: &str) -> Result<Cles, Response> {
    let mut out = Cles::new();
    for (k, v) in &a.params {
        if matches!(k.as_str(), "name" | "output_mode") || k.starts_with("eai:") {
            continue;
        }
        let permise = |c: char| !c.is_control() && c != '=';
        if k.trim() != k || k.is_empty() || k.starts_with(['#', '[']) || !k.chars().all(permise) {
            return Err(refus(a, format!("Invalid setting name: \"{k}\".")));
        }
        let mut v = v.trim().replace("\r\n", "\n");
        if v.contains(|c: char| c.is_control() && !matches!(c, '\n' | '\t')) {
            return Err(refus(a, format!("Invalid characters in \"{k}\".")));
        }
        if secret(k) && v == MASQUE {
            continue;
        }
        // Les seuls secrets de ces fichiers qu'urbex sait lire chiffres.
        let chiffrable = matches!(
            (fichier, k.as_str()),
            ("alert_actions", "auth_password")
                | ("authentication", "bindDNpassword")
                | ("federated", "password")
        );
        if chiffrable && !v.is_empty() {
            v = secrets::secret(app.objets.etc())
                .and_then(|s| secrets::chiffrer(&s, &v))
                .map_err(|e| panne(a, format!("{e:#}")))?;
        }
        out.insert(k.clone(), v);
    }
    Ok(out)
}

/// Change une stanza du `local` d'un dossier, et relit tout. Si le serveur ne
/// pourrait plus demarrer ainsi, le fichier revient comme avant.
fn appliquer(
    app: &AppState,
    a: &Appel,
    fichier: &str,
    nom: &str,
    dossier: &Path,
    f: impl FnOnce(&mut Option<Cles>),
) -> Result<(), Response> {
    if let Some(d) = droit_de(fichier, nom) {
        a.exiger(app, d)?;
    }
    let casse = |e: anyhow::Error| panne(a, format!("{e:#}"));
    let etc = app.objets.etc();
    let avant = arbre(app, a)?;
    let local = etc.join(local_de(dossier, fichier));
    let ancien = match std::fs::read(&local) {
        Ok(o) => Some(o),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(casse(e.into())),
    };
    let mut stanza = match ancien.is_some() {
        true => load_conf(&local).map_err(casse)?.stanzas.remove(nom),
        false => None,
    };
    f(&mut stanza);
    ecrire_stanza(&local, nom, stanza.as_ref()).map_err(casse)?;
    let essai = || -> Result<ConfTree> {
        let apres = ConfTree::load_etc(etc)?;
        if stanza.is_some() {
            verifier(app, &apres, fichier, nom)?;
        }
        crate::apps::recharger(app)?;
        Ok(apres)
    };
    match essai() {
        Ok(apres) => {
            retenir(app, fichier, nom, &avant, &apres);
            Ok(())
        }
        Err(e) => {
            match ancien {
                Some(o) => std::fs::write(&local, o),
                None => std::fs::remove_file(&local),
            }
            .map_err(|e| casse(e.into()))?;
            crate::apps::recharger(app).map_err(casse)?;
            Err(refus(a, format!("{e:#}")))
        }
    }
}

/// Refuse ce qui serait ecarte en silence, ou empecherait de demarrer.
fn verifier(app: &AppState, arbre: &ConfTree, fichier: &str, nom: &str) -> Result<()> {
    let conf = arbre.merged(&conf_de(fichier));
    let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default().trim();
    let voulu = |cle: &str| match v(cle) {
        "" => Err(anyhow!(
            "The following required arguments are missing: {cle}."
        )),
        v => Ok(v),
    };
    match fichier {
        "authentication" => verifier_connexion(app, arbre, nom)?,
        "serverclass" => drop(Plan::lire(&conf, app.objets.etc())?),
        "inputs" if nom.contains(':') && !nom.starts_with("http:") => {
            app.entrees.lock().unwrap().verifier(arbre, nom)?;
        }
        "props" => {
            for (k, v) in conf.stanzas.get(nom).into_iter().flatten() {
                let expr = match k.as_str() {
                    "LINE_BREAKER"
                    | "TIME_PREFIX"
                    | "BREAK_ONLY_BEFORE"
                    | "MUST_BREAK_AFTER"
                    | "MUST_NOT_BREAK_AFTER"
                    | "FIELD_HEADER_REGEX"
                    | "PREAMBLE_REGEX"
                    | "MISSING_VALUE_REGEX" => v.as_str(),
                    k if k.starts_with("EXTRACT-") => v
                        .rsplit_once(" in ")
                        .filter(|(_, c)| c.chars().all(|c| c.is_alphanumeric() || c == '_'))
                        .map_or(v.as_str(), |(e, _)| e),
                    _ => continue,
                };
                expression_valide(expr.trim()).map_err(|e| anyhow!("{k}: {e}"))?;
            }
        }
        "transforms" => expression_valide(v("REGEX")).map_err(|e| anyhow!("REGEX: {e}"))?,
        "macros" => drop(voulu("definition")?),
        "eventtypes" => drop(voulu("search")?),
        "tags" if !nom.contains('=') => bail!("A tag stanza is named <field>=<value>."),
        "federated" if nom.starts_with("provider://") => {
            match v("type") {
                t if est_splunk(t) => {
                    voulu("hostPort")?;
                    voulu("serviceAccount")?;
                    if v("mode").eq_ignore_ascii_case("transparent") {
                        bail!("The transparent mode is not supported: use mode = standard.");
                    }
                }
                "db" => drop(voulu("connection")?),
                "opensearch" | "elasticsearch" => drop(voulu("hostPort")?),
                "mongodb" => {
                    let l = serveurs(voulu("hostPort")?)?;
                    if l.len() > 1 {
                        voulu("replicaSet")?;
                    }
                }
                t => bail!("The provider type '{t}' is not supported: use splunk, db, opensearch, elasticsearch or mongodb."),
            }
        }
        "indexes" if nom.starts_with("federated:") => {
            let p = voulu("federated.provider")?;
            let connus = arbre.merged("federated.conf");
            if !connus.stanzas.contains_key(&format!("provider://{p}")) {
                bail!("The provider '{p}' does not exist.");
            }
            let d = voulu("federated.dataset")?;
            let genre = connus.valeur(&format!("provider://{p}"), "type").unwrap_or_default();
            if est_splunk(genre) {
                index_de_splunk(d)?;
            } else if genre == "mongodb" {
                designee(d)?;
            } else if !["table:", "index:"].iter().any(|x| d.starts_with(x)) {
                bail!("The dataset must be written table:<table> or index:<pattern>.");
            }
        }
        "web" | "server" => demarrable(app)?,
        _ => {}
    }
    Ok(())
}

/// Refuse un mode de connexion inconnu, et une strategie illisible.
fn verifier_connexion(app: &AppState, arbre: &ConfTree, nom: &str) -> Result<()> {
    let conf = arbre.merged(annuaire::CONF);
    let etc = app.objets.etc();
    if nom == "authentication" {
        let genre = conf.valeur(nom, "authType").unwrap_or("Splunk").trim();
        return match genre.to_lowercase().as_str() {
            "" | "splunk" => Ok(()),
            "ldap" => {
                let l = annuaire::noms(&conf);
                if l.is_empty() {
                    bail!("The following required arguments are missing: authSettings.");
                }
                l.iter()
                    .try_for_each(|n| Strategie::lire(arbre, etc, n).map(drop))
            }
            "saml" => {
                let l = annuaire::noms(&conf);
                let n = l.first().ok_or_else(|| {
                    anyhow!("The following required arguments are missing: authSettings.")
                })?;
                Fournisseur::lire(arbre, etc, n).map(drop)
            }
            _ => bail!(
                "The authentication type '{genre}' is not supported: use Splunk, LDAP or SAML."
            ),
        };
    }
    if let Some(s) = nom.strip_prefix("roleMap_") {
        if nom != saml::ROLES && !conf.stanzas.contains_key(s) {
            bail!("The strategy '{s}' does not exist.");
        }
        return Ok(());
    }
    if conf.valeur(nom, "idpSSOUrl").is_some() || conf.valeur(nom, "entityId").is_some() {
        return Fournisseur::lire(arbre, etc, nom).map(drop);
    }
    // Les autres reglages de Splunk se gardent sans etre lus.
    match conf.valeur(nom, "host").is_some() || annuaire::noms(&conf).iter().any(|n| n == nom) {
        true => Strategie::lire(arbre, etc, nom).map(drop),
        false => Ok(()),
    }
}

/// Donne a un groupe d'annuaire exactement ces roles, dans la stanza
/// `[roleMap_<strategie>]`.
pub fn attribuer(
    app: &AppState,
    a: &Appel,
    strategie: &str,
    groupe: &str,
    roles: &BTreeSet<String>,
) -> Result<(), Response> {
    const F: &str = "authentication";
    let nom = format!("roleMap_{strategie}");
    let _verrou = app.objets.ecriture.lock().unwrap();
    let arbre = arbre(app, a)?;
    let conf = arbre.merged(annuaire::CONF);
    let mut neuves = Cles::new();
    let actuels = conf.cles(&nom);
    let connus: BTreeSet<&str> = actuels.keys().copied().collect();
    for role in connus.into_iter().chain(roles.iter().map(String::as_str)) {
        let v = actuels.get(role).copied().unwrap_or_default();
        let l = v.split(';').map(str::trim).filter(|g| !g.is_empty());
        let mut l: Vec<&str> = l.filter(|g| *g != groupe).collect();
        if roles.contains(role) {
            l.push(groupe);
        }
        neuves.insert(role.to_string(), l.join(";"));
    }
    // La table suit sa strategie quand elle n'existe pas encore.
    let dossier = match conf.stanzas.contains_key(&nom) {
        true => dossier_de(&arbre, F, &nom),
        false => dossier_de(&arbre, F, strategie),
    };
    let mut sans = arbre;
    sans.oublier(&local_de(&dossier, F));
    let sans = sans.merged(annuaire::CONF);
    appliquer(app, a, F, &nom, &dossier, |s| {
        let s = s.get_or_insert_default();
        for (role, l) in neuves {
            let dessous = sans.valeur(&nom, &role);
            if dessous.unwrap_or_default() == l {
                s.remove(&role);
            } else {
                s.insert(role, l);
            }
        }
    })?;
    auditer(app, a, "edit_conf", &format!("{F}.conf [{nom}]"));
    Ok(())
}

/// Refuse une configuration avec laquelle le serveur ne demarrerait pas.
fn demarrable(app: &AppState) -> Result<()> {
    let s = ServerSettings::load(app.objets.etc(), app.store.racine())?;
    let port = s.bind.rsplit_once(':').and_then(|(h, p)| {
        let h = h.trim_matches(['[', ']']);
        (!h.is_empty()).then_some(())?;
        p.parse::<u16>().ok().filter(|p| *p > 0)
    });
    if port.is_none() {
        bail!("mgmtHostPort must be written <address>:<port>.");
    }
    // Le port deja ouvert par ce serveur n'est pas a essayer.
    let actuel = app.adresse.split_once("://").map_or("", |(_, h)| h);
    let numero = |a: &str| a.rsplit_once(':').map(|(_, p)| p.to_string());
    // urbex portable garde les ports qu'il a choisis, quoi que dise le fichier.
    if app.tickets.is_none() && numero(&s.bind) != numero(actuel) {
        std::net::TcpListener::bind(&s.bind)
            .with_context(|| format!("The address {} cannot be used", s.bind))?;
    }
    s.preparer_certificat(app.objets.etc())
}

/// Note ce qui n'aura d'effet qu'au prochain demarrage.
fn retenir(app: &AppState, fichier: &str, nom: &str, avant: &ConfTree, apres: &ConfTree) {
    let (a, b) = (
        avant.merged(&conf_de(fichier)),
        apres.merged(&conf_de(fichier)),
    );
    let concerne = |cle: &str| match fichier {
        "indexes" => !nom.starts_with("federated:"),
        "props" => !de_recherche(cle),
        // Seules les transformations de l'indexation.
        "transforms" => {
            let props = apres.merged("props.conf");
            let mut l = props.stanzas.values().flatten();
            l.any(|(k, v)| {
                (k.starts_with("TRANSFORMS-") || k.starts_with("RULESET-"))
                    && v.split(',').any(|t| t.trim() == nom)
            })
        }
        f => AU_DEMARRAGE.contains(&f),
    };
    let cles = [&a, &b].into_iter().filter_map(|c| c.stanzas.get(nom));
    let mut attente = app.attente.lock().unwrap();
    for cle in cles.flat_map(|s| s.keys()) {
        let lire = |c: &ConfFile| c.get(nom, cle).map(str::to_string);
        let (x, y) = (lire(&a), lire(&b));
        if x != y && concerne(cle) {
            let r = (conf_de(fichier), nom.to_string(), cle.clone());
            attente.noter(r, x, y);
        }
    }
}

// ----------------------------------------------------------- redemarrage

const MESSAGES: &str = "/services/messages";

fn annonces(app: &AppState, a: &Appel) -> Vec<Entree> {
    let attente = app.attente.lock().unwrap();
    if attente.0.is_empty() || !a.id.can(DROIT) {
        return Vec::new();
    }
    let l: Vec<String> = attente
        .0
        .keys()
        .map(|(f, s, c)| format!("{f} [{s}] {c}"))
        .collect();
    let t = format!(
        "The server must be restarted for changes to take effect: {}.",
        l.join(", ")
    );
    let c = json!({ "message": t, "restart_required": t, "severity": "warn" });
    vec![Entree::systeme("restart_required", c)]
}

async fn messages(State(app): App, a: Appel) -> Reponse {
    Ok(a.liste(MESSAGES, annonces(&app, &a)))
}

async fn message(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    un(&a, MESSAGES, annonces(&app, &a), &nom)
}

/// Arrete proprement le serveur, puis le relance avec la meme commande.
async fn relancer(State(app): App, a: Appel) -> Reponse {
    a.exiger(&app, RELANCER)?;
    let suite = app.clone();
    tokio::task::spawn_blocking(move || demarrable(&suite))
        .await
        .map_err(|e| panne(&a, e))?
        .map_err(|e| refus(&a, format!("{e:#}")))?;
    auditer(&app, &a, "restart_splunkd", "server");
    let relance = app.relance.clone();
    tokio::spawn(async move {
        // Le temps de repondre.
        tokio::time::sleep(Duration::from_millis(500)).await;
        relance.notify_one();
    });
    Ok(a.liste("/services/server/control", Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn une_valeur_remise_n_attend_plus_de_redemarrage() {
        let r = || ("server.conf".into(), "general".into(), "serverName".into());
        let t = |s: &str| Some(s.to_string());
        let mut a = Attente::default();
        a.noter(r(), t("a"), t("b"));
        a.noter(r(), t("b"), t("c"));
        assert_eq!(a.0.get(&r()), Some(&t("a")));
        a.noter(r(), t("c"), t("a"));
        assert!(a.0.is_empty());
    }

    #[test]
    fn les_secrets_se_reconnaissent_a_leur_nom() {
        for c in ["auth_password", "pass4SymmKey", "token", "sslPassword"] {
            assert!(secret(c), "{c}");
        }
        for c in ["pass4SymmKey_minLength", "useACK", "TRUNCATE"] {
            assert!(!secret(c), "{c}");
        }
    }
}

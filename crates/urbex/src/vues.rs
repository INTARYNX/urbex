//! Vues `data/ui/views/*.xml`, et leur partage. Une vue privee est dans
//! `etc/users/<compte>/<application>/local`, une vue partagee dans
//! `etc/apps/<application>`, avec ses droits dans `metadata/local.meta`.

use crate::api::AppState;
use crate::objets::{interdit, nom_de_fichier, panne, Objets, PERSONNE};
use crate::rest::{encoder, Appel, Entree, Reponse};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use urbex_core::config::ecrire_stanza;
use urbex_core::metadata::{permis, Acces, Metadata};

const DOSSIER: &str = "data/ui/views";
const CHEMIN: &str = "/services/data/ui/views";

type App = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    let une = format!("{CHEMIN}/{{name}}");
    Router::new()
        .route(CHEMIN, get(lister).post(creer))
        .route(&une, get(lire).post(modifier).delete(supprimer))
        .route(&format!("{une}/acl"), post(partager).get(lire_droits))
}

struct Vue {
    nom: String,
    app: String,
    proprietaire: String,
    /// `None` : privee.
    partage: Option<Partage>,
    /// Privee, elle garde les droits de son dernier partage.
    gardes: Option<Acces>,
    /// Fichier d'ou elle est lue.
    fichier: PathBuf,
}

struct Partage {
    acces: Acces,
    global: bool,
    /// Livree avec l'application : elle ne peut ni se supprimer ni devenir privee.
    livree: bool,
    /// Roles qui ecrivent dans l'application.
    ecrivains: BTreeSet<String>,
}

fn stanza(nom: &str) -> String {
    format!("views/{}", encoder(nom))
}

fn balise_label(xml: &str) -> Option<String> {
    let debut = xml.find("<label>")? + "<label>".len();
    let fin = debut + xml[debut..].find("</label>")?;
    Some(
        xml[debut..fin]
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

fn admin(a: &Appel) -> bool {
    a.id.can("admin_all_objects")
}

/// Splunk rend une liste vide sous la forme `[""]`.
fn liste(roles: &BTreeSet<String>) -> Vec<&str> {
    match roles.is_empty() {
        true => vec![""],
        false => roles.iter().map(String::as_str).collect(),
    }
}

impl Vue {
    /// Droits du partage, ou ceux qu'une vue privee a gardes.
    fn acces(&self) -> Option<&Acces> {
        self.partage
            .as_ref()
            .map_or(self.gardes.as_ref(), |p| Some(&p.acces))
    }

    /// Le compte modifie cette vue. Une vue privee visible est la sienne, ou
    /// celle d'un autre pour un administrateur.
    fn modifiable(&self, a: &Appel) -> bool {
        self.partage.as_ref().is_none_or(|p| {
            admin(a)
                || self.proprietaire == a.id.username
                || permis(&p.acces.ecrire, &a.id.tous_les_roles)
        })
    }

    /// Le compte peut partager dans cette application.
    fn partageable(&self, a: &Appel, objets: &Objets) -> bool {
        let app = match &self.partage {
            Some(p) => p.ecrivains.clone(),
            None => {
                Metadata::charger(&objets.dossier(&self.app))
                    .acces("")
                    .ecrire
            }
        };
        self.modifiable(a) && (admin(a) || permis(&app, &a.id.tous_les_roles))
    }

    fn acl(&self, a: &Appel, objets: &Objets) -> Value {
        let modifiable = self.modifiable(a);
        let partageable = self.partageable(a, objets);
        let retirable = self.partage.as_ref().is_none_or(|p| !p.livree);
        json!({
            "app": self.app,
            "can_change_perms": modifiable,
            "can_list": true,
            "can_share_app": partageable,
            "can_share_global": partageable,
            "can_share_user": modifiable && retirable && self.proprietaire != PERSONNE,
            "can_write": modifiable,
            "modifiable": modifiable,
            "owner": self.proprietaire,
            "perms": self.acces().map(|x| json!({
                "read": liste(&x.lire),
                "write": liste(&x.ecrire),
            })),
            "removable": modifiable && retirable,
            "sharing": match &self.partage {
                None => "user",
                Some(p) if p.global => "global",
                Some(_) => "app",
            },
        })
    }

    fn entree(&self, a: &Appel, objets: &Objets, complete: bool) -> Option<Entree> {
        let mut contenu = json!({ "eai:acl": self.acl(a, objets) });
        if complete {
            let xml = std::fs::read_to_string(&self.fichier).ok()?;
            contenu["label"] = balise_label(&xml)
                .unwrap_or_else(|| self.nom.clone())
                .into();
            contenu["isDashboard"] = true.into();
            contenu["isVisible"] = true.into();
            contenu["disabled"] = false.into();
            contenu["eai:data"] = xml.into();
        }
        Some(Entree {
            nom: self.nom.clone(),
            proprietaire: self.proprietaire.clone(),
            app: self.app.clone(),
            contenu: Some(contenu),
        })
    }
}

fn vues(objets: &Objets, a: &Appel) -> Result<Vec<Vue>, Response> {
    let demandee = a.espace.app.as_deref();
    let mut metas: BTreeMap<String, Metadata> = BTreeMap::new();
    let mut privees: BTreeMap<(String, String), Metadata> = BTreeMap::new();
    let mut out: Vec<Vue> = Vec::new();
    for c in objets.visibles_de(a, None)? {
        let dir = c.dir.join(DOSSIER);
        let mut noms: Vec<String> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".xml").map(str::to_string))
            .collect();
        noms.sort();
        let ici = demandee.is_none_or(|x| x == c.app);
        for nom in noms {
            let deja = out.iter_mut().find(|v| v.nom == nom && v.app == c.app);
            if let Some(v) = deja {
                // La couche `default` vient apres `local`.
                if let Some(p) = &mut v.partage {
                    p.livree = true;
                }
                continue;
            }
            let fichier = dir.join(format!("{nom}.xml"));
            if c.proprietaire != PERSONNE {
                if ici {
                    let meta = privees
                        .entry((c.proprietaire.clone(), c.app.clone()))
                        .or_insert_with(|| {
                            Metadata::charger(&dossier_prive(objets, &c.proprietaire, &c.app))
                        });
                    out.push(Vue {
                        gardes: meta.acces_propre(&stanza(&nom)),
                        nom,
                        app: c.app.clone(),
                        proprietaire: c.proprietaire.clone(),
                        partage: None,
                        fichier,
                    });
                }
                continue;
            }
            let meta = metas
                .entry(c.app.clone())
                .or_insert_with(|| Metadata::charger(&objets.dossier(&c.app)));
            let objet = stanza(&nom);
            let p = Partage {
                acces: meta.acces(&objet),
                global: meta.exporte(&objet),
                livree: c.dir.ends_with("default"),
                ecrivains: meta.acces("").ecrire,
            };
            let proprietaire = meta.proprietaire(&objet).unwrap_or(PERSONNE).to_string();
            let lisible = admin(a)
                || proprietaire == a.id.username
                || permis(&p.acces.lire, &a.id.tous_les_roles);
            if lisible && (ici || p.global) {
                out.push(Vue {
                    nom,
                    app: c.app.clone(),
                    proprietaire,
                    partage: Some(p),
                    gardes: None,
                    fichier,
                });
            }
        }
    }
    // Celles de l'application demandee passent avant les vues globales.
    out.sort_by_key(|v| demandee.is_some_and(|x| x != v.app));
    Ok(out)
}

fn trouver(app: &AppState, a: &Appel, nom: &str) -> Result<Vue, Response> {
    let mut l = vues(&app.objets, a)?.into_iter();
    l.find(|v| v.nom == nom).ok_or_else(|| a.inconnu(nom))
}

fn rendre(app: &AppState, a: &Appel, v: &Vue, code: StatusCode) -> Reponse {
    let e = v.entree(a, &app.objets, true);
    Ok(a.objet(code, CHEMIN, e.ok_or_else(|| a.inconnu(&v.nom))?))
}

async fn lister(State(app): App, a: Appel) -> Reponse {
    let l = vues(&app.objets, &a)?;
    let l = l.iter().filter_map(|v| v.entree(&a, &app.objets, true));
    Ok(a.liste(CHEMIN, l.collect()))
}

async fn lire(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    rendre(&app, &a, &trouver(&app, &a, &nom)?, StatusCode::OK)
}

fn ecrire(app: &AppState, a: &Appel, nom: &str, dir: &Path, code: StatusCode) -> Reponse {
    let Some(xml) = a.params.get("eai:data") else {
        return Err(manque(a, "eai:data"));
    };
    {
        let _verrou = app.objets.ecriture.lock().unwrap();
        let temporaire = dir.join(format!("{nom}.tmp"));
        std::fs::create_dir_all(dir)
            .and_then(|_| std::fs::write(&temporaire, xml))
            .and_then(|_| std::fs::rename(&temporaire, dir.join(format!("{nom}.xml"))))
            .map_err(|e| panne(a, e))?;
    }
    rendre(app, a, &trouver(app, a, nom)?, code)
}

fn manque(a: &Appel, nom: &str) -> Response {
    a.erreur(
        StatusCode::BAD_REQUEST,
        &format!("The following required arguments are missing: {nom}."),
    )
}

async fn creer(State(app): App, a: Appel) -> Reponse {
    let nom = a.param("name").to_string();
    if !nom_de_fichier(&nom) {
        return Err(a.erreur(
            StatusCode::BAD_REQUEST,
            "The view name must contain only letters, digits, '_', '-' or '.'.",
        ));
    }
    let dir = app.objets.cible(&a)?.dir.join(DOSSIER);
    if dir.join(format!("{nom}.xml")).exists() {
        return Err(existe(&a, &nom));
    }
    ecrire(&app, &a, &nom, &dir, StatusCode::CREATED)
}

fn existe(a: &Appel, nom: &str) -> Response {
    a.erreur(
        StatusCode::CONFLICT,
        &format!("Unable to create view with name '{nom}'. A view with that name already exists."),
    )
}

/// Vrai si l'appel vise les objets partages : `/servicesNS/nobody/...`.
fn vise_les_partagees(a: &Appel) -> bool {
    a.espace.compte.as_deref() == Some(PERSONNE)
}

async fn modifier(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let v = trouver(&app, &a, &nom)?;
    let dir = match v.partage {
        None => v
            .fichier
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default(),
        Some(_) if vise_les_partagees(&a) => {
            if !v.modifiable(&a) {
                return Err(interdit(&a));
            }
            app.objets.dossier(&v.app).join("local").join(DOSSIER)
        }
        // Dans l'espace d'un compte, il en fait sa propre version.
        Some(_) => app.objets.cible(&a)?.dir.join(DOSSIER),
    };
    ecrire(&app, &a, &nom, &dir, StatusCode::OK)
}

async fn supprimer(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let v = trouver(&app, &a, &nom)?;
    if let Some(p) = &v.partage {
        if !vise_les_partagees(&a) {
            return Err(a.inconnu(&nom));
        }
        if !v.modifiable(&a) || p.livree {
            return Err(interdit(&a));
        }
    }
    let _verrou = app.objets.ecriture.lock().unwrap();
    std::fs::remove_file(&v.fichier).map_err(|e| panne(&a, e))?;
    oublier(&app.objets, &v).map_err(|e| panne(&a, e))?;
    Ok(a.liste(CHEMIN, Vec::new()))
}

fn dossier_prive(objets: &Objets, compte: &str, app: &str) -> PathBuf {
    objets.etc().join("users").join(compte).join(app)
}

fn droits_locaux(dossier: &Path) -> PathBuf {
    dossier.join("metadata/local.meta")
}

fn oublier(objets: &Objets, v: &Vue) -> anyhow::Result<()> {
    let f = droits_locaux(&match v.partage {
        Some(_) => objets.dossier(&v.app),
        None => dossier_prive(objets, &v.proprietaire, &v.app),
    });
    if f.is_file() {
        ecrire_stanza(&f, &stanza(&v.nom), None)?;
    }
    Ok(())
}

fn rendre_droits(app: &AppState, a: &Appel, v: &Vue) -> Reponse {
    let e = v.entree(a, &app.objets, false);
    Ok(a.objet(StatusCode::OK, CHEMIN, e.ok_or_else(|| a.inconnu(&v.nom))?))
}

async fn lire_droits(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    rendre_droits(&app, &a, &trouver(&app, &a, &nom)?)
}

/// `sharing`, `owner`, `perms.read`, `perms.write` : deplace la vue et ecrit
/// ses droits.
async fn partager(State(app): App, AxPath(nom): AxPath<String>, a: Appel) -> Reponse {
    let refus = |t: String| a.erreur(StatusCode::BAD_REQUEST, &t);
    let v = trouver(&app, &a, &nom)?;
    if !v.modifiable(&a) {
        return Err(interdit(&a));
    }
    for requis in ["owner", "sharing"] {
        if a.param(requis).is_empty() {
            return Err(manque(&a, requis));
        }
    }
    let partage = a.param("sharing");
    let proprietaire = a.param("owner").to_string();
    if !matches!(partage, "user" | "app" | "global") {
        return Err(refus(format!("Invalid sharing: '{partage}'.")));
    }
    if proprietaire != v.proprietaire {
        // Donner un objet, ou prendre celui d'un autre.
        if !admin(&a) {
            return Err(interdit(&a));
        }
        let connu = app
            .comptes
            .read()
            .unwrap()
            .comptes
            .contains_key(&proprietaire);
        if !nom_de_fichier(&proprietaire) || !(connu || proprietaire == PERSONNE) {
            return Err(refus(format!("User '{proprietaire}' does not exist.")));
        }
    }
    let mut acces = v.acces().cloned();
    let recus = ["perms.read", "perms.write"].map(|k| a.params.get(k));
    if recus.iter().any(Option::is_some) {
        if partage == "user" {
            return Err(refus("A private object has no permissions.".into()));
        }
        let connus = app.comptes.read().unwrap();
        let lire = |t: Option<&String>| -> Result<Option<BTreeSet<String>>, Response> {
            let Some(t) = t else { return Ok(None) };
            let l = t.split(',').map(str::trim).filter(|r| !r.is_empty());
            let l: BTreeSet<String> = l.map(str::to_string).collect();
            match l
                .iter()
                .find(|r| *r != "*" && !connus.roles.contains_key(*r))
            {
                Some(r) => Err(refus(format!("Role '{r}' does not exist."))),
                None => Ok(Some(l)),
            }
        };
        let [r, w] = [lire(recus[0])?, lire(recus[1])?];
        let avant = acces
            .unwrap_or_else(|| Metadata::charger(&app.objets.dossier(&v.app)).acces(&stanza(&nom)));
        acces = Some(Acces {
            lire: r.unwrap_or(avant.lire),
            ecrire: w.unwrap_or(avant.ecrire),
        });
    }

    let objets = &app.objets;
    let dossier = match partage {
        "user" => {
            if proprietaire == PERSONNE || v.partage.as_ref().is_some_and(|p| p.livree) {
                return Err(refus(format!("The view '{nom}' cannot be private.")));
            }
            dossier_prive(objets, &proprietaire, &v.app)
        }
        _ => {
            // Deja partagee, elle ne change pas de place.
            if v.partage.is_none() && !v.partageable(&a, objets) {
                return Err(interdit(&a));
            }
            objets.dossier(&v.app)
        }
    };
    let dir = dossier.join("local").join(DOSSIER);
    let fichier = dir.join(format!("{nom}.xml"));
    let bouge = partage == "user" || v.partage.is_none();
    {
        let _verrou = objets.ecriture.lock().unwrap();
        let livree = dossier
            .join("default")
            .join(DOSSIER)
            .join(format!("{nom}.xml"));
        if bouge && fichier != v.fichier && (fichier.exists() || livree.exists()) {
            return Err(existe(&a, &nom));
        }
        let faire = || -> anyhow::Result<()> {
            // Les droits d'abord : la vue n'est jamais ouverte plus largement.
            if partage != "user" || acces.is_some() {
                let mut cles = BTreeMap::from([
                    ("owner".to_string(), proprietaire.clone()),
                    (
                        "export".to_string(),
                        if partage == "global" {
                            "system"
                        } else {
                            "none"
                        }
                        .to_string(),
                    ),
                ]);
                cles.extend(acces.as_ref().map(|x| ("access".to_string(), x.texte())));
                ecrire_stanza(&droits_locaux(&dossier), &stanza(&nom), Some(&cles))?;
            }
            if bouge && fichier != v.fichier {
                std::fs::create_dir_all(&dir)?;
                std::fs::rename(&v.fichier, &fichier)?;
            }
            if fichier != v.fichier && bouge {
                oublier(objets, &v)?;
            }
            Ok(())
        };
        faire().map_err(|e| panne(&a, e))?;
    }
    app.audit(
        urbex_core::audit::AuditEvent::new(&a.id.username, "change_permissions", "succeeded")
            .avec("object", format!("{}/{nom}", v.app))
            .avec("sharing", partage),
    );
    // Relue ou elle est maintenant, que l'appelant la voie encore ou non.
    let meta = Metadata::charger(&objets.dossier(&v.app));
    let objet = stanza(&nom);
    let neuve = Vue {
        proprietaire,
        partage: (partage != "user").then(|| Partage {
            acces: meta.acces(&objet),
            global: meta.exporte(&objet),
            livree: v.partage.as_ref().is_some_and(|p| p.livree),
            ecrivains: meta.acces("").ecrire,
        }),
        gardes: acces.filter(|_| partage == "user"),
        fichier: if bouge { fichier } else { v.fichier.clone() },
        ..v
    };
    rendre_droits(&app, &a, &neuve)
}

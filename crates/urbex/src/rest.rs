//! Formes communes de l'API REST de Splunk : appel authentifie, messages et
//! listes d'objets, en Atom par defaut ou en JSON avec `output_mode=json`.

use crate::api::AppState;
use axum::extract::{Form, FromRequest, Query, Request};
use axum::http::{header::CONTENT_TYPE, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use urbex_core::audit::AuditEvent;
use urbex_core::auth::Identity;

pub type Params = HashMap<String, String>;
pub type Reponse = Result<Response, Response>;

/// Espace d'un appel : `/servicesNS/<compte>/<application>`. `-` et
/// `/services` designent tous les espaces visibles.
#[derive(Debug, Clone, Default)]
pub struct Espace {
    pub compte: Option<String>,
    pub app: Option<String>,
}

/// Ramene `/servicesNS/<compte>/<application>/x` a `/services/x`, et garde
/// l'espace demande.
pub async fn lire_espace(mut requete: Request) -> Request {
    let uri = requete.uri();
    let Some(reste) = uri.path().strip_prefix("/servicesNS/") else {
        return requete;
    };
    let mut morceaux = reste.splitn(3, '/');
    let (Some(compte), Some(app), Some(suite)) =
        (morceaux.next(), morceaux.next(), morceaux.next())
    else {
        return requete;
    };
    let nom = |s: &str| (s != "-").then(|| urbex_core::connaissances::decoder(s));
    let espace = Espace {
        compte: nom(compte),
        app: nom(app),
    };
    let requete_uri = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    if let Ok(uri) = format!("/services/{suite}{requete_uri}").parse::<Uri>() {
        *requete.uri_mut() = uri;
        requete.extensions_mut().insert(espace);
    }
    requete
}

/// Un appel authentifie, avec ses parametres d'URL et de formulaire.
pub struct Appel {
    pub id: Identity,
    pub espace: Espace,
    pub params: Params,
}

impl Appel {
    pub fn param(&self, nom: &str) -> &str {
        self.params.get(nom).map_or("", |v| v.trim())
    }

    /// Exige une capacite.
    pub fn exiger(&self, app: &AppState, capacite: &str) -> Result<(), Response> {
        if self.id.can(capacite) {
            return Ok(());
        }
        app.audit(
            AuditEvent::new(&self.id.username, "authorization", "denied")
                .avec("capability", capacite),
        );
        Err(erreur(
            StatusCode::FORBIDDEN,
            &format!(
                "You (user={}) do not have permission to perform this operation (requires capability: {capacite}).",
                self.id.username
            ),
            &self.params,
        ))
    }

    pub fn erreur(&self, code: StatusCode, texte: &str) -> Response {
        erreur(code, texte, &self.params)
    }

    pub fn inconnu(&self, nom: &str) -> Response {
        self.erreur(
            StatusCode::NOT_FOUND,
            &format!("Could not find object id={nom}"),
        )
    }

    /// Liste d'objets : filtre `search`, puis `offset` et `count`.
    pub fn liste(&self, chemin: &str, mut entrees: Vec<Entree>) -> Response {
        if let Some(filtre) = self.params.get("search").filter(|f| !f.is_empty()) {
            entrees.retain(|e| e.correspond(filtre));
        }
        let total = entrees.len();
        let nombre = |nom: &str| self.param(nom).parse::<i64>().ok();
        let debut = nombre("offset").unwrap_or(0).max(0) as usize;
        let par_page = nombre("count").unwrap_or(30).max(0) as usize;
        let garde = if par_page == 0 { usize::MAX } else { par_page };
        let page: Vec<Entree> = entrees.into_iter().skip(debut).take(garde).collect();
        self.rendre(StatusCode::OK, chemin, &page, total, debut, par_page)
    }

    /// Un seul objet.
    pub fn objet(&self, code: StatusCode, chemin: &str, entree: Entree) -> Response {
        self.rendre(code, chemin, &[entree], 1, 0, 30)
    }

    fn rendre(
        &self,
        code: StatusCode,
        chemin: &str,
        entrees: &[Entree],
        total: usize,
        debut: usize,
        par_page: usize,
    ) -> Response {
        let date =
            urbex_core::time::locale(urbex_core::time::now_millis()).format("%Y-%m-%dT%H:%M:%S%:z");
        let version = urbex_core::VERSION;
        if mode(&self.params) == "json" {
            let corps = json!({
                "links": {},
                "origin": chemin,
                "updated": date.to_string(),
                "generator": { "build": "urbex", "version": version },
                "entry": entrees.iter().map(|e| e.json(chemin)).collect::<Vec<_>>(),
                "paging": { "total": total, "perPage": par_page, "offset": debut },
                "messages": [],
            });
            return (code, Json(corps)).into_response();
        }
        let titre = chemin.rsplit('/').next().unwrap_or_default();
        let mut x = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <feed xmlns=\"http://www.w3.org/2005/Atom\" xmlns:s=\"http://dev.splunk.com/ns/rest\" \
             xmlns:opensearch=\"http://a9.com/-/spec/opensearch/1.1/\">\n\
             <title>{titre}</title>\n<id>{chemin}</id>\n<updated>{date}</updated>\n\
             <generator build=\"urbex\" version=\"{version}\"/>\n\
             <author>\n<name>Splunk</name>\n</author>\n\
             <opensearch:totalResults>{total}</opensearch:totalResults>\n\
             <opensearch:itemsPerPage>{par_page}</opensearch:itemsPerPage>\n\
             <opensearch:startIndex>{debut}</opensearch:startIndex>\n<s:messages/>\n",
            titre = xml(titre),
            chemin = xml(chemin),
        );
        for e in entrees {
            e.atom(chemin, &date.to_string(), &mut x);
        }
        x += "</feed>\n";
        (code, [(CONTENT_TYPE, "text/xml; charset=UTF-8")], x).into_response()
    }
}

/// Taille d'un appel, celle d'une archive d'application.
const CORPS_MAX: usize = 128 << 20;

impl FromRequest<Arc<AppState>> for Appel {
    type Rejection = Response;

    async fn from_request(mut requete: Request, app: &Arc<AppState>) -> Result<Self, Response> {
        let mut params: Params = Query::try_from_uri(requete.uri())
            .map(|Query(p)| p)
            .unwrap_or_default();
        // La commande `rest` porte le compte de sa recherche ; un appel du
        // reseau ne peut pas poser d'extension.
        let interne = requete.extensions().get::<Identity>().cloned();
        let id = match interne {
            Some(id) => Some(id),
            None => app.identite(requete.headers()).await,
        };
        let Some(id) = id else {
            return Err(erreur(StatusCode::UNAUTHORIZED, "Unauthorized", &params));
        };
        let espace = requete
            .extensions()
            .get::<Espace>()
            .cloned()
            .unwrap_or_default();
        if requete.method() != Method::GET && est_formulaire(requete.headers()) {
            // Le compte est connu : une recherche peut porter un fichier entier.
            axum::extract::DefaultBodyLimit::max(CORPS_MAX).apply(&mut requete);
            let Form(paires) = Form::<Vec<(String, String)>>::from_request(requete, &())
                .await
                .map_err(IntoResponse::into_response)?;
            for (nom, v) in paires {
                match params
                    .get_mut(&nom)
                    .filter(|_| REPETES.contains(&nom.as_str()))
                {
                    Some(deja) => *deja = format!("{deja};{v}"),
                    None => drop(params.insert(nom, v)),
                }
            }
        }
        Ok(Appel { id, espace, params })
    }
}

/// Parametres qui se repetent : `roles=a&roles=b`.
const REPETES: &[&str] = &[
    "roles",
    "capabilities",
    "imported_roles",
    "indexes",
    "srchIndexesAllowed",
    "srchIndexesDisallowed",
    "srchIndexesDefault",
];

fn est_formulaire(en_tetes: &HeaderMap) -> bool {
    en_tetes
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"))
}

/// Cle du contenu d'un objet ou une route range ses actions ; elle ne sort pas.
pub const ACTIONS: &str = "urbex:actions";
/// Cle du contenu d'un objet dont l'adresse ne finit pas par son nom.
pub const ADRESSE: &str = "urbex:adresse";

/// Un objet d'une liste.
#[derive(Debug, Clone)]
pub struct Entree {
    pub nom: String,
    pub proprietaire: String,
    pub app: String,
    /// Absent pour les objets sans contenu, comme les tags.
    pub contenu: Option<Value>,
}

impl Entree {
    /// Un objet du serveur, sans proprietaire.
    pub fn systeme(nom: impl Into<String>, contenu: Value) -> Entree {
        Entree {
            nom: nom.into(),
            proprietaire: "system".into(),
            app: "system".into(),
            contenu: Some(contenu),
        }
    }

    /// Un nom seul.
    pub fn nue(nom: impl Into<String>) -> Entree {
        Entree {
            contenu: None,
            ..Entree::systeme(nom, Value::Null)
        }
    }

    /// Filtre d'une liste : conditions `champ=motif`, `champ!=motif` ou texte libre,
    /// reliees par `AND` (implicite), `OR`, `NOT` et des parentheses.
    fn correspond(&self, filtre: &str) -> bool {
        let mots = decouper_filtre(filtre);
        let mut reste = mots.as_slice();
        let mut garde = true;
        // Une parenthese fermante en trop separe deux groupes.
        while !reste.is_empty() {
            garde &= self.un_de(&mut reste);
            reste = reste.get(1..).unwrap_or_default();
        }
        garde
    }

    fn un_de(&self, reste: &mut &[String]) -> bool {
        let mut vrai = self.tous(reste);
        while reste.first().is_some_and(|m| m == "OR") {
            *reste = &reste[1..];
            vrai |= self.tous(reste);
        }
        vrai
    }

    fn tous(&self, reste: &mut &[String]) -> bool {
        let mut vrai = true;
        while let Some(mot) = reste.first() {
            match mot.as_str() {
                "OR" | ")" => break,
                "AND" => *reste = &reste[1..],
                _ => vrai &= self.condition(reste),
            }
        }
        vrai
    }

    fn condition(&self, reste: &mut &[String]) -> bool {
        let Some((mot, suite)) = reste.split_first() else {
            return true;
        };
        *reste = suite;
        match mot.as_str() {
            "NOT" => !self.condition(reste),
            "(" => {
                let vrai = self.un_de(reste);
                *reste = reste.get(1..).unwrap_or_default();
                vrai
            }
            _ => self.compare(mot),
        }
    }

    fn compare(&self, mot: &str) -> bool {
        use urbex_core::joker::suit_joker;
        // Un mot entre guillemets est un texte, meme s'il contient `=`.
        let coupe = mot.split_once('=').filter(|_| !mot.starts_with('"'));
        let Some((champ, motif)) = coupe else {
            let motif = format!("*{}*", mot.trim_matches(['*', '"'])).to_lowercase();
            let textes = self.contenu.iter().filter_map(Value::as_object);
            return suit_joker(&self.nom.to_lowercase(), &motif)
                || textes
                    .flat_map(|c| c.values())
                    .filter_map(Value::as_str)
                    .any(|t| suit_joker(&t.to_lowercase(), &motif));
        };
        let (champ, egal) = match champ.strip_suffix('!') {
            Some(c) => (c, false),
            None => (champ, true),
        };
        let motif = motif.trim_matches('"').to_lowercase();
        let acl = self.acl();
        let valeur = match champ {
            "name" | "title" => Some(Value::from(self.nom.clone())),
            c => match c.strip_prefix("eai:acl.") {
                Some(c) => acl.get(c).cloned(),
                None => self.contenu.as_ref().and_then(|v| v.get(c)).cloned(),
            },
        };
        // Un champ absent ne convient ni a `=` ni a `!=`.
        let pareil = match valeur {
            None | Some(Value::Null) => return false,
            Some(Value::Bool(b)) => match motif.as_str() {
                "1" | "t" | "true" | "yes" | "y" | "on" => b,
                "0" | "f" | "false" | "no" | "n" | "off" => !b,
                autre => suit_joker(&u8::from(b).to_string(), autre),
            },
            Some(Value::String(t)) => suit_joker(&t.to_lowercase(), &motif),
            Some(v) => suit_joker(&v.to_string().to_lowercase(), &motif),
        };
        pareil == egal
    }

    /// Droits lus par la route elle-meme, sous la cle `eai:acl` du contenu.
    fn droits(&self) -> Option<&Value> {
        self.contenu.as_ref()?.get("eai:acl")
    }

    /// Actions que la route offre sur l'objet, et la fin de leur adresse.
    fn actions(&self) -> Vec<(&str, &str)> {
        let l = self.contenu.as_ref().and_then(|c| c.get(ACTIONS));
        let l = l.and_then(Value::as_object).into_iter().flatten();
        l.map(|(k, v)| (k.as_str(), v.as_str().unwrap_or_default()))
            .collect()
    }

    fn lien(&self, chemin: &str) -> String {
        let fin = format!("/{}", self.nom);
        let base = chemin.strip_suffix(&fin).unwrap_or(chemin);
        let mut base = base.to_string();
        if let (Some(d), Some(suite)) = (self.droits(), base.strip_prefix("/services/")) {
            // Une vue partagee s'adresse chez `nobody`, quel que soit son proprietaire.
            let compte = match d["sharing"] == "user" {
                true => &self.proprietaire,
                false => crate::objets::PERSONNE,
            };
            base = format!(
                "/servicesNS/{}/{}/{suite}",
                encoder(compte),
                encoder(&self.app)
            );
        }
        let nom = self.contenu.as_ref().and_then(|c| c.get(ADRESSE)?.as_str());
        format!("{base}/{}", encoder(nom.unwrap_or(&self.nom)))
    }

    fn acl(&self) -> Value {
        if let Some(d) = self.droits() {
            return d.clone();
        }
        let partage = match self.proprietaire.as_str() {
            "system" => "system",
            "nobody" => "app",
            _ => "user",
        };
        json!({
            "app": self.app,
            "owner": self.proprietaire,
            "sharing": partage,
            "can_list": true,
            "can_write": true,
            "modifiable": true,
            "removable": partage == "user",
            "perms": null,
        })
    }

    fn json(&self, chemin: &str) -> Value {
        let lien = self.lien(chemin);
        let mut o = Map::new();
        o.insert("name".into(), self.nom.clone().into());
        o.insert("id".into(), lien.clone().into());
        o.insert("updated".into(), "1970-01-01T00:00:00+00:00".into());
        if let Some(c) = &self.contenu {
            let mut liens = json!({ "alternate": lien, "list": lien });
            for (action, suite) in self.actions() {
                liens[action] = format!("{lien}{suite}").into();
            }
            o.insert("links".into(), liens);
            o.insert("author".into(), self.proprietaire.clone().into());
            o.insert("acl".into(), self.acl());
            let mut c = c.clone();
            if self.droits().is_some() {
                c["eai:acl"] = Value::Null;
            }
            if let Some(c) = c.as_object_mut() {
                c.remove(ACTIONS);
                c.remove(ADRESSE);
            }
            o.insert("content".into(), c);
        }
        o.into()
    }

    fn atom(&self, chemin: &str, date: &str, x: &mut String) {
        let lien = xml(&self.lien(chemin));
        *x += &format!(
            "<entry>\n<title>{}</title>\n<id>{lien}</id>\n<updated>{date}</updated>\n",
            xml(&self.nom)
        );
        if let Some(c) = &self.contenu {
            *x += &format!(
                "<link href=\"{lien}\" rel=\"alternate\"/>\n<author>\n<name>{}</name>\n</author>\n\
                 <link href=\"{lien}\" rel=\"list\"/>\n",
                xml(&self.proprietaire)
            );
            for (action, suite) in self.actions() {
                *x += &format!("<link href=\"{lien}{suite}\" rel=\"{action}\"/>\n");
            }
            *x += "<content type=\"text/xml\">\n";
            let mut c = c.clone();
            if let Some(c) = c.as_object_mut() {
                c.remove(ACTIONS);
                c.remove(ADRESSE);
            }
            c["eai:acl"] = self.acl();
            atom_valeur(&c, x);
            *x += "</content>\n";
        }
        *x += "</entry>\n";
    }
}

/// Une valeur JSON en `s:dict` et `s:list`.
fn atom_valeur(v: &Value, x: &mut String) {
    match v {
        Value::Null => {}
        Value::Bool(b) => *x += if *b { "1" } else { "0" },
        Value::Number(n) => *x += &n.to_string(),
        Value::String(s) => *x += &xml(s),
        Value::Array(l) => {
            *x += "<s:list>";
            for v in l {
                *x += "<s:item>";
                atom_valeur(v, x);
                *x += "</s:item>";
            }
            *x += "</s:list>";
        }
        Value::Object(o) => {
            *x += "<s:dict>\n";
            for (k, v) in o {
                *x += &format!("<s:key name=\"{}\">", xml(k));
                atom_valeur(v, x);
                *x += "</s:key>\n";
            }
            *x += "</s:dict>";
        }
    }
}

/// Texte echappe comme le fait l'API : l'apostrophe reste telle quelle.
pub fn xml(t: &str) -> String {
    crate::rendu::xml(t).replace("&apos;", "'")
}

/// Encode un nom pour le chemin d'une URL.
pub fn encoder(nom: &str) -> String {
    nom.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn mode(params: &Params) -> &str {
    params.get("output_mode").map_or("xml", String::as_str)
}

pub fn message(code: StatusCode, genre: &str, texte: &str, params: &Params) -> Response {
    if mode(params) == "json" {
        return (
            code,
            Json(json!({ "messages": [{ "type": genre, "text": texte }] })),
        )
            .into_response();
    }
    let corps = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<response>\n  <messages>\n    \
         <msg type=\"{genre}\">{}</msg>\n  </messages>\n</response>\n",
        xml(texte)
    );
    (code, [(CONTENT_TYPE, "text/xml; charset=UTF-8")], corps).into_response()
}

/// Mots d'un filtre : les parentheses se detachent, les guillemets gardent les espaces.
fn decouper_filtre(filtre: &str) -> Vec<String> {
    let mut mots = Vec::new();
    let mut mot = String::new();
    let mut cite = false;
    for c in filtre.chars() {
        if c == '"' {
            cite = !cite;
        }
        if cite || !(c.is_whitespace() || c == '(' || c == ')') {
            mot.push(c);
            continue;
        }
        if !mot.is_empty() {
            mots.push(std::mem::take(&mut mot));
        }
        if !c.is_whitespace() {
            mots.push(c.to_string());
        }
    }
    if !mot.is_empty() {
        mots.push(mot);
    }
    mots
}

pub fn erreur(code: StatusCode, texte: &str, params: &Params) -> Response {
    message(code, "ERROR", texte, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_filtre_accepte_un_joker() {
        let e = Entree::systeme("front_a", json!({ "description": "x", "disabled": false }));
        assert!(e.correspond("name=front_*"));
        assert!(!e.correspond("name=autre"));
        assert!(e.correspond("description=\"x\""));
        assert!(e.correspond("disabled=0"));
        assert!(!e.correspond("absent=1"));
    }

    // Regles relevees sur la liste des vues de Splunk 10.9.
    #[test]
    fn le_filtre_combine_des_conditions() {
        let e = Entree::systeme(
            "zz_a",
            json!({ "isDashboard": true, "label": "Simple XML" }),
        );
        for oui in [
            "isDashboard=1 name=zz*",
            "(isDashboard=true AND label=simple*)",
            "isDashboard=0 OR name=zz_a",
            "NOT (isDashboard=1 name=b)",
            "NOT absent=1",
            "label!=autre",
            "label=\"simple xml\"",
            "simple xml",
            "\"simple xml\"",
            "eai:acl.sharing=system",
        ] {
            assert!(e.correspond(oui), "{oui}");
        }
        for non in [
            "isDashboard=1 name=b",
            "isDashboard!=1",
            "NOT isDashboard=yes",
            "absent!=1",
            "isDashboard=1 (name=b OR name=c)",
            "isDashboard=1 introuvable",
            "()) name=b",
        ] {
            assert!(!e.correspond(non), "{non}");
        }
    }

    #[test]
    fn un_nom_est_encode_dans_son_lien() {
        let e = Entree::systeme("a/b c", json!({}));
        assert_eq!(e.lien("/services/x"), "/services/x/a%2Fb%20c");
        assert_eq!(e.lien("/services/x/a/b c"), "/services/x/a%2Fb%20c");
    }

    #[test]
    fn le_contenu_est_rendu_en_dict() {
        let mut x = String::new();
        atom_valeur(&json!({ "a": [1, "<"], "b": true }), &mut x);
        assert_eq!(
            x,
            "<s:dict>\n<s:key name=\"a\"><s:list><s:item>1</s:item><s:item>&lt;</s:item></s:list></s:key>\n<s:key name=\"b\">1</s:key>\n</s:dict>"
        );
    }

    #[tokio::test]
    async fn l_espace_est_retire_du_chemin() {
        let r = Request::builder()
            .uri("/servicesNS/-/search/saved/searches/a%20b?count=0")
            .body(axum::body::Body::empty())
            .unwrap();
        let r = lire_espace(r).await;
        assert_eq!(r.uri(), "/services/saved/searches/a%20b?count=0");
        let e = r.extensions().get::<Espace>().unwrap();
        assert_eq!(
            (e.compte.as_deref(), e.app.as_deref()),
            (None, Some("search"))
        );
    }
}

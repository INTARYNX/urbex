//! Un autre Splunk, ou un autre urbex, par son API de recherche. urbex n'y
//! fait que chercher.

use super::opensearch::adresse;
use crate::http::{HttpClient, HttpResponse};
use crate::langage::{Ligne, Val};
use crate::tls::Confiance;
use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

/// Lignes rendues par appel : Splunk n'en donne pas plus.
const PAGE: usize = 50_000;

/// Champs internes de Splunk, sans usage hors de lui.
const INTERNES: &[&str] = &[
    "_bkt",
    "_cd",
    "_eventtype_color",
    "_kv",
    "_serial",
    "_si",
    "_sourcetype",
    "_subsecond",
    "_tc",
];

/// Un index d'un autre Splunk, sous un nom federe.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Splunk {
    pub fournisseur: String,
    pub hote: String,
    pub port: u16,
    pub ssl: bool,
    /// Autorite du certificat de la source.
    pub autorite: Option<PathBuf>,
    /// Verifier son certificat ; sinon, le reglage du serveur.
    pub verifier: Option<bool>,
    pub compte: String,
    /// Chiffre tant que la source n'est pas ouverte.
    pub mot_de_passe: String,
    /// Application dont les objets de connaissance servent.
    pub application: String,
    /// Index lu la-bas.
    pub index: String,
}

/// Sans le mot de passe.
impl std::fmt::Debug for Splunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Splunk({} {}:{} {})",
            self.fournisseur, self.hote, self.port, self.index
        )
    }
}

/// Ce que l'on demande a la source.
#[derive(Debug, Clone, Default)]
pub struct Demande {
    pub requete: String,
    /// Bornes en millisecondes ; la fin est exclue.
    pub debut: Option<i64>,
    pub fin: Option<i64>,
    /// Fuseau du compte, sous sa forme POSIX.
    pub fuseau: Option<String>,
    /// Vrai pour recevoir tous les champs des evenements.
    pub tous_les_champs: bool,
}

/// Ce qu'elle rend.
#[derive(Debug, Default)]
pub struct Reponse {
    /// Champs, dans l'ordre d'affichage.
    pub champs: Vec<String>,
    pub lignes: Vec<Ligne>,
    /// Evenements lus par la source.
    pub evenements: usize,
    /// Genre et texte de ses messages.
    pub messages: Vec<(String, String)>,
}

pub struct Client {
    http: HttpClient,
    jobs: String,
}

fn formulaire(champs: &[(&str, &str)]) -> String {
    let coder = |(c, v): &(&str, &str)| format!("{c}={}", adresse(v));
    champs.iter().map(coder).collect::<Vec<_>>().join("&")
}

/// Les messages d'une reponse, erreurs comprises.
fn messages(v: &Value) -> Vec<(String, String)> {
    let l = v["messages"].as_array().into_iter().flatten();
    l.filter_map(|m| {
        let texte = m["text"].as_str()?.to_string();
        Some((m["type"].as_str().unwrap_or("INFO").to_string(), texte))
    })
    .collect()
}

fn valeur(champ: &str, v: Value) -> Val {
    match v {
        Value::Null => Val::Nul,
        Value::String(s) => match champ {
            "_time" => crate::langage::heure_iso(&s).unwrap_or(Val::Txt(s)),
            _ => Val::Txt(s),
        },
        Value::Array(l) => Val::liste(l.iter().map(|v| texte(v).into_owned()).collect()),
        v => Val::Txt(v.to_string()),
    }
}

fn texte(v: &Value) -> std::borrow::Cow<'_, str> {
    match v {
        Value::String(s) => s.as_str().into(),
        v => v.to_string().into(),
    }
}

/// Arrete la recherche distante quand on ne la suit plus.
struct Suivi<'a> {
    client: &'a Client,
    chemin: String,
}

impl Drop for Suivi<'_> {
    fn drop(&mut self) {
        // Sans reponse, `auto_cancel` puis `timeout` l'effacent.
        let _ = self.client.http.delete(&self.chemin);
    }
}

impl Client {
    /// `mot_de_passe` : en clair.
    pub fn ouvrir(d: &Splunk, mot_de_passe: &str, confiance: &Confiance) -> Result<Client> {
        let schema = if d.ssl { "https" } else { "http" };
        let mut http = HttpClient::from_url(&format!("{schema}://{}:{}", d.hote, d.port))?
            .with_confiance(confiance);
        // Une recherche se suit par des appels courts.
        http.timeout = Duration::from_secs(60);
        let compte = STANDARD.encode(format!("{}:{mot_de_passe}", d.compte));
        http.entetes
            .push(("Authorization".into(), format!("Basic {compte}")));
        let jobs = format!(
            "/servicesNS/{}/{}/search/jobs",
            adresse(&d.compte),
            adresse(&d.application)
        );
        Ok(Client { http, jobs })
    }

    fn lire(&self, r: HttpResponse) -> Result<Value> {
        let v: Value = serde_json::from_slice(&r.body).unwrap_or_default();
        if !(200..300).contains(&r.status) {
            let raison = messages(&v).into_iter().map(|m| m.1).next();
            bail!(
                "HTTP {}: {}",
                r.status,
                raison.unwrap_or("no detail".into())
            );
        }
        Ok(v)
    }

    /// Execute une recherche et rend toutes ses lignes.
    pub fn chercher(&self, d: &Demande) -> Result<Reponse> {
        self.executer(d).map_err(|e| {
            // Le certificat livre avec Splunk n'est signe par aucune autorite connue.
            match format!("{e:#}").contains("invalid peer certificate") {
                true => {
                    e.context("set sslRootCAPath, or sslVerifyServerCert = false, on the provider")
                }
                false => e,
            }
        })
    }

    fn executer(&self, d: &Demande) -> Result<Reponse> {
        let borne = |t: Option<i64>| t.map(|t| format!("{:.3}", t as f64 / 1000.0));
        let (debut, fin) = (borne(d.debut), borne(d.fin));
        let mut champs = vec![
            ("output_mode", "json"),
            ("exec_mode", "normal"),
            ("search", d.requete.as_str()),
            ("auto_cancel", "60"),
            ("timeout", "60"),
        ];
        champs.extend(debut.as_deref().map(|t| ("earliest_time", t)));
        champs.extend(fin.as_deref().map(|t| ("latest_time", t)));
        champs.extend(d.fuseau.as_deref().map(|f| ("tz", f)));
        champs.extend(d.tous_les_champs.then_some(("rf", "*")));
        let corps = formulaire(&champs);
        let r = self.http.post(
            &self.jobs,
            "application/x-www-form-urlencoded",
            corps.as_bytes(),
        )?;
        let v = self.lire(r)?;
        let sid = v["sid"]
            .as_str()
            .ok_or_else(|| anyhow!("unexpected answer from the source"))?;
        let suivi = Suivi {
            client: self,
            chemin: format!("{}/{}", self.jobs, adresse(sid)),
        };
        let etat = self.attendre(&suivi.chemin)?;
        let messages = messages(&etat);
        if etat["isFailed"] == Value::Bool(true) {
            let grave = messages.iter().find(|m| m.0 == "FATAL");
            let raison = grave.or(messages.first()).map(|m| m.1.as_str());
            bail!("{}", raison.unwrap_or("the remote search failed"));
        }
        let mut out = Reponse {
            evenements: etat["eventCount"].as_u64().unwrap_or(0) as usize,
            messages,
            ..Default::default()
        };
        let total = etat["resultCount"].as_u64().unwrap_or(0) as usize;
        while out.lignes.len() < total {
            let n = self.page(&suivi.chemin, &mut out)?;
            if n == 0 {
                bail!(
                    "the source returned {} rows out of {total}",
                    out.lignes.len()
                );
            }
        }
        Ok(out)
    }

    /// Etat final d'une recherche.
    fn attendre(&self, chemin: &str) -> Result<Value> {
        let mut pause = Duration::from_millis(20);
        loop {
            let r = self.http.get(&format!("{chemin}?output_mode=json"))?;
            let mut v = self.lire(r)?;
            let etat = v["entry"][0]["content"].take();
            if etat["isDone"] == Value::Bool(true) || etat["isFailed"] == Value::Bool(true) {
                return Ok(etat);
            }
            std::thread::sleep(pause);
            pause = (pause * 3 / 2).min(Duration::from_millis(300));
        }
    }

    /// Ajoute les lignes suivantes, et dit combien.
    fn page(&self, chemin: &str, out: &mut Reponse) -> Result<usize> {
        let adresse = format!(
            "{chemin}/results?output_mode=json&count={PAGE}&offset={}",
            out.lignes.len()
        );
        let mut v = self.lire(self.http.get(&adresse)?)?;
        let noms = v["fields"].as_array().into_iter().flatten();
        for nom in noms.filter_map(|f| f["name"].as_str().or(f.as_str())) {
            if !INTERNES.contains(&nom) && !out.champs.iter().any(|c| c == nom) {
                out.champs.push(nom.to_string());
            }
        }
        let Value::Array(lignes) = v["results"].take() else {
            bail!("unexpected answer from the source");
        };
        let n = lignes.len();
        for l in lignes {
            let Value::Object(o) = l else { continue };
            let utiles = o
                .into_iter()
                .filter(|(c, _)| !INTERNES.contains(&c.as_str()));
            out.lignes
                .push(utiles.map(|(c, v)| (c.clone(), valeur(&c, v))).collect());
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn une_ligne_garde_son_heure_et_ses_valeurs() {
        let v = valeur("_time", json!("2026-12-27T18:47:16.500+01:00"));
        assert_eq!(v.f64(), Some(1_798_393_636.5));
        assert_eq!(valeur("_time", json!("hier")).texte(), "hier");
        assert_eq!(valeur("x", json!("")).texte(), "");
        assert!(matches!(valeur("x", json!(["a", "", "b"])), Val::Mv(l) if l == ["a", "", "b"]));
    }

    #[test]
    fn un_formulaire_code_ce_qui_le_couperait() {
        assert_eq!(
            formulaire(&[("search", "a=\"b&c\" | x+1%"), ("rf", "*")]),
            "search=a%3D%22b%26c%22%20%7C%20x%2B1%25&rf=*"
        );
    }
}

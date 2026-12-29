//! OpenSearch et Elasticsearch, par leur API HTTP. urbex n'y fait que lire.

use crate::http::{HttpClient, HttpResponse};
use crate::tls::Confiance;
use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

/// Documents rendus par appel.
const PAGE: usize = 5_000;

/// Un index federe lu dans un moteur de texte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Documents {
    /// Vrai pour tout lire et juger dans urbex, sans filtre de la source.
    pub tout_lire: bool,
    pub fournisseur: String,
    /// `opensearch` ou `elasticsearch`.
    pub genre: String,
    pub hote: String,
    pub port: u16,
    pub ssl: bool,
    /// Autorite du certificat de la source, en plus des autorites publiques.
    pub autorite: Option<PathBuf>,
    /// Stanza d'`identities.conf`, vide pour une source sans compte.
    pub identite: String,
    pub utilisateur: String,
    /// Chiffre tant que la source n'est pas ouverte.
    pub mot_de_passe: String,
    /// Index lus, jokers et virgules compris.
    pub motif: String,
    /// Champs designes ; vides s'ils ne le sont pas.
    pub date: String,
    pub texte: String,
    pub hote_champ: String,
    pub sourcetype: String,
}

/// Ce que la traduction doit savoir d'un champ.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Champ {
    /// Type de la correspondance : `keyword`, `text`, `long`, `date`...
    pub genre: String,
    /// Au-dela, une valeur n'est pas indexee.
    pub limite: Option<usize>,
    /// Sous-champ `keyword` d'un texte, et sa limite.
    pub exact: Option<(String, Option<usize>)>,
    /// L'index ne porte pas la valeur du document telle quelle : elle est
    /// normalisee, remplacee si nulle, ou recoit celles d'un autre champ.
    pub transforme: bool,
}

pub struct Client {
    http: HttpClient,
}

/// Une partie d'adresse : tout ce qui n'est pas simple est code.
pub(super) fn adresse(texte: &str) -> String {
    let mut out = String::new();
    for b in texte.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' | b',' => {
                out.push(b as char)
            }
            b => out += &format!("%{b:02X}"),
        }
    }
    out
}

impl Client {
    /// `mot_de_passe` : en clair.
    pub fn ouvrir(d: &Documents, mot_de_passe: &str, delai: u64) -> Result<Client> {
        let schema = if d.ssl { "https" } else { "http" };
        let mut http = HttpClient::from_url(&format!("{schema}://{}:{}", d.hote, d.port))?;
        http.timeout = Duration::from_secs(delai);
        if let Some(f) = &d.autorite {
            let pem = std::fs::read(f).map_err(|e| anyhow!("{} : {e}", f.display()))?;
            http = http.with_confiance(&Confiance {
                autorite: Some(pem),
                verifier: true,
            });
        }
        if !d.utilisateur.is_empty() {
            let compte = STANDARD.encode(format!("{}:{mot_de_passe}", d.utilisateur));
            http.entetes
                .push(("Authorization".into(), format!("Basic {compte}")));
        }
        Ok(Client { http })
    }

    fn lire_reponse(&self, r: HttpResponse) -> Result<Value> {
        let v: Value = serde_json::from_slice(&r.body).unwrap_or_default();
        if r.status != 200 {
            let raison = v["error"]["root_cause"][0]["reason"]
                .as_str()
                .or_else(|| v["error"]["reason"].as_str())
                .or_else(|| v["error"].as_str());
            bail!("HTTP {}: {}", r.status, raison.unwrap_or("no detail"));
        }
        Ok(v)
    }

    fn envoyer(&self, chemin: &str, corps: &Value) -> Result<Value> {
        let r = self.http.post_json(chemin, &corps.to_string())?;
        self.lire_reponse(r)
    }

    /// Les champs des index lus. Un champ n'y figure que si la recherche peut
    /// compter sur lui dans chacun.
    pub fn champs(&self, motif: &str) -> Result<BTreeMap<String, Champ>> {
        let chemin = format!("/{}/_mapping?ignore_unavailable=true", adresse(motif));
        let v = self.lire_reponse(self.http.get(&chemin)?)?;
        Ok(champs_communs(&v))
    }

    /// Le resultat des agregations d'une recherche, sans ses documents.
    pub fn agreger(&self, motif: &str, corps: &Value) -> Result<Value> {
        let chemin = format!("/{}/_search?ignore_unavailable=true", adresse(motif));
        let v = self.envoyer(&chemin, corps)?;
        if v["_shards"]["failed"].as_u64().unwrap_or(0) > 0 || v["timed_out"] == json!(true) {
            bail!("the source did not answer for all its data");
        }
        Ok(v)
    }

    /// Les `max` premiers documents d'une recherche.
    pub fn chercher(&self, motif: &str, corps: &Value, max: usize) -> Result<Vec<Value>> {
        let mut corps = corps.clone();
        corps["size"] = json!(max.min(PAGE));
        let chemin = format!(
            "/{}/_search?scroll=2m&ignore_unavailable=true",
            adresse(motif)
        );
        let mut page = self.envoyer(&chemin, &corps)?;
        let mut out = Vec::new();
        let suite = loop {
            let id = page["_scroll_id"].as_str().map(str::to_string);
            // Une partie des donnees muette donnerait un resultat faux.
            if page["_shards"]["failed"].as_u64().unwrap_or(0) > 0 {
                let raison = &page["_shards"]["failures"][0]["reason"]["reason"];
                break Err(anyhow!(
                    "some shards failed: {}",
                    raison.as_str().unwrap_or("no detail")
                ));
            }
            let Value::Array(hits) = page["hits"]["hits"].take() else {
                break Err(anyhow!("unexpected answer from the source"));
            };
            let vide = hits.is_empty();
            out.extend(hits);
            match &id {
                Some(i) if !vide && out.len() < max => {
                    let corps = json!({ "scroll": "2m", "scroll_id": i });
                    match self.envoyer("/_search/scroll", &corps) {
                        Ok(p) => page = p,
                        Err(e) => break Err(e),
                    }
                }
                _ => break Ok(id),
            }
        };
        // La source libere d'elle-meme un curseur que l'on n'a pas pu rendre.
        if let Ok(Some(i)) = &suite {
            let corps = json!({ "scroll_id": i }).to_string();
            let _ = self.http.delete_json("/_search/scroll", &corps);
        }
        suite?;
        out.truncate(max);
        Ok(out)
    }
}

/// Vrai si un objet de la correspondance n'indexe pas ses champs nouveaux.
fn fermee(v: &Value) -> bool {
    match v {
        Value::Object(o) => {
            o.get("dynamic")
                .is_some_and(|d| !matches!(d.as_str(), Some("true")) && d.as_bool() != Some(true))
                || o.values().any(fermee)
        }
        _ => false,
    }
}

/// Les champs d'une correspondance, par leur chemin.
fn aplatir(proprietes: &Value, prefixe: &str, out: &mut BTreeMap<String, Option<Champ>>) {
    let Some(o) = proprietes.as_object() else {
        return;
    };
    let limite = |v: &Value| v["ignore_above"].as_u64().map(|n| n as usize);
    for (nom, v) in o {
        let chemin = format!("{prefixe}{nom}");
        let genre = v["type"].as_str().unwrap_or("object");
        match genre {
            // Un objet imbrique ne se cherche pas comme les autres.
            "nested" => {
                out.insert(chemin, None);
            }
            "object" => aplatir(&v["properties"], &format!("{chemin}."), out),
            _ => {
                let utilisable = v["index"] != json!(false)
                    && v["ignore_malformed"] != json!(true)
                    && v.get("script").is_none();
                let exact = v["fields"].as_object().and_then(|f| {
                    f.iter()
                        .find(|(_, s)| {
                            s["type"] == "keyword"
                                && s["index"] != json!(false)
                                && s.get("normalizer").is_none()
                                && s.get("null_value").is_none()
                        })
                        .map(|(n, s)| (format!("{chemin}.{n}"), limite(s)))
                });
                let champ = Champ {
                    genre: genre.to_string(),
                    limite: limite(v),
                    exact,
                    transforme: v.get("normalizer").is_some() || v.get("null_value").is_some(),
                };
                out.insert(chemin, utilisable.then_some(champ));
            }
        }
    }
}

/// Les champs qu'un autre recopie dans son index.
fn recopies(v: &Value, out: &mut HashSet<String>) {
    let Some(o) = v.as_object() else { return };
    for (k, v) in o {
        match (k.as_str(), v) {
            ("copy_to", Value::String(c)) => {
                out.insert(c.clone());
            }
            ("copy_to", Value::Array(l)) => {
                out.extend(l.iter().filter_map(|c| c.as_str()).map(str::to_string));
            }
            _ => recopies(v, out),
        }
    }
}

/// Les champs sur lesquels tous les index de la reponse s'accordent.
fn champs_communs(mappings: &Value) -> BTreeMap<String, Champ> {
    let Some(index) = mappings.as_object() else {
        return BTreeMap::new();
    };
    let mut lus = Vec::new();
    let mut ferme = false;
    let mut recus = HashSet::new();
    for v in index.values() {
        let m = &v["mappings"];
        ferme |= fermee(m);
        recopies(m, &mut recus);
        let mut champs = BTreeMap::new();
        aplatir(&m["properties"], "", &mut champs);
        lus.push(champs);
    }
    let mut out: BTreeMap<String, Option<Champ>> = BTreeMap::new();
    for champs in &lus {
        for (nom, c) in champs {
            match out.get(nom) {
                None => {
                    out.insert(nom.clone(), c.clone());
                }
                Some(avant) if avant != c => {
                    out.insert(nom.clone(), None);
                }
                _ => {}
            }
        }
    }
    // Un index qui n'indexe pas ses champs nouveaux peut porter une valeur que
    // sa recherche ne verrait pas.
    out.into_iter()
        .filter(|(nom, _)| !ferme || lus.iter().all(|c| c.contains_key(nom)))
        .filter_map(|(nom, c)| {
            let mut c = c?;
            c.transforme |= recus.contains(&nom);
            Some((nom, c))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_champs_sont_ceux_sur_lesquels_les_index_s_accordent() {
        let m = json!({
            "a": { "mappings": { "properties": {
                "msg": { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 256 } } },
                "code": { "type": "long" },
                "http": { "properties": { "verbe": { "type": "keyword" } } },
                "lignes": { "type": "nested", "properties": { "x": { "type": "keyword" } } },
                "cache": { "type": "keyword", "index": false },
                "seul": { "type": "keyword" }
            } } },
            "b": { "mappings": { "properties": {
                "code": { "type": "keyword" },
                "msg": { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 256 } } }
            } } }
        });
        let c = champs_communs(&m);
        assert_eq!(c.keys().collect::<Vec<_>>(), ["http.verbe", "msg", "seul"]);
        assert_eq!(c["msg"].exact, Some(("msg.keyword".into(), Some(256))));
        // Un index ferme : seuls les champs presents partout restent surs.
        let mut ferme = m.clone();
        ferme["b"]["mappings"]["dynamic"] = json!("false");
        assert_eq!(champs_communs(&ferme).keys().collect::<Vec<_>>(), ["msg"]);
    }

    #[test]
    fn un_nom_d_index_ne_sort_pas_de_son_adresse() {
        assert_eq!(adresse("logs-*,app"), "logs-*,app");
        assert_eq!(adresse("a/_bulk?x=1 "), "a%2F_bulk%3Fx%3D1%20");
    }
}

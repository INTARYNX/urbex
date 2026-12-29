//! `index=federated:<nom>` sur un moteur de texte : ses documents deviennent des
//! evenements. La source filtre ce qu'elle sait, quitte a rendre trop, et
//! urbex refiltre. Les mots seuls emploient sa recherche de texte.

use super::Distante;
use crate::bases::opensearch::{Champ, Client, Documents};
use crate::event::{Event, FieldValue};
use crate::langage::expr::cidr;
use crate::langage::recherche::R;
use crate::langage::valeur::{Ligne, Nb, Val};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};

/// Ce que la source fait d'une condition.
enum Filtre {
    /// Rien : urbex juge seul.
    Rien,
    /// Aucun document ne la remplit.
    Aucun,
    Requete(Value),
}

/// Les index d'une source, et ce qu'elle fera de la recherche.
pub(in crate::langage) struct Indexe {
    index: String,
    source: Documents,
    client: Client,
    champs: BTreeMap<String, Champ>,
    /// Champs qui sont ceux des documents : ce qui s'y applique peut partir.
    colonnes: HashSet<String>,
    /// Parmi `host`, `source` et `sourcetype`, ceux qu'aucune regle ne
    /// recalcule.
    origines: HashSet<&'static str>,
    filtres: Vec<Value>,
    /// Des mots seuls ont ete confies a la source.
    mots: bool,
}

fn booleen(clause: &str, l: Vec<Value>) -> Value {
    let mut o = Map::new();
    o.insert(clause.to_string(), Value::Array(l));
    if clause == "should" {
        o.insert("minimum_should_match".into(), json!(1));
    }
    json!({ "bool": o })
}

fn requete(genre: &str, champ: &str, v: Value) -> Value {
    let mut o = Map::new();
    o.insert(champ.to_string(), v);
    let mut q = Map::new();
    q.insert(genre.to_string(), Value::Object(o));
    Value::Object(q)
}

/// Un texte dans un motif a jokers : seul `*` en reste un.
fn motif(texte: &str) -> String {
    texte.replace('\\', "\\\\").replace('?', "\\?")
}

/// Vrai si la source peut comparer sans la casse comme urbex : elle ne le fait
/// que pour l'ASCII.
fn sans_casse(texte: &str) -> bool {
    texte.is_ascii()
}

fn a_des_mots(texte: &str) -> bool {
    texte.chars().any(char::is_alphanumeric)
}

/// Un champ `keyword` qui contient ce texte, sans la casse.
fn contient(champ: &str, texte: &str) -> Value {
    let v = json!({ "value": format!("*{}*", motif(texte)), "case_insensitive": true });
    requete("wildcard", champ, v)
}

/// Egalite sur un champ `keyword`.
fn mot_cle(champ: &str, limite: Option<usize>, val: &str, casse: bool) -> Option<Value> {
    if !casse && !sans_casse(val) {
        return None;
    }
    if val.contains('*') {
        // Une valeur trop longue n'est pas indexee, et le motif la manquerait.
        if limite.is_some() {
            return None;
        }
        let v = json!({ "value": motif(val), "case_insensitive": !casse });
        return Some(requete("wildcard", champ, v));
    }
    if limite.is_some_and(|n| val.chars().count() > n) {
        return None;
    }
    let v = json!({ "value": val, "case_insensitive": !casse });
    Some(requete("term", champ, v))
}

/// Comparaison d'un champ a une valeur, en plus large si besoin.
fn comparaison(nom: &str, c: &Champ, op: &str, val: &str) -> Option<Value> {
    let nombre = Nb::lire(val).map(|n| n.v);
    let egal = op == "=";
    match c.genre.as_str() {
        "keyword" | "constant_keyword" | "wildcard" | "text" | "match_only_text" => {
            // Pour urbex, `5` egale aussi `5.0` ; un reseau, ses adresses.
            if !egal || nombre.is_some() || (val.contains('/') && cidr(val, "0.0.0.0").is_some()) {
                return None;
            }
            if let Some((sous, limite)) = &c.exact {
                return mot_cle(sous, *limite, val, false);
            }
            match c.genre.as_str() {
                "text" | "match_only_text" => (!val.contains('*') && a_des_mots(val))
                    .then(|| requete("match_phrase", nom, json!(val))),
                _ => mot_cle(nom, c.limite, val, false),
            }
        }
        "long" | "integer" | "short" | "byte" | "unsigned_long" | "double" | "float"
        | "half_float" | "scaled_float" => {
            let mut v = nombre.filter(|v| v.is_finite())?;
            // Une decimale est tronquee a l'indexation d'un champ entier.
            if !matches!(
                c.genre.as_str(),
                "double" | "float" | "half_float" | "scaled_float"
            ) {
                v = v.trunc();
            }
            let v = if v.fract() == 0.0 && v.abs() < 9e15 {
                json!(v as i64)
            } else {
                json!(v)
            };
            let bornes = match op {
                "=" => json!({ "gte": v, "lte": v }),
                ">" | ">=" => json!({ "gte": v }),
                "<" | "<=" => json!({ "lte": v }),
                _ => return None,
            };
            Some(requete("range", nom, bornes))
        }
        "boolean" => {
            let v = val.to_ascii_lowercase();
            (egal && matches!(v.as_str(), "true" | "false"))
                .then(|| requete("term", nom, json!(v == "true")))
        }
        "ip" => (egal && val.parse::<std::net::IpAddr>().is_ok())
            .then(|| requete("term", nom, json!(val))),
        _ => None,
    }
}

/// Valeurs d'un document, par chemin ; un tableau en donne plusieurs.
fn aplatir(v: &Value, chemin: &str, out: &mut BTreeMap<String, Vec<String>>) {
    match v {
        Value::Null => {}
        Value::Object(o) => {
            for (k, v) in o {
                match chemin {
                    "" => aplatir(v, k, out),
                    c => aplatir(v, &format!("{c}.{k}"), out),
                }
            }
        }
        Value::Array(l) => l.iter().for_each(|v| aplatir(v, chemin, out)),
        v => {
            let texte = v.as_str().map_or_else(|| v.to_string(), str::to_string);
            if !texte.is_empty() {
                out.entry(chemin.to_string()).or_default().push(texte);
            }
        }
    }
}

impl Indexe {
    /// `calcules` : champs qu'une regle recalcule ; `None` si leurs noms ne se
    /// connaissent pas.
    pub(super) fn new(
        index: &str,
        source: Documents,
        client: Client,
        calcules: impl FnOnce(&BTreeMap<String, Champ>) -> Option<HashSet<String>>,
    ) -> Result<Indexe> {
        let champs = client
            .champs(&source.motif)
            .map_err(|e| anyhow!("Cannot read the dataset of '{index}': {e:#}"))?;
        if let Some(c) = champs.get(&source.date) {
            let datable = matches!(
                c.genre.as_str(),
                "date" | "date_nanos" | "long" | "integer" | "double" | "float" | "scaled_float"
            );
            if !datable {
                bail!(
                    "The timefield '{}' of '{index}' is neither a date nor a number.",
                    source.date
                );
            }
        } else if !source.date.is_empty() && !champs.is_empty() {
            bail!(
                "The timefield '{}' of '{index}' is not a field of '{}'.",
                source.date,
                source.motif
            );
        }
        let calcules = calcules(&champs);
        let libre = |c: &str| calcules.as_ref().is_some_and(|l| !l.contains(c));
        let colonnes = champs
            .keys()
            .filter(|c| !super::federe::RESERVES.contains(&c.as_str()) && !c.starts_with('_'))
            .filter(|c| libre(c))
            .cloned()
            .collect();
        let origines = super::federe::ORIGINES
            .into_iter()
            .filter(|c| libre(c))
            .collect();
        Ok(Indexe {
            index: index.to_string(),
            source,
            client,
            champs,
            colonnes,
            origines,
            filtres: Vec::new(),
            mots: false,
        })
    }

    /// Nom du champ qui porte `host` ou `sourcetype`, et sa valeur a defaut.
    fn origine<'a>(&'a self, champ: &str) -> (&'a str, &'a str) {
        let (designe, nom, sinon) = match champ {
            "host" => (&self.source.hote_champ, "host", &self.source.fournisseur),
            _ => (&self.source.sourcetype, "sourcetype", &self.source.genre),
        };
        match designe.as_str() {
            "" => (nom, sinon),
            d => (d, sinon),
        }
    }

    fn champ(&self, nom: &str, op: &str, val: &str, casse: bool) -> Filtre {
        let vraie = |valeur: &str| {
            let mut l = Ligne::new();
            l.insert(nom.to_string(), Val::txt(valeur));
            match casse {
                true => R::Exact {
                    nom: nom.into(),
                    motif: val.into(),
                },
                false => R::Champ {
                    nom: nom.into(),
                    op: match op {
                        "=" => "=",
                        "<" => "<",
                        "<=" => "<=",
                        ">" => ">",
                        ">=" => ">=",
                        _ => "!=",
                    },
                    val: val.into(),
                },
            }
            .accepte(&l)
        };
        let mut champ = nom;
        if super::federe::ORIGINES.contains(&nom) {
            if !self.origines.contains(nom) {
                return Filtre::Rien;
            }
            if nom == "source" {
                return match vraie(&self.source.motif) {
                    true => Filtre::Rien,
                    false => Filtre::Aucun,
                };
            }
            let (porteur, sinon) = self.origine(nom);
            // Un document sans le champ passe avec la valeur de repli.
            if vraie(sinon) {
                return Filtre::Rien;
            }
            champ = porteur;
        } else if !self.colonnes.contains(nom) {
            return Filtre::Rien;
        }
        let Some(c) = self.champs.get(champ) else {
            return Filtre::Rien;
        };
        let q = match casse {
            false => comparaison(champ, c, op, val),
            true => match (&c.exact, c.genre.as_str()) {
                _ if val.contains('*') => None,
                (Some((sous, limite)), _) => mot_cle(sous, *limite, val, true),
                (None, "keyword") => mot_cle(champ, c.limite, val, true),
                _ => None,
            },
        };
        q.map_or(Filtre::Rien, Filtre::Requete)
    }

    /// Un mot dans n'importe quel champ ; `None` si la source ne peut pas le
    /// chercher assez large.
    fn partout(&self, mot: &str) -> Option<Value> {
        let cles: Vec<&String> = self
            .champs
            .iter()
            .filter(|(_, c)| matches!(c.genre.as_str(), "keyword" | "wildcard"))
            .map(|(n, _)| n)
            .collect();
        if !cles.is_empty() && (!sans_casse(mot) || cles.len() > 200) {
            return None;
        }
        let texte = json!({ "multi_match": {
            "query": mot, "type": "phrase", "lenient": true, "fields": ["*"]
        } });
        let mut l = vec![texte];
        l.extend(cles.into_iter().map(|c| contient(c, mot)));
        Some(booleen("should", l))
    }

    /// Un mot seul, confie a la recherche de texte de la source.
    fn mot(&mut self, mot: &str) -> Filtre {
        if mot.contains('*') || !a_des_mots(mot) {
            return Filtre::Rien;
        }
        let nom = &self.source.texte;
        let designe = match self.champs.get(nom).map(|c| c.genre.as_str()) {
            Some("text" | "match_only_text") => Some(requete("match_phrase", nom, json!(mot))),
            Some("keyword" | "wildcard") if sans_casse(mot) => Some(contient(nom, mot)),
            _ => None,
        };
        let q = match designe {
            // Un document sans ce champ a pour texte son JSON : le mot peut y
            // etre partout.
            Some(q) => self.partout(mot).map(|p| {
                let absent = json!({ "bool": {
                    "must_not": [{ "exists": { "field": nom } }], "filter": [p]
                } });
                booleen("should", vec![q, absent])
            }),
            None => self.partout(mot),
        };
        let Some(q) = q else {
            return Filtre::Rien;
        };
        self.mots = true;
        Filtre::Requete(q)
    }

    fn juger(&mut self, r: &R) -> Filtre {
        match r {
            R::Et(l) => {
                let mut tous = Vec::new();
                for r in l {
                    match self.juger(r) {
                        Filtre::Aucun => return Filtre::Aucun,
                        Filtre::Requete(q) => tous.push(q),
                        Filtre::Rien => {}
                    }
                }
                match tous.len() {
                    0 => Filtre::Rien,
                    _ => Filtre::Requete(booleen("filter", tous)),
                }
            }
            R::Ou(l) => {
                let mut tous = Vec::new();
                let mut ouvert = false;
                for r in l {
                    match self.juger(r) {
                        Filtre::Requete(q) => tous.push(q),
                        Filtre::Rien => ouvert = true,
                        Filtre::Aucun => {}
                    }
                }
                match (ouvert, tous.len()) {
                    (true, _) => Filtre::Rien,
                    (false, 0) => Filtre::Aucun,
                    _ => Filtre::Requete(booleen("should", tous)),
                }
            }
            R::Mot { motif, .. } => self.mot(motif),
            R::Champ { nom, op, val } if nom != "index" && *op != "!=" => {
                self.champ(nom, op, val, false)
            }
            R::Exact { nom, motif } => self.champ(nom, "=", motif, true),
            // La negation d'un filtre trop large en oublierait.
            _ => Filtre::Rien,
        }
    }

    /// Retient ce que la source sait d'une condition exigee ; faux si aucun
    /// document ne la remplit.
    pub(super) fn filtrer(&mut self, r: &R) -> bool {
        if self.source.tout_lire {
            return true;
        }
        match self.juger(r) {
            Filtre::Aucun => false,
            Filtre::Requete(q) => {
                self.filtres.push(q);
                true
            }
            Filtre::Rien => true,
        }
    }

    fn date(&self) -> Option<&Champ> {
        self.champs.get(&self.source.date)
    }

    /// La recherche envoyee pour cette periode ; `fin` comprise.
    pub(super) fn corps(&self, debut: Option<i64>, fin: Option<i64>) -> Value {
        let mut filtres = self.filtres.clone();
        let (debut, fin) = match self.source.tout_lire {
            true => (None, None),
            false => (debut, fin),
        };
        let champ = &self.source.date;
        let mut corps = json!({ "sort": ["_doc"] });
        if let Some(c) = self.date() {
            let en_date = matches!(c.genre.as_str(), "date" | "date_nanos");
            // Un evenement a toujours une date.
            filtres.push(json!({ "exists": { "field": champ } }));
            let mut bornes = Map::new();
            for (op, ms) in [("gte", debut), ("lte", fin)] {
                let Some(ms) = ms else { continue };
                // Un nombre est en secondes.
                let v = match (en_date, op) {
                    (true, _) => json!(ms),
                    (false, "gte") => json!(ms.div_euclid(1000)),
                    (false, _) => json!(ms.div_euclid(1000) + 1),
                };
                bornes.insert(op.into(), v);
            }
            if !bornes.is_empty() {
                if en_date {
                    bornes.insert("format".into(), "epoch_millis".into());
                }
                filtres.push(requete("range", champ, Value::Object(bornes)));
            }
            corps["sort"] = json!([requete_de_tri(champ)]);
            let mut relu = json!({ "field": champ });
            if en_date {
                relu["format"] = "epoch_millis".into();
            }
            corps["docvalue_fields"] = json!([relu]);
        }
        corps["query"] = json!({ "bool": { "filter": filtres } });
        corps
    }

    /// L'evenement d'un document ; `None` s'il n'a pas de date lisible.
    fn evenement(&self, hit: &Value) -> Option<Event> {
        let document = &hit["_source"];
        let mut champs = BTreeMap::new();
        aplatir(document, "", &mut champs);
        let time = match self.date() {
            None => 0,
            Some(c) => {
                let v = &hit["fields"][&self.source.date][0];
                let v = v
                    .as_f64()
                    .or_else(|| v.as_str().and_then(|v| v.parse().ok()))?;
                match c.genre.as_str() {
                    "date" | "date_nanos" => v.floor() as i64,
                    _ => (v * 1000.0).floor() as i64,
                }
            }
        };
        let texte = |nom: &str| champs.get(nom).and_then(|l| l.first()).cloned();
        let raw = texte(&self.source.texte).unwrap_or_else(|| document.to_string());
        let origine = |champ: &str| {
            let (porteur, sinon) = self.origine(champ);
            texte(porteur).unwrap_or_else(|| sinon.to_string())
        };
        let (host, sourcetype) = (origine("host"), origine("sourcetype"));
        let fields = champs
            .into_iter()
            .filter(|(k, _)| !super::federe::RESERVES.contains(&k.as_str()))
            .map(|(k, mut l)| {
                let v = match l.len() {
                    1 => FieldValue::Str(l.remove(0)),
                    _ => FieldValue::Multi(l.into_iter().map(FieldValue::Str).collect()),
                };
                (k, v)
            })
            .collect();
        Some(Event {
            time,
            index: self.index.clone(),
            host,
            source: self.source.motif.clone(),
            sourcetype,
            raw,
            fields,
        })
    }
}

/// Tri du plus recent au plus ancien ; un index sans le champ n'y gene pas.
fn requete_de_tri(champ: &str) -> Value {
    let mut o = Map::new();
    o.insert(
        champ.to_string(),
        json!({ "order": "desc", "unmapped_type": "date" }),
    );
    Value::Object(o)
}

impl Distante for Indexe {
    fn lire(
        &mut self,
        max: usize,
        debut: Option<i64>,
        fin: Option<i64>,
    ) -> Result<(Vec<Event>, bool)> {
        let corps = self.corps(debut, fin);
        let mut l = self
            .client
            .chercher(&self.source.motif, &corps, max.saturating_add(1))
            .map_err(|e| anyhow!("Cannot search '{}': {e:#}", self.index))?;
        let reste = l.len() > max;
        l.truncate(max);
        let dans_la_periode = |e: &Event| {
            self.date().is_none()
                || (debut.is_none_or(|d| e.time >= d) && fin.is_none_or(|f| e.time <= f))
        };
        let events = l.iter().filter_map(|h| self.evenement(h));
        Ok((events.filter(dans_la_periode).collect(), reste))
    }

    fn datee(&self) -> bool {
        !self.source.date.is_empty()
    }

    fn colonnes(&self) -> &HashSet<String> {
        &self.colonnes
    }

    fn index(&self) -> &str {
        &self.index
    }

    fn annonce(&self, debut: Option<i64>, fin: Option<i64>) -> String {
        format!(
            "Search sent to '{}': {}",
            self.source.fournisseur,
            self.corps(debut, fin)
        )
    }

    fn reserve(&self) -> Option<String> {
        self.mots.then(|| {
            format!(
                "{}: bare words were searched with the text search of the source. Some events that \
                 urbex would match, such as 'bar' in 'foo_bar', may be missing.",
                self.index
            )
        })
    }
}

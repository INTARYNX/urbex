//! `index=federated:<name>` on a text engine: its documents become events. The
//! source filters what it can, even if it returns too much, and urbex filters
//! again. Bare words use its text search.

use super::{cle, intervalle, Distante};
use crate::bases::opensearch::{Champ, Client, Documents};
use crate::event::{Event, FieldValue};
use crate::langage::agregats::{verser, Accu, Arg, Axe, Cle, Plan, Reduit, Resume, F};
use crate::langage::expr::cidr;
use crate::langage::recherche::R;
use crate::langage::valeur::{Ligne, Nb, Val};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};

/// What the source does with a condition.
enum Filtre {
    /// Nothing: urbex judges alone.
    Rien,
    /// No document satisfies it.
    Aucun,
    Requete(Value),
}

/// Grouping keys asked for per call; few in the tests, so that they turn the pages.
const PAGE_DE_GROUPES: usize = if cfg!(test) { 7 } else { 20_000 };
/// Documents without an indexed value that are read again to make sure they have
/// none.
const A_VERIFIER: u64 = 10_000;

/// A grouping key.
enum Groupe {
    /// The same value for all documents.
    Constante(String),
    /// A field, and the value of the documents that do not have it.
    Champ(String, Option<String>),
    /// Start of time slices of this width, in milliseconds.
    Temps(i64),
}

/// A field the source reads for a computation.
#[derive(Clone)]
struct Lu {
    /// Its name in the index.
    indexe: String,
    /// Its name in the document.
    document: String,
    texte: bool,
    entier: bool,
    limite: Option<usize>,
}

/// The result of a computation done by the source.
pub(in crate::langage) struct Calcul {
    pub total: Reduit,
    /// Premiere recherche envoyee.
    pub envoi: String,
    /// Integer fields were used: the source truncates their decimals.
    pub entiers: bool,
    /// Some groups were left.
    pub tronque: bool,
}

fn entier(genre: &str) -> bool {
    matches!(genre, "long" | "integer" | "short" | "byte")
}

fn mot_cle_brut(genre: &str) -> bool {
    matches!(genre, "keyword" | "constant_keyword" | "wildcard")
}

/// A number returned by the source, written as in a document.
fn ecrit(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 9e15 => Some((f as i64).to_string()),
            _ => Some(n.to_string()),
        },
        v => Some(v.to_string()),
    }
}

/// The indexes of a source, and what it will do with the search.
pub(in crate::langage) struct Indexe {
    index: String,
    source: Documents,
    client: Client,
    champs: BTreeMap<String, Champ>,
    /// Fields that are those of the documents: what applies to them can be sent.
    colonnes: HashSet<String>,
    /// Among `host`, `source` and `sourcetype`, those no rule recomputes.
    origines: HashSet<&'static str>,
    filtres: Vec<Value>,
    /// The conditions that keep exactly the documents of the search; `None` as soon as
    /// one is not enough, and the source then computes nothing.
    comptage: Option<Vec<Value>>,
    /// One of these conditions is on an integer field.
    sur_des_entiers: bool,
    /// Bare words were entrusted to the source.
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

/// A text in a wildcard pattern: only `*` remains a wildcard.
fn motif(texte: &str) -> String {
    texte.replace('\\', "\\\\").replace('?', "\\?")
}

/// True if the source can compare without case like urbex: it only does so for
/// ASCII.
fn sans_casse(texte: &str) -> bool {
    texte.is_ascii()
}

fn a_des_mots(texte: &str) -> bool {
    texte.chars().any(char::is_alphanumeric)
}

/// A `keyword` field that contains this text, without case.
fn contient(champ: &str, texte: &str) -> Value {
    let v = json!({ "value": format!("*{}*", motif(texte)), "case_insensitive": true });
    requete("wildcard", champ, v)
}

/// Equality on a `keyword` field.
fn mot_cle(champ: &str, limite: Option<usize>, val: &str, casse: bool) -> Option<Value> {
    if !casse && !sans_casse(val) {
        return None;
    }
    if val.contains('*') {
        // A too long value is not indexed, and the pattern would miss it.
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

/// Comparison of a field with a value, wider if needed.
fn comparaison(nom: &str, c: &Champ, op: &str, val: &str) -> Option<Value> {
    let nombre = Nb::lire(val).map(|n| n.v);
    let egal = op == "=";
    match c.genre.as_str() {
        "keyword" | "constant_keyword" | "wildcard" | "text" | "match_only_text" => {
            // For urbex, `5` also equals `5.0`; a network, its addresses.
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
            // A decimal is truncated when an integer field is indexed.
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

/// Values of a document, by path; an array gives several.
pub(super) fn aplatir(v: &Value, chemin: &str, out: &mut BTreeMap<String, Vec<String>>) {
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

/// Where an event takes what its document does not say. `host` and `sourcetype`:
/// the field that carries them, and their default value.
pub(super) struct Origines<'a> {
    pub index: &'a str,
    pub source: &'a str,
    /// Field of `_raw`, empty if not designated.
    pub texte: &'a str,
    pub host: (&'a str, &'a str),
    pub sourcetype: (&'a str, &'a str),
}

/// The text of a document: the designated field, otherwise the document as JSON.
pub(super) fn texte_brut(document: &Value, designe: &str) -> String {
    let mut champs = BTreeMap::new();
    aplatir(document, "", &mut champs);
    let texte = champs.get(designe).and_then(|l| l.first()).cloned();
    texte.unwrap_or_else(|| document.to_string())
}

pub(super) fn evenement_de(document: &Value, time: i64, o: &Origines) -> Event {
    let mut champs = BTreeMap::new();
    aplatir(document, "", &mut champs);
    let texte = |nom: &str| champs.get(nom).and_then(|l| l.first()).cloned();
    let raw = texte(o.texte).unwrap_or_else(|| document.to_string());
    let origine = |(porteur, sinon)| texte(porteur).unwrap_or_else(|| String::from(sinon));
    let (host, sourcetype) = (origine(o.host), origine(o.sourcetype));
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
    Event {
        time,
        index: o.index.to_string(),
        host,
        source: o.source.to_string(),
        sourcetype,
        raw,
        fields,
    }
}

impl Indexe {
    /// `calcules`: fields a rule recomputes; `None` if their names are not known.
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
            comptage: Some(Vec::new()),
            sur_des_entiers: false,
            mots: false,
        })
    }

    /// Name of the field that carries `host` or `sourcetype`, and its default value.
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
            // A document without the field passes with the fallback value.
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

    /// A word in any field; `None` if the source cannot search widely enough for it.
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

    /// A bare word, entrusted to the text search of the source.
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
            // A document without this field has its JSON as text: the word may be anywhere in
            // it.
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
            // The negation of a too wide filter would forget some.
            _ => Filtre::Rien,
        }
    }

    /// Keeps what the source knows of a required condition; false if no document
    /// satisfies it.
    pub(super) fn filtrer(&mut self, r: &R) -> bool {
        if self.source.tout_lire {
            self.comptage = None;
            return true;
        }
        let exacte = self.exacte(r);
        match (&mut self.comptage, exacte) {
            (Some(l), Some(q)) => l.push(q),
            (l, _) => *l = None,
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

    /// The query that keeps exactly the documents that satisfy `r`, if there is one.
    fn exacte(&mut self, r: &R) -> Option<Value> {
        match r {
            R::Et(l) => {
                let l = l
                    .iter()
                    .map(|r| self.exacte(r))
                    .collect::<Option<Vec<_>>>()?;
                Some(booleen("filter", l))
            }
            R::Ou(l) => {
                let l = l
                    .iter()
                    .map(|r| self.exacte(r))
                    .collect::<Option<Vec<_>>>()?;
                Some(booleen("should", l))
            }
            R::Non(r) => Some(booleen("must_not", vec![self.exacte(r)?])),
            R::Champ { nom, op, val } => {
                if nom == "source" && self.origines.contains("source") {
                    let mut l = Ligne::new();
                    l.insert(nom.clone(), Val::txt(&self.source.motif));
                    let toutes = r.accepte(&l);
                    return Some(match toutes {
                        true => json!({ "match_all": {} }),
                        false => json!({ "match_none": {} }),
                    });
                }
                if !self.colonnes.contains(nom) {
                    return None;
                }
                let c = self.champs.get(nom).filter(|c| !c.transforme)?.clone();
                let nombre = Nb::lire(val).map(|n| n.v);
                if entier(&c.genre) {
                    let v = nombre.filter(|v| v.fract() == 0.0 && v.abs() < 9e15)? as i64;
                    let bornes = match *op {
                        "=" => json!({ "gte": v, "lte": v }),
                        ">" => json!({ "gt": v }),
                        ">=" => json!({ "gte": v }),
                        "<" => json!({ "lt": v }),
                        "<=" => json!({ "lte": v }),
                        _ => return None,
                    };
                    self.sur_des_entiers = true;
                    return Some(requete("range", nom, bornes));
                }
                if *op != "=" {
                    return None;
                }
                if c.genre == "boolean" {
                    return comparaison(nom, &c, op, val);
                }
                // Without number or network, the equality of a keyword is exact.
                if nombre.is_some()
                    || !sans_casse(val)
                    || (val.contains('/') && cidr(val, "0.0.0.0").is_some())
                {
                    return None;
                }
                let (champ, limite) = match &c.exact {
                    Some((sous, limite)) => (sous.as_str(), *limite),
                    None if mot_cle_brut(&c.genre) => (nom.as_str(), c.limite),
                    None => return None,
                };
                let q = mot_cle(champ, limite, val, false)?;
                // `*` does not keep an empty text, which is not a value.
                if !val.is_empty() && val.chars().all(|c| c == '*') {
                    let mut vide = Map::new();
                    vide.insert(champ.to_string(), json!(""));
                    return Some(json!({ "bool": {
                        "filter": [q],
                        "must_not": [{ "term": vide }]
                    } }));
                }
                Some(q)
            }
            _ => None,
        }
    }

    /// The field `nom` in a form the source can group or count it.
    fn lu(&self, nom: &str) -> Option<Lu> {
        let c = self.champs.get(nom).filter(|c| !c.transforme)?;
        let (indexe, limite) = match &c.exact {
            Some((sous, limite)) => (sous.clone(), *limite),
            None if mot_cle_brut(&c.genre) || entier(&c.genre) || c.genre == "boolean" => {
                (nom.to_string(), c.limite)
            }
            None => return None,
        };
        Some(Lu {
            indexe,
            document: nom.to_string(),
            texte: c.exact.is_some() || mot_cle_brut(&c.genre),
            entier: entier(&c.genre),
            limite,
        })
    }

    fn groupe(&self, nom: &str, lus: &mut Vec<Lu>) -> Option<Groupe> {
        if super::federe::ORIGINES.contains(&nom) {
            if !self.origines.contains(nom) {
                return None;
            }
            if nom == "source" {
                return Some(Groupe::Constante(self.source.motif.clone()));
            }
            let (porteur, sinon) = self.origine(nom);
            let l = self.lu(porteur)?;
            let g = Groupe::Champ(l.indexe.clone(), Some(sinon.to_string()));
            lus.push(l);
            return Some(g);
        }
        if !self.colonnes.contains(nom) {
            return None;
        }
        let l = self.lu(nom)?;
        let g = Groupe::Champ(l.indexe.clone(), None);
        lus.push(l);
        Some(g)
    }

    /// True if, for the documents kept, the index says of these fields what the
    /// documents say: one value at most, and none hidden.
    fn fidele(&self, requete: &Value, lus: &[Lu]) -> Result<bool> {
        let mut aggs = Map::new();
        for (i, l) in lus.iter().enumerate() {
            aggs.insert(
                format!("e{i}"),
                json!({ "filter": { "exists": { "field": l.indexe } } }),
            );
            aggs.insert(
                format!("v{i}"),
                json!({ "value_count": { "field": l.indexe } }),
            );
        }
        let corps = json!({ "size": 0, "track_total_hits": true, "query": requete, "aggs": aggs });
        let v = self.client.agreger(&self.source.motif, &corps)?;
        let total = v["hits"]["total"]["value"].as_u64().unwrap_or(u64::MAX);
        for (i, l) in lus.iter().enumerate() {
            let avec = v["aggregations"][format!("e{i}")]["doc_count"]
                .as_u64()
                .unwrap_or(0);
            let valeurs = v["aggregations"][format!("v{i}")]["value"]
                .as_u64()
                .unwrap_or(u64::MAX);
            // Several values in a document: urbex counts each of them.
            if valeurs > avec {
                return Ok(false);
            }
            let sans = total.saturating_sub(avec);
            // A too long value is not indexed: only the document tells it.
            if l.limite.is_none() || sans == 0 {
                continue;
            }
            if sans > A_VERIFIER {
                return Ok(false);
            }
            let q = json!({
                "sort": ["_doc"],
                "_source": [l.document],
                "query": { "bool": {
                    "filter": [requete],
                    "must_not": [{ "exists": { "field": l.indexe } }]
                } }
            });
            let docs = self
                .client
                .chercher(&self.source.motif, &q, A_VERIFIER as usize)?;
            let cachee = docs.iter().any(|d| {
                let mut champs = BTreeMap::new();
                aplatir(&d["_source"], "", &mut champs);
                champs.contains_key(&l.document)
            });
            if cachee {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The computation done by the source; `None` if it would not answer like urbex on
    /// the documents. The time range excludes `fin`.
    fn calcul(
        &self,
        plan: &Plan,
        debut: Option<i64>,
        fin: Option<i64>,
        limite: usize,
    ) -> Result<Option<Calcul>> {
        let Some(conditions) = &self.comptage else {
            return Ok(None);
        };
        if plan.aggs.is_empty() {
            return Ok(None);
        }
        let mut lus: Vec<Lu> = Vec::new();
        // The keys, and the name of the field of each to read it back.
        let mut groupes: Vec<Groupe> = Vec::new();
        let date = &self.source.date;
        let temps = |pas: &crate::langage::temps::Pas| {
            if self.date()?.genre != "date" {
                return None;
            }
            let ms = (intervalle(pas.unite, pas.n) * 1000.0).round() as i64;
            (ms > 0).then_some(Groupe::Temps(ms))
        };
        match &plan.cle {
            Cle::Champs(by) => {
                for c in by {
                    let Some(g) = self.groupe(c, &mut lus) else {
                        return Ok(None);
                    };
                    groupes.push(g);
                }
            }
            Cle::Carte(..) => return Ok(None),
            Cle::Case { x, serie } => {
                let axe = match x {
                    Axe::Aucun => None,
                    Axe::Champ(c) => Some(self.groupe(c, &mut lus)),
                    Axe::Temps(pas) => Some(temps(pas)),
                    Axe::Decoupe(..) => return Ok(None),
                };
                match axe {
                    Some(Some(g)) => groupes.push(g),
                    Some(None) => return Ok(None),
                    None => {}
                }
                if let Some(c) = &serie.champ {
                    let Some(g) = self.groupe(c, &mut lus) else {
                        return Ok(None);
                    };
                    groupes.push(g);
                }
            }
        }
        // For each aggregate, the field it reads.
        let mut champs: Vec<Option<Lu>> = Vec::new();
        for a in &plan.aggs {
            let c = match &a.arg {
                Arg::Rien if a.f == F::Count => None,
                Arg::Champ(c) if self.colonnes.contains(c) => {
                    let Some(l) = self.lu(c) else { return Ok(None) };
                    let calculable = match a.f {
                        F::Count | F::Dc => true,
                        F::Sum | F::Avg | F::Min | F::Max | F::Range | F::Par(_) => l.entier,
                        _ => false,
                    };
                    if !calculable {
                        return Ok(None);
                    }
                    lus.push(l.clone());
                    Some(l)
                }
                _ => return Ok(None),
            };
            champs.push(c);
        }
        let etendue = match plan.etendue.as_deref() {
            None => false,
            Some("_time") if self.date().is_some_and(|c| c.genre == "date") => true,
            Some(_) => return Ok(None),
        };

        let mut filtres = conditions.clone();
        if let Some(c) = self.date() {
            filtres.push(json!({ "exists": { "field": date } }));
            let mut bornes = Map::new();
            for (op, ms) in [("gte", debut), ("lt", fin)] {
                if let Some(ms) = ms {
                    bornes.insert(op.into(), json!(ms));
                }
            }
            if !bornes.is_empty() {
                // To the nanosecond, or in seconds, the bound would fall elsewhere.
                if c.genre != "date" {
                    return Ok(None);
                }
                bornes.insert("format".into(), "epoch_millis".into());
                filtres.push(requete("range", date, Value::Object(bornes)));
            }
            lus.push(Lu {
                indexe: date.clone(),
                document: date.clone(),
                texte: false,
                entier: false,
                limite: None,
            });
        }
        let filtre = json!({ "bool": { "filter": filtres } });
        if !self.fidele(&filtre, &lus)? {
            return Ok(None);
        }

        let mut sources = Vec::new();
        for (i, g) in groupes.iter().enumerate() {
            let source = match g {
                Groupe::Constante(_) => continue,
                Groupe::Champ(c, _) => {
                    json!({ "terms": { "field": c, "missing_bucket": true } })
                }
                Groupe::Temps(ms) => json!({ "date_histogram": {
                    "field": date, "fixed_interval": format!("{ms}ms"), "missing_bucket": true
                } }),
            };
            let mut o = Map::new();
            o.insert(format!("k{i}"), source);
            sources.push(Value::Object(o));
        }
        let mut mesures = Map::new();
        for (i, (a, c)) in plan.aggs.iter().zip(&champs).enumerate() {
            // Distinct values are read apart, one value per group.
            let Some(l) = c.as_ref().filter(|_| a.f != F::Dc) else {
                continue;
            };
            let mut present = json!({ "filter": [{ "exists": { "field": l.indexe } }] });
            // An empty text is not a value.
            if l.texte {
                present["must_not"] = json!([{ "term": { &l.indexe: "" } }]);
            }
            mesures.insert(format!("n{i}"), json!({ "filter": { "bool": present } }));
            if a.f != F::Count {
                for genre in ["sum", "min", "max"] {
                    mesures.insert(
                        format!("{genre}{i}"),
                        json!({ genre: { "field": l.indexe } }),
                    );
                }
            }
        }
        if etendue {
            mesures.insert("debut".into(), json!({ "min": { "field": date } }));
            mesures.insert("fin".into(), json!({ "max": { "field": date } }));
        }

        let mut corps = json!({ "size": 0, "query": filtre });
        let cles = sources.clone();
        if sources.is_empty() {
            // A single group: everything the query keeps.
            corps["aggs"] = json!({ "g": { "filter": { "match_all": {} }, "aggs": mesures } });
        } else {
            corps["aggs"] = json!({ "g": {
                "composite": { "size": PAGE_DE_GROUPES, "sources": sources },
                "aggs": mesures
            } });
        }
        let envoi = corps.to_string();
        let mut total = Reduit::default();
        let mut tronque = false;
        let mut lus_groupes = 0;
        self.parcourir(corps, |seau| {
            let n = seau["doc_count"].as_u64().unwrap_or(0);
            if n == 0 {
                return true;
            }
            if lus_groupes >= limite {
                tronque = true;
                return false;
            }
            lus_groupes += 1;
            total.lignes += n as usize;
            let valeurs = valeurs_des_cles(&groupes, &seau["key"]);
            if etendue {
                let lire = |nom: &str| seau[nom]["value"].as_f64().map(|ms| ms / 1000.0);
                if let (Some(a), Some(b)) = (lire("debut"), lire("fin")) {
                    let (x, y) = total.etendue.unwrap_or((a, b));
                    total.etendue = Some((x.min(a), y.max(b)));
                }
            }
            let Some(k) = cle(plan, &valeurs, |_, v| v) else {
                return true;
            };
            let accus = plan
                .aggs
                .iter()
                .zip(&champs)
                .enumerate()
                .map(|(i, (a, c))| {
                    // Nothing yet: the distinct values follow.
                    if a.f == F::Dc {
                        return Accu::resume(a.f, Resume::default());
                    }
                    let avec = match c {
                        None => n,
                        Some(_) => seau[format!("n{i}")]["doc_count"].as_u64().unwrap_or(0),
                    };
                    let calcule = c.is_some() && a.f != F::Count;
                    let lire = |genre: &str| &seau[format!("{genre}{i}")]["value"];
                    Accu::resume(
                        a.f,
                        Resume {
                            n: avec,
                            nombres: if calcule { avec } else { 0 },
                            somme: lire("sum").as_f64().filter(|_| calcule).unwrap_or(0.0),
                            min: ecrit(lire("min")).filter(|_| calcule && avec > 0),
                            max: ecrit(lire("max")).filter(|_| calcule && avec > 0),
                            ..Default::default()
                        },
                    )
                });
            verser(&mut total.groupes, k, accus.collect());
            true
        })?;
        // For each `dc`, the distinct pairs of keys and values. Many more of them than of
        // groups are needed; and a truncated `dc` would be wrong for whole groups: beyond,
        // urbex reads the events.
        let couples_max = limite.saturating_mul(10);
        for (i, (a, c)) in plan.aggs.iter().zip(&champs).enumerate() {
            let Some(l) = c.as_ref().filter(|_| a.f == F::Dc) else {
                continue;
            };
            let mut sources = cles.clone();
            sources.push(json!({ "v": { "terms": { "field": l.indexe } } }));
            let mut corps = json!({ "size": 0, "query": filtre, "aggs": { "g": {
                "composite": { "size": PAGE_DE_GROUPES, "sources": sources }
            } } });
            // An empty text is not a value.
            if l.texte {
                corps["query"] = json!({ "bool": {
                    "filter": [filtre],
                    "must_not": [{ "term": { &l.indexe: "" } }]
                } });
            }
            let mut couples = 0;
            self.parcourir(corps, |seau| {
                couples += 1;
                if couples > couples_max {
                    return false;
                }
                let valeurs = valeurs_des_cles(&groupes, &seau["key"]);
                if let (Some(k), Some(v)) =
                    (cle(plan, &valeurs, |_, v| v), ecrit(&seau["key"]["v"]))
                {
                    if let Some(accus) = total.groupes.get_mut(&k) {
                        accus[i].voir(v);
                    }
                }
                true
            })?;
            if couples > couples_max {
                return Ok(None);
            }
        }
        Ok(Some(Calcul {
            total,
            envoi,
            entiers: self.sur_des_entiers || lus.iter().any(|l| l.entier),
            tronque,
        }))
    }

    /// Gives `voir` each group of an aggregation `g`, page after page, as long as it
    /// returns true.
    fn parcourir(&self, mut corps: Value, mut voir: impl FnMut(&Value) -> bool) -> Result<()> {
        let paginee = corps["aggs"]["g"].get("composite").is_some();
        loop {
            let v = self.client.agreger(&self.source.motif, &corps)?;
            let g = &v["aggregations"]["g"];
            if !paginee {
                voir(g);
                return Ok(());
            }
            let seaux = g["buckets"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            if !seaux.iter().all(&mut voir) || seaux.is_empty() {
                return Ok(());
            }
            let Some(apres) = g.get("after_key") else {
                return Ok(());
            };
            corps["aggs"]["g"]["composite"]["after"] = apres.clone();
        }
    }

    fn date(&self) -> Option<&Champ> {
        self.champs.get(&self.source.date)
    }

    /// The search sent for this time range; `fin` included.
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
            // An event always has a date.
            filtres.push(json!({ "exists": { "field": champ } }));
            let mut bornes = Map::new();
            for (op, ms) in [("gte", debut), ("lte", fin)] {
                let Some(ms) = ms else { continue };
                // A number is in seconds.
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

    /// The event of a document; `None` if it has no readable date.
    fn evenement(&self, hit: &Value) -> Option<Event> {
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
        let origines = Origines {
            index: &self.index,
            source: &self.source.motif,
            texte: &self.source.texte,
            host: self.origine("host"),
            sourcetype: self.origine("sourcetype"),
        };
        Some(evenement_de(&hit["_source"], time, &origines))
    }
}

/// The values of the keys of a group, `None` for those it does not have.
fn valeurs_des_cles(groupes: &[Groupe], cles: &Value) -> Vec<Option<String>> {
    groupes
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let brut = &cles[format!("k{i}")];
            match g {
                Groupe::Constante(v) => Some(v.clone()),
                Groupe::Champ(_, sinon) => ecrit(brut).filter(|v| !v.is_empty()).or(sinon.clone()),
                Groupe::Temps(_) => brut
                    .as_i64()
                    .map(|ms| crate::langage::valeur::court(ms as f64 / 1000.0)),
            }
        })
        .collect()
}

/// Sort from the most recent to the oldest; an index without the field does not get
/// in the way.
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

    fn calculer(
        &self,
        plan: &Plan,
        debut: Option<i64>,
        fin: Option<i64>,
        limite: usize,
    ) -> Result<Option<Calcul>> {
        self.calcul(plan, debut, fin, limite)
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

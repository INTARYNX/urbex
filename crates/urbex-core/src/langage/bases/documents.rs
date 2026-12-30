//! `index=federated:<nom>` sur un moteur de texte : ses documents deviennent des
//! evenements. La source filtre ce qu'elle sait, quitte a rendre trop, et
//! urbex refiltre. Les mots seuls emploient sa recherche de texte.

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

/// Ce que la source fait d'une condition.
enum Filtre {
    /// Rien : urbex juge seul.
    Rien,
    /// Aucun document ne la remplit.
    Aucun,
    Requete(Value),
}

/// Cles de regroupement demandees par appel ; peu dans les tests, pour qu'ils
/// tournent les pages.
const PAGE_DE_GROUPES: usize = if cfg!(test) { 7 } else { 20_000 };
/// Documents sans valeur indexee que l'on relit pour s'assurer qu'ils n'en ont
/// pas.
const A_VERIFIER: u64 = 10_000;

/// Une cle de regroupement.
enum Groupe {
    /// La meme valeur pour tous les documents.
    Constante(String),
    /// Un champ, et la valeur des documents qui ne l'ont pas.
    Champ(String, Option<String>),
    /// Debut de tranches de temps de cette largeur, en millisecondes.
    Temps(i64),
}

/// Un champ que la source lit pour un calcul.
#[derive(Clone)]
struct Lu {
    /// Son nom dans l'index.
    indexe: String,
    /// Son nom dans le document.
    document: String,
    texte: bool,
    entier: bool,
    limite: Option<usize>,
}

/// Le resultat d'un calcul fait par la source.
pub(in crate::langage) struct Calcul {
    pub total: Reduit,
    /// Premiere recherche envoyee.
    pub envoi: String,
    /// Des champs entiers ont servi : la source en tronque les decimales.
    pub entiers: bool,
    /// Il restait des groupes.
    pub tronque: bool,
}

fn entier(genre: &str) -> bool {
    matches!(genre, "long" | "integer" | "short" | "byte")
}

fn mot_cle_brut(genre: &str) -> bool {
    matches!(genre, "keyword" | "constant_keyword" | "wildcard")
}

/// Un nombre rendu par la source, ecrit comme dans un document.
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
    /// Les conditions qui retiennent exactement les documents de la recherche ;
    /// `None` des qu'une n'y suffit pas, et la source ne calcule alors rien.
    comptage: Option<Vec<Value>>,
    /// Une de ces conditions porte sur un champ entier.
    sur_des_entiers: bool,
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

/// D'ou un evenement tient ce que son document ne dit pas. `host` et
/// `sourcetype` : le champ qui les porte, et leur valeur a defaut.
pub(super) struct Origines<'a> {
    pub index: &'a str,
    pub source: &'a str,
    /// Champ de `_raw`, vide s'il n'est pas designe.
    pub texte: &'a str,
    pub host: (&'a str, &'a str),
    pub sourcetype: (&'a str, &'a str),
}

/// Le texte d'un document : le champ designe, sinon le document en JSON.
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
            comptage: Some(Vec::new()),
            sur_des_entiers: false,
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

    /// La requete qui retient exactement les documents qui remplissent `r`,
    /// s'il en existe une.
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
                // Sans nombre ni reseau, l'egalite d'un mot cle est exacte.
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
                // `*` ne retient pas un texte vide, qui n'est pas une valeur.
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

    /// Le champ `nom` tel que la source peut le regrouper ou le compter.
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

    /// Vrai si, pour les documents retenus, l'index dit de ces champs ce que
    /// disent les documents : une valeur au plus, et aucune de cachee.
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
            // Plusieurs valeurs dans un document : urbex les compte chacune.
            if valeurs > avec {
                return Ok(false);
            }
            let sans = total.saturating_sub(avec);
            // Une valeur trop longue n'est pas indexee : seul le document la dit.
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

    /// Le calcul fait par la source ; `None` si elle ne repondrait pas comme
    /// urbex sur les documents. La periode exclut `fin`.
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
        // Les cles, et le nom du champ de chacune pour la relire.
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
        // Pour chaque agregat, le champ qu'il lit.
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
                // A la nanoseconde, ou en secondes, la borne tomberait ailleurs.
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
            // Les distincts se lisent a part, une valeur par groupe.
            let Some(l) = c.as_ref().filter(|_| a.f != F::Dc) else {
                continue;
            };
            let mut present = json!({ "filter": [{ "exists": { "field": l.indexe } }] });
            // Un texte vide n'est pas une valeur.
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
            // Un seul groupe : tout ce que la requete retient.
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
                    // Rien encore : les valeurs distinctes suivent.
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
        // Pour chaque `dc`, les couples distincts de cles et de valeurs. Il en
        // faut bien plus que de groupes ; et un `dc` tronque serait faux pour des
        // groupes entiers : au-dela, urbex lit les evenements.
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
            // Un texte vide n'est pas une valeur.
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

    /// Donne a `voir` chaque groupe d'une agregation `g`, page apres page, tant
    /// qu'il rend vrai.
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

/// Les valeurs des cles d'un groupe, `None` pour celles qu'il n'a pas.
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

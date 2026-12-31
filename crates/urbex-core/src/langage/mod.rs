//! UPL engine, modelled on the observed behaviour of Splunk. The `compat/` corpus
//! compares the answers with those of a real Splunk.

mod agregats;
mod anomalies;
mod bases;
mod cluster;
mod commandes;
mod comptes;
mod enrichir;
mod expr;
mod flux;
mod geo;
mod geom;
mod graphes;
mod json;
mod kmeans;
mod macros;
mod metriques;
mod modeles;
mod pivot;
mod predire;
mod recherche;
pub mod resumes;
mod serveur;
pub mod temps;
mod utiles;
mod valeur;
mod xpath;

use crate::backend::{Backend, Part, TOUT};
use crate::event::{Event, FieldValue};
use crate::time::{au_fuseau, fuseau_du_compte, Fuseau};
use anyhow::{bail, Result};
pub(crate) use commandes::virgules;
pub(crate) use expr::{analyser, E};
pub(crate) use json::J;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub use valeur::Nb;
pub use valeur::{Ligne, Val};

/// Rows being processed and the order of their columns.
#[derive(Debug, Clone, Default)]
pub(crate) struct Tab {
    /// Columns whose order is fixed; the others follow, sorted.
    cols: Vec<String>,
    lignes: Vec<Ligne>,
    /// Expressions of `fieldformat`, applied at display.
    formats: Vec<(String, expr::E)>,
    /// Separator of a multivalue field, for `nomv`.
    delims: HashMap<String, String>,
}

/// Result of a search.
#[derive(Debug, Clone, Default)]
pub struct Resultat {
    pub champs: Vec<String>,
    pub lignes: Vec<Ligne>,
    /// True if the search produces a table and not events.
    pub transformante: bool,
    /// Number of events read from the indexes.
    pub evenements: usize,
    /// True if a command missed some events: the result is partial.
    pub tronque: bool,
    /// Events an event search could keep.
    pub limite: usize,
    /// Messages for the user, for example an unreachable indexer.
    pub avis: Vec<String>,
    /// Information, for example the SQL sent to a database.
    pub infos: Vec<String>,
    /// Time zone of the account that searched: its dates are displayed that way.
    pub fuseau: Option<Fuseau>,
}

impl Resultat {
    /// A row as a JSON object, without its null fields.
    pub fn objet(&self, l: &Ligne) -> serde_json::Value {
        l.keys()
            .map(|c| (c.clone(), self.json(l, c)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    /// Displayed value: `_time` is an ISO 8601 date.
    pub fn json(&self, l: &Ligne, champ: &str) -> serde_json::Value {
        match (champ, l.get(champ)) {
            (_, None) => serde_json::Value::Null,
            ("_time", Some(v)) => v.f64().map_or_else(
                || v.json(),
                |t| au_fuseau(self.fuseau, || temps::iso(t)).into(),
            ),
            (_, Some(v)) => v.json(),
        }
    }

    /// `_time` in an export: `2026-10-26 08:33:20.000 CET`.
    pub fn date_d_export(&self, l: &Ligne) -> Option<String> {
        let t = l.get("_time")?.f64()?;
        au_fuseau(self.fuseau, || temps::strftime(t, "%F %T.%3N %Z"))
    }
}

/// Maximum number of events kept in memory. `stats`, `chart` and the commands that
/// are computed while reading are not subject to it.
pub const MAX_EVENEMENTS: usize = 500_000;

/// Bounds and limits of a search.
#[derive(Debug, Clone, Copy)]
pub struct Periode {
    /// Secondes depuis 1970.
    pub earliest: Option<f64>,
    pub latest: Option<f64>,
}

impl Periode {
    fn bornes(&self) -> (Option<f64>, Option<f64>) {
        (self.earliest, self.latest)
    }

    /// Reads bounds `-24h`, `now`, `1797724800.250`. "0" or empty: no bound.
    pub fn lire(earliest: &str, latest: &str) -> Periode {
        let mut p = Periode::a_l_instant(earliest, latest, temps::maintenant());
        // A search that ends "now" sees what has just been received: `maintenant`
        // stops at the start of the current second.
        if latest.eq_ignore_ascii_case("now") {
            p.latest = Some((crate::time::now_millis() + 1) as f64 / 1000.0);
        }
        p
    }

    /// Like `lire`, "now" being the instant `t`.
    pub fn a_l_instant(earliest: &str, latest: &str, t: f64) -> Periode {
        Periode {
            earliest: temps::borne(earliest, t).filter(|t| *t > 0.0),
            latest: temps::borne(latest, t),
        }
    }
}

/// Counters shared with the subsearches.
#[derive(Default)]
struct Bilan {
    lus: AtomicUsize,
    tronque: AtomicBool,
}

pub(crate) struct Moteur<'a> {
    backend: &'a dyn Backend,
    bilan: &'a Bilan,
    periode: Periode,
    limite: usize,
    niveau: usize,
    /// Events of the store to read.
    part: &'a Part,
}

const TRANSFORMANTES: &[&str] = &[
    "stats",
    "chart",
    "timechart",
    "geostats",
    "top",
    "rare",
    "table",
    "tstats",
    "metadata",
    "eventcount",
    "transpose",
    "xyseries",
    "untable",
    "contingency",
    "fieldsummary",
    "makeresults",
    "gentimes",
    "format",
    "return",
    "addcoltotals",
    "correlate",
    "inputlookup",
    "dbxquery",
    "dbinspect",
    "mstats",
    "mcatalog",
    "pivot",
    "rest",
    "loadjob",
];

/// True if the search produces a table.
pub fn est_transformante(backend: &dyn Backend, requete: &str) -> bool {
    macros::resoudre(backend, requete, true).is_ok_and(|(c, _)| {
        c.iter().any(|(n, args)| {
            let evenements =
                n == "loadjob" && Options::lire(args, &["events"]).bool("events", false);
            TRANSFORMANTES.contains(&n.as_str()) && !evenements
        })
    })
}

/// Adds "search" to a query that omits it: that is the role of the interface, of
/// the command line and of saved searches, not of the API.
pub fn completer(requete: &str) -> String {
    let t = requete.trim();
    if t.starts_with('|') || t.to_ascii_lowercase().starts_with("search ") {
        t.to_string()
    } else {
        format!("search {t}")
    }
}

/// Checks what can be checked without running: commands and expressions.
pub fn verifier(backend: &dyn Backend, requete: &str) -> Result<()> {
    let (commandes, _) = macros::resoudre(backend, requete, true)?;
    for (i, (nom, args)) in commandes.into_iter().enumerate() {
        if !commandes::connue(&nom) {
            bail!("Unknown search command '{nom}'.");
        }
        commandes::bien_placee(&nom, i == 0)?;
        let libre = crochets(&args).is_empty();
        match nom.as_str() {
            "search" if libre => drop(recherche::analyser(&args)?),
            "where" if libre && !args.is_empty() => drop(
                expr::analyser(&args)
                    .map_err(|e| anyhow::anyhow!("Error in 'where' command: {e}"))?,
            ),
            "eval" if libre => drop(commandes::affectations(&args)?),
            _ => {}
        }
    }
    Ok(())
}

/// Runs a complete search.
pub fn executer(
    backend: &dyn Backend,
    requete: &str,
    periode: Periode,
    limite: usize,
) -> Result<Resultat> {
    let bilan = Bilan::default();
    let mut m = Moteur {
        backend,
        bilan: &bilan,
        periode,
        limite,
        niveau: 0,
        part: &TOUT,
    };
    let tab = m.pipeline(requete, None)?;
    let mut r = finir(tab);
    r.transformante = est_transformante(backend, requete);
    r.evenements = bilan.lus.load(Ordering::Relaxed);
    r.tronque = bilan.tronque.load(Ordering::Relaxed);
    r.limite = limite;
    Ok(r)
}

/// Applies the formats and fixes the list of columns.
fn finir(tab: Tab) -> Resultat {
    let mut lignes = tab.lignes;
    for l in &mut lignes {
        for (nom, e) in &tab.formats {
            let v = e.calc(l);
            l.insert(nom.clone(), v);
        }
        l.retain(|_, v| !v.est_nul());
    }
    let presents: HashSet<&String> = lignes.iter().flat_map(|l| l.keys()).collect();
    if presents.is_empty() {
        return Resultat::default();
    }
    let mut autres: Vec<String> = presents
        .into_iter()
        .filter(|c| !tab.cols.contains(c))
        .cloned()
        .collect();
    autres.sort();
    let mut champs = tab.cols;
    champs.extend(autres);
    Resultat {
        champs,
        lignes,
        fuseau: fuseau_du_compte(),
        ..Default::default()
    }
}

impl Tab {
    /// All the columns, in display order.
    fn colonnes(&self) -> Vec<String> {
        let mut vus: HashSet<&String> = self.cols.iter().collect();
        let mut autres = Vec::new();
        for l in &self.lignes {
            for c in l.keys() {
                if vus.insert(c) {
                    autres.push(c.clone());
                }
            }
        }
        autres.sort();
        let mut out = self.cols.clone();
        out.extend(autres);
        out
    }

    /// Effect of going through a script, which Splunk uses for some commands: the order
    /// of columns is fixed, texts lose their edge blanks, an empty text becomes null
    /// and several values make only one.
    fn par_script(&mut self) {
        self.cols = self.colonnes();
        for l in &mut self.lignes {
            for v in l.values_mut() {
                match v {
                    Val::Mv(m) => *v = Val::Txt(m.join("\n").trim().into()),
                    Val::Txt(s) if s.trim() != s => *v = Val::txt(s.trim()),
                    _ => {}
                }
            }
            l.retain(|_, v| !matches!(v, Val::Txt(s) if s.is_empty()));
        }
    }

    fn de(cols: Vec<String>, lignes: Vec<Ligne>) -> Tab {
        Tab {
            cols,
            lignes,
            ..Default::default()
        }
    }
}

impl Moteur<'_> {
    fn pipeline(&mut self, requete: &str, entree: Option<Tab>) -> Result<Tab> {
        if self.niveau > 8 {
            bail!("Too many nested subsearches.");
        }
        let generatrice = entree.is_none();
        let (commandes, p) = macros::resoudre(self.backend, requete, generatrice)?;
        self.periode.earliest = self.periode.earliest.or(p.earliest);
        self.periode.latest = self.periode.latest.or(p.latest);
        let mut tab = entree.unwrap_or_default();
        let mut faites = 0;
        if generatrice && commandes.first().is_some_and(|c| c.0 == "search") {
            (tab, faites) = self.au_fil(&commandes)?;
        } else if generatrice && commandes.first().is_some_and(|c| c.0 == "dbxquery") {
            (tab, faites) = self.depuis_une_base(&commandes)?;
        }
        for (i, (nom, args)) in commandes.iter().enumerate().skip(faites) {
            tab = self.commande(nom, args, tab, i == 0 && generatrice)?;
        }
        Ok(tab)
    }

    /// Runs a subsearch, on its own time range.
    fn sous(&self, requete: &str) -> Result<Tab> {
        let mut m = Moteur {
            niveau: self.niveau + 1,
            ..*self
        };
        m.pipeline(requete, None)
    }

    /// Replaces each `[subsearch]` by the text it returns.
    fn substituer(&self, args: &str) -> Result<String> {
        let mut out = String::new();
        let mut i = 0;
        for (a, b) in crochets(args) {
            out += &args[i..a];
            let tab = self.sous(&args[a + 1..b])?;
            let direct = tab
                .lignes
                .first()
                .and_then(|l| l.get("search"))
                .filter(|_| tab.lignes.len() == 1);
            out += &match direct {
                Some(v) => v.texte(),
                None => commandes::formater(&tab, &commandes::Format::default()),
            };
            i = b + 1;
        }
        Ok(out + &args[i..])
    }
}

/// Rebuilds an event from a row, for the endpoints that expect one.
pub(crate) fn evenement(l: &Ligne) -> Event {
    let texte = |c: &str| l.get(c).map(Val::texte).unwrap_or_default();
    const META: &[&str] = &["_time", "_raw", "host", "source", "sourcetype", "index"];
    let champ = |v: &Val| match v {
        Val::Mv(m) => FieldValue::Multi(m.iter().cloned().map(FieldValue::Str).collect()),
        v => FieldValue::Str(v.texte()),
    };
    Event {
        time: l
            .get("_time")
            .and_then(Val::f64)
            .map_or(0, |t| (t * 1000.0).round() as i64),
        index: texte("index"),
        host: texte("host"),
        source: texte("source"),
        sourcetype: texte("sourcetype"),
        raw: texte("_raw"),
        fields: l
            .iter()
            .filter(|(k, _)| !META.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), champ(v)))
            .collect(),
    }
}

/// Value of `_time`, with only the decimals of its millisecond.
fn heure(ms: i64) -> Val {
    let t = ms as f64 / 1000.0;
    let dec = [(1000, 0), (100, 1), (10, 2)]
        .iter()
        .find(|(p, _)| ms % p == 0)
        .map_or(3, |p| p.1);
    Val::Num(if dec == 0 {
        Nb::exact(t)
    } else {
        Nb::avec(t, dec)
    })
}

/// `_time` of a result, written `2026-12-20T10:00:00.000+00:00`.
pub(crate) fn heure_iso(s: &str) -> Option<Val> {
    let d = chrono::DateTime::parse_from_rfc3339(s).ok()?;
    Some(heure(d.timestamp_millis()))
}

/// Indexed fields and metadata of an event.
pub(crate) fn ligne_de_base(e: &Event, garde: impl Fn(&str) -> bool) -> Ligne {
    let mut l = Ligne::new();
    for (k, v) in e.fields.iter().filter(|(k, _)| garde(k)) {
        let v = match v {
            FieldValue::Null => continue,
            FieldValue::Multi(m) => Val::liste(m.iter().map(FieldValue::to_text).collect()),
            v => Val::Txt(v.to_text()),
        };
        l.insert(k.clone(), v);
    }
    l.insert("_time".into(), heure(e.time));
    for (k, v) in [
        ("_raw", &e.raw),
        ("host", &e.host),
        ("source", &e.source),
        ("sourcetype", &e.sourcetype),
        ("index", &e.index),
    ] {
        if garde(k) {
            l.insert(k.into(), Val::txt(v));
        }
    }
    if garde("linecount") {
        let n = e.raw.split('\n').count();
        l.insert("linecount".into(), Val::nb(n as f64));
    }
    if garde("splunk_server") {
        l.insert("splunk_server".into(), Val::txt("urbex"));
    }
    l
}

/// Automatic extraction: JSON object, otherwise `key=value` pairs.
pub(crate) fn extraire(raw: &str) -> BTreeMap<String, Val> {
    let mut out: BTreeMap<String, Val> = BTreeMap::new();
    let t = raw.trim();
    if t.starts_with(['{', '[']) {
        if let Some(j) = json::J::lire(t) {
            return regrouper(j.aplatir());
        }
    }
    for (k, v) in paires(raw, None, None) {
        out.entry(k).or_insert(Val::Txt(v));
    }
    out
}

/// Gathers the values of the same field.
pub(crate) fn regrouper(l: Vec<(String, String)>) -> BTreeMap<String, Val> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    l.into_iter()
        .for_each(|(k, v)| m.entry(k).or_default().push(v));
    m.into_iter().map(|(k, v)| (k, Val::liste(v))).collect()
}

/// The closing parenthesis of `c`.
fn fermante(c: char) -> Option<char> {
    Some(match c {
        '[' => ']',
        '(' => ')',
        '{' => '}',
        '<' => '>',
        _ => return None,
    })
}

/// End of the block that opens at the start of `s`, closing included.
fn bloc(s: &str) -> Option<usize> {
    let ouvre = s.chars().next()?;
    let ferme = fermante(ouvre)?;
    let mut n = 0usize;
    for (i, c) in s.char_indices() {
        if c == ouvre {
            n += 1;
        } else if c == ferme {
            n -= 1;
            if n == 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

/// Value without quotes at the start of `s`: its end, and where to resume reading.
/// A `[...]` block is taken whole there, then read again for its own pairs; `ferme`
/// is the closing character of the block that holds the pair.
fn valeur_nue(s: &str, est_fin: impl Fn(char) -> bool, ferme: Option<char>) -> (usize, usize) {
    let (mut i, mut reprise) = (0, None);
    while let Some(c) = s[i..].chars().next() {
        if est_fin(c) || Some(c) == ferme {
            break;
        }
        if let Some(n) = bloc(&s[i..]) {
            reprise = reprise.or(Some(i));
            i += n;
            if i == n {
                break;
            }
        } else {
            i += c.len_utf8();
        }
    }
    (i, reprise.unwrap_or(i))
}

/// Key/value pairs of a text. Without given separators, a value stops at a blank,
/// at `,;&|` or at the end of the `[...]` block that contains it.
pub(crate) fn paires(raw: &str, entre: Option<&str>, egal: Option<&str>) -> Vec<(String, String)> {
    let egal = egal.unwrap_or("=");
    let est_fin = |c: char| match entre {
        Some(e) => e.contains(c),
        None => c.is_whitespace() || ",;&|".contains(c),
    };
    let mut out = Vec::new();
    let mut ouverts: Vec<char> = Vec::new();
    let mut r = raw;
    while let Some(i) = r.find(|c: char| egal.contains(c)) {
        let (avant, apres) = (&r[..i], &r[i + 1..]);
        for c in avant.chars() {
            if let Some(f) = fermante(c) {
                ouverts.push(f);
            } else if ouverts.last() == Some(&c) {
                ouverts.pop();
            }
        }
        let cle_ok = |c: char| c.is_alphanumeric() || "_.:-".contains(c);
        let debut = match entre {
            Some(_) => avant.rfind(est_fin).map_or(0, |i| i + 1),
            None => avant
                .char_indices()
                .rev()
                .take_while(|(_, c)| cle_ok(*c))
                .last()
                .map_or(i, |(i, _)| i),
        };
        let cle = avant[debut..].trim();
        let (val, reste) = if let Some(q) = apres.strip_prefix('"') {
            let mut fin = q.len();
            let mut echap = false;
            for (j, c) in q.char_indices() {
                match c {
                    '"' if !echap => {
                        fin = j;
                        break;
                    }
                    c => echap = c == '\\' && !echap,
                }
            }
            (
                q[..fin].replace("\\\"", "\""),
                q.get(fin + 1..).unwrap_or(""),
            )
        } else if entre.is_some() {
            let fin = apres.find(est_fin).unwrap_or(apres.len());
            (apres[..fin].to_string(), &apres[fin..])
        } else {
            let (fin, reprise) = valeur_nue(apres, est_fin, ouverts.last().copied());
            (apres[..fin].to_string(), &apres[reprise..])
        };
        let lettre = cle.starts_with(|c: char| c.is_alphabetic() || c == '_');
        if lettre && !val.is_empty() {
            let cle = cle.replace(|c: char| !(c.is_alphanumeric() || "_.:".contains(c)), "_");
            out.push((cle, val));
            r = reste;
        } else {
            r = apres;
        }
    }
    out
}

/// Positions of the top-level `[...]`, outside quotes.
pub(crate) fn crochets(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let (mut n, mut debut) = (0usize, 0);
    balayer(s, |i, c| match c {
        '[' => {
            if n == 0 {
                debut = i;
            }
            n += 1;
        }
        ']' if n > 0 => {
            n -= 1;
            if n == 0 {
                out.push((debut, i));
            }
        }
        _ => {}
    });
    out
}

/// Walks the characters outside quotes. Returns false if a quote stays open.
fn balayer(s: &str, mut f: impl FnMut(usize, char)) -> bool {
    let (mut cite, mut echap) = (false, false);
    for (i, c) in s.char_indices() {
        if echap {
            echap = false;
        } else if c == '\\' {
            echap = true;
        } else if c == '"' {
            cite = !cite;
            f(i, c);
        } else if !cite {
            f(i, c);
        }
    }
    !cite
}

/// Replaces with a blank the ```...``` comments, outside quotes.
fn sans_commentaires(s: &str) -> Result<String> {
    let mut out = String::new();
    let mut r = s;
    loop {
        // A quote opened in a comment does not count: each comment is removed before
        // reading on.
        let mut debut = None;
        balayer(r, |i, _| {
            if debut.is_none() && r[i..].starts_with("```") {
                debut = Some(i);
            }
        });
        let Some(i) = debut else {
            return Ok(out + r);
        };
        let Some(j) = r[i + 3..].find("```") else {
            bail!("Error in 'SearchParser': Missing comment closing tickmarks.");
        };
        out += &r[..i];
        out.push(' ');
        r = &r[i + 3 + j + 3..];
    }
}

/// Splits a search into commands: (name, arguments).
pub(crate) fn decouper(requete: &str) -> Result<Vec<(String, String)>> {
    let q = sans_commentaires(requete)?;
    let q = q.trim();
    let mut coupes = Vec::new();
    let mut n = 0i32;
    let ferme = balayer(q, |i, c| match c {
        '[' => n += 1,
        ']' => n -= 1,
        '|' if n == 0 => coupes.push(i),
        _ => {}
    });
    if !ferme {
        bail!("Unbalanced quotes.");
    }
    let mut segments = Vec::new();
    let mut d = 0;
    for i in coupes.into_iter().chain([q.len()]) {
        segments.push(q[d..i].trim());
        d = i + 1;
    }
    if segments[0].is_empty() {
        segments.remove(0);
    }
    let mut out = Vec::new();
    for s in &segments {
        let fin = s
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(s.len());
        let nom = s[..fin].to_lowercase();
        if nom.is_empty() {
            let c = s.chars().next().unwrap_or('|');
            bail!("Error in 'SearchParser': Missing a search command before '{c}'.");
        }
        out.push((nom, s[fin..].trim().to_string()));
    }
    Ok(out)
}

/// Words separated by blanks or commas, outside quotes, parentheses and brackets.
/// The blanks around `=` are removed.
pub(crate) fn mots(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut mot = String::new();
    let mut colle = false;
    let (mut cite, mut echap, mut n) = (false, false, 0i32);
    for c in s.chars() {
        if cite || echap {
            mot.push(c);
            if echap {
                echap = false;
            } else if c == '\\' {
                echap = true;
            } else if c == '"' {
                cite = false;
            }
            continue;
        }
        if n == 0 && (c.is_whitespace() || c == ',') {
            if !mot.is_empty() && !(mot.ends_with('=') && c != ',') {
                out.push(std::mem::take(&mut mot));
            }
            continue;
        }
        if n == 0 && c == '=' && mot.is_empty() && !out.is_empty() {
            mot = out.pop().unwrap();
            colle = true;
        }
        match c {
            '"' => cite = true,
            '\\' => echap = true,
            '(' | '[' => n += 1,
            ')' | ']' => n -= 1,
            _ => {}
        }
        mot.push(c);
    }
    let _ = colle;
    if !mot.is_empty() {
        out.push(mot);
    }
    out
}

/// Removes the quotes of a word.
pub(crate) fn nu(s: &str) -> String {
    match s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(x) => x.replace("\\\"", "\"").replace("\\\\", "\\"),
        None => s.to_string(),
    }
}

/// `name=value` options of a command, separated from the rest of its arguments.
pub(crate) struct Options {
    o: HashMap<String, String>,
    pub reste: Vec<String>,
}

impl Options {
    pub fn lire(args: &str, noms: &[&str]) -> Options {
        Options::des_mots(mots(args), noms)
    }

    pub fn des_mots(mots: Vec<String>, noms: &[&str]) -> Options {
        let (mut o, mut reste) = (HashMap::new(), Vec::new());
        for m in mots {
            match m.split_once('=') {
                Some((k, v)) if noms.contains(&k.to_lowercase().as_str()) => {
                    o.insert(k.to_lowercase(), nu(v));
                }
                _ => reste.push(m),
            }
        }
        Options { o, reste }
    }

    pub fn texte(&self, nom: &str) -> Option<&str> {
        self.o.get(nom).map(String::as_str)
    }

    pub fn ou(&self, nom: &str, defaut: &str) -> String {
        self.texte(nom).unwrap_or(defaut).to_string()
    }

    pub fn bool(&self, nom: &str, defaut: bool) -> bool {
        self.texte(nom).map_or(defaut, |v| {
            matches!(v.to_lowercase().as_str(), "t" | "true" | "1" | "yes")
        })
    }

    pub fn nombre(&self, nom: &str, defaut: usize) -> Result<usize> {
        match self.texte(nom) {
            Some(v) => v
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid value '{v}' for option '{nom}'.")),
            None => Ok(defaut),
        }
    }
}

/// Refuses a `srchFilter` that would make all the searches of a role fail.
pub fn verifier_filtre(filtre: &str) -> Result<()> {
    let r = recherche::analyser(filtre)?;
    if r.earliest.is_some() || r.latest.is_some() {
        bail!("time operators are not allowed.");
    }
    Ok(())
}

#[cfg(test)]
mod tests;

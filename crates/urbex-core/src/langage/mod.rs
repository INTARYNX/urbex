//! Moteur UPL, cale sur le comportement observe de Splunk. Le corpus `compat/` compare les reponses a celles d'un
//! vrai Splunk.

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

/// Lignes en cours de traitement et ordre de leurs colonnes.
#[derive(Debug, Clone, Default)]
pub(crate) struct Tab {
    /// Colonnes dont l'ordre est fixe ; les autres suivent, triees.
    cols: Vec<String>,
    lignes: Vec<Ligne>,
    /// Expressions de `fieldformat`, appliquees a l'affichage.
    formats: Vec<(String, expr::E)>,
    /// Separateur d'un champ a plusieurs valeurs, pour `nomv`.
    delims: HashMap<String, String>,
}

/// Resultat d'une recherche.
#[derive(Debug, Clone, Default)]
pub struct Resultat {
    pub champs: Vec<String>,
    pub lignes: Vec<Ligne>,
    /// Vrai si la recherche produit un tableau et non des evenements.
    pub transformante: bool,
    /// Nombre d'evenements lus dans les index.
    pub evenements: usize,
    /// Vrai si une commande a manque des evenements : le resultat est partiel.
    pub tronque: bool,
    /// Messages pour l'utilisateur, par exemple un indexeur injoignable.
    pub avis: Vec<String>,
    /// Informations, par exemple le SQL envoye a une base.
    pub infos: Vec<String>,
    /// Fuseau du compte qui a cherche : ses dates s'affichent ainsi.
    pub fuseau: Option<Fuseau>,
}

impl Resultat {
    /// Une ligne en objet JSON, sans ses champs nuls.
    pub fn objet(&self, l: &Ligne) -> serde_json::Value {
        l.keys()
            .map(|c| (c.clone(), self.json(l, c)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    /// Valeur affichee : `_time` est une date ISO 8601.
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

    /// `_time` dans un export : `2026-10-26 08:33:20.000 CET`.
    pub fn date_d_export(&self, l: &Ligne) -> Option<String> {
        let t = l.get("_time")?.f64()?;
        au_fuseau(self.fuseau, || temps::strftime(t, "%F %T.%3N %Z"))
    }
}

/// Nombre maximal d'evenements gardes en memoire. `stats`, `chart` et les
/// commandes qui se calculent au fil de la lecture n'y sont pas soumises.
pub const MAX_EVENEMENTS: usize = 500_000;

/// Bornes et limites d'une recherche.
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

    /// Lit des bornes `-24h`, `now`, `1797724800.250`. « 0 » ou vide :
    /// aucune borne.
    pub fn lire(earliest: &str, latest: &str) -> Periode {
        Periode::a_l_instant(earliest, latest, temps::maintenant())
    }

    /// Comme `lire`, « now » etant l'instant `t`.
    pub fn a_l_instant(earliest: &str, latest: &str, t: f64) -> Periode {
        Periode {
            earliest: temps::borne(earliest, t).filter(|t| *t > 0.0),
            latest: temps::borne(latest, t),
        }
    }
}

/// Compteurs partages avec les sous-recherches.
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
    /// Evenements du magasin a lire.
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

/// Vrai si la recherche produit un tableau.
pub fn est_transformante(backend: &dyn Backend, requete: &str) -> bool {
    macros::resoudre(backend, requete, true).is_ok_and(|(c, _)| {
        c.iter().any(|(n, args)| {
            let evenements =
                n == "loadjob" && Options::lire(args, &["events"]).bool("events", false);
            TRANSFORMANTES.contains(&n.as_str()) && !evenements
        })
    })
}

/// Ajoute « search » a une requete qui l'omet : c'est le role de l'interface, de
/// la ligne de commande et des recherches sauvegardees, pas de l'API.
pub fn completer(requete: &str) -> String {
    let t = requete.trim();
    if t.starts_with('|') || t.to_ascii_lowercase().starts_with("search ") {
        t.to_string()
    } else {
        format!("search {t}")
    }
}

/// Verifie ce qui peut l'etre sans executer : commandes et expressions.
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

/// Execute une recherche complete.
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
    Ok(r)
}

/// Applique les formats et fixe la liste des colonnes.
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
    /// Toutes les colonnes, dans l'ordre d'affichage.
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

    /// Effet du passage par un script, que Splunk emploie pour certaines commandes :
    /// l'ordre des colonnes est fixe, les textes perdent leurs blancs de bord, un
    /// texte vide devient nul et plusieurs valeurs n'en font plus qu'une.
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

    /// Execute une sous-recherche, sur sa propre periode.
    fn sous(&self, requete: &str) -> Result<Tab> {
        let mut m = Moteur {
            niveau: self.niveau + 1,
            ..*self
        };
        m.pipeline(requete, None)
    }

    /// Remplace chaque `[sous-recherche]` par le texte qu'elle rend.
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

/// Refait un evenement d'une ligne, pour les ressources qui en attendent un.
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

/// Valeur de `_time`, avec les seules decimales de sa milliseconde.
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

/// `_time` d'un resultat, ecrit `2026-12-20T10:00:00.000+00:00`.
pub(crate) fn heure_iso(s: &str) -> Option<Val> {
    let d = chrono::DateTime::parse_from_rfc3339(s).ok()?;
    Some(heure(d.timestamp_millis()))
}

/// Champs indexes et metadonnees d'un evenement.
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

/// Extraction automatique : objet JSON, sinon paires `cle=valeur`.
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

/// Rassemble les valeurs d'un meme champ.
pub(crate) fn regrouper(l: Vec<(String, String)>) -> BTreeMap<String, Val> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    l.into_iter()
        .for_each(|(k, v)| m.entry(k).or_default().push(v));
    m.into_iter().map(|(k, v)| (k, Val::liste(v))).collect()
}

/// La parenthese fermante de `c`.
fn fermante(c: char) -> Option<char> {
    Some(match c {
        '[' => ']',
        '(' => ')',
        '{' => '}',
        '<' => '>',
        _ => return None,
    })
}

/// Fin du bloc qui s'ouvre au debut de `s`, fermante comprise.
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

/// Valeur sans guillemets au debut de `s` : sa fin, et l'endroit ou reprendre
/// la lecture. Un bloc `[...]` y est pris entier, puis relu pour ses propres
/// paires ; `ferme` est la fermante du bloc qui contient la paire.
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

/// Paires cle/valeur d'un texte. Sans separateurs donnes, une valeur
/// s'arrete a un blanc, a `,;&|` ou a la fin du bloc `[...]` qui la contient.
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

/// Positions des `[...]` de premier niveau, hors guillemets.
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

/// Parcourt les caracteres hors guillemets. Rend faux si un guillemet reste
/// ouvert.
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

/// Remplace par un blanc les commentaires ```...```, hors guillemets.
fn sans_commentaires(s: &str) -> Result<String> {
    let mut out = String::new();
    let mut r = s;
    loop {
        // Un guillemet ouvert dans un commentaire ne compte pas : chaque
        // commentaire est retire avant de lire la suite.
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

/// Decoupe une recherche en commandes : (nom, arguments).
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

/// Mots separes par des blancs ou des virgules, hors guillemets, parentheses
/// et crochets. Les blancs autour de `=` sont retires.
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

/// Retire les guillemets d'un mot.
pub(crate) fn nu(s: &str) -> String {
    match s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(x) => x.replace("\\\"", "\"").replace("\\\\", "\\"),
        None => s.to_string(),
    }
}

/// Options `nom=valeur` d'une commande, separees du reste de ses arguments.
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

/// Refuse un `srchFilter` qui ferait echouer toutes les recherches d'un role.
pub fn verifier_filtre(filtre: &str) -> Result<()> {
    let r = recherche::analyser(filtre)?;
    if r.earliest.is_some() || r.latest.is_some() {
        bail!("time operators are not allowed.");
    }
    Ok(())
}

#[cfg(test)]
mod tests;

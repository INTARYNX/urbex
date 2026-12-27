//! Moteur UPL, cale sur le comportement observe de Splunk. Le corpus `compat/` compare les reponses a celles d'un
//! vrai Splunk.

mod agregats;
mod commandes;
mod enrichir;
mod expr;
mod graphes;
mod json;
mod macros;
mod modeles;
mod recherche;
mod serveur;
mod temps;
mod valeur;

use crate::backend::{Backend, SearchRequest};
use crate::event::{Event, FieldValue};
use anyhow::{bail, Result};
pub(crate) use commandes::sed;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
pub(crate) use temps::strptime;
use valeur::Nb;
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
    /// Vrai si une lecture a atteint la limite : le resultat est partiel.
    pub tronque: bool,
    /// Messages pour l'utilisateur, par exemple un indexeur injoignable.
    pub avis: Vec<String>,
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
            ("_time", Some(v)) => v.f64().map_or_else(|| v.json(), |t| temps::iso(t).into()),
            (_, Some(v)) => v.json(),
        }
    }
}

/// Nombre maximal d'evenements lus par une recherche.
pub const MAX_EVENEMENTS: usize = 500_000;

/// Bornes et limites d'une recherche.
#[derive(Debug, Clone, Copy)]
pub struct Periode {
    /// Secondes depuis 1970.
    pub earliest: Option<f64>,
    pub latest: Option<f64>,
}

impl Periode {
    /// Lit des bornes `-24h`, `now`, `1797724800.250`. « 0 » ou vide :
    /// aucune borne.
    pub fn lire(earliest: &str, latest: &str) -> Periode {
        let t = temps::maintenant();
        Periode {
            earliest: temps::borne(earliest, t).filter(|t| *t > 0.0),
            latest: temps::borne(latest, t),
        }
    }
}

/// Compteurs partages avec les sous-recherches.
#[derive(Default)]
struct Bilan {
    lus: Cell<usize>,
    tronque: Cell<bool>,
}

pub(crate) struct Moteur<'a> {
    backend: &'a dyn Backend,
    bilan: &'a Bilan,
    periode: Periode,
    limite: usize,
    niveau: usize,
}

const TRANSFORMANTES: &[&str] = &[
    "stats",
    "chart",
    "timechart",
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
    };
    let tab = m.pipeline(requete, None)?;
    let mut r = finir(tab);
    r.transformante = est_transformante(backend, requete);
    r.evenements = bilan.lus.get();
    r.tronque = bilan.tronque.get();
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
        for (i, (nom, args)) in commandes.iter().enumerate() {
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

    /// Lit les evenements qui satisfont une recherche, du plus recent au
    /// plus ancien.
    fn chercher(&mut self, args: &str) -> Result<Tab> {
        let mut r = recherche::analyser(&self.substituer(args)?)
            .map_err(|e| anyhow::anyhow!("Error in 'search' command: {e}"))?;
        r.r = r.r.avec_index(&self.backend.index_defaut());
        if let Some(c) = self.backend.context() {
            r.r = r.r.avec_tags(&c.connaissances.tags);
        }
        // Les bornes ecrites dans la recherche priment sur la periode.
        self.periode.earliest = r.earliest.or(self.periode.earliest);
        self.periode.latest = r.latest.or(self.periode.latest);
        let lignes = self.lire(&r)?;
        Ok(Tab {
            lignes,
            ..Default::default()
        })
    }

    /// Lit les evenements d'une recherche que le role laisse voir.
    fn lire(&self, r: &recherche::Recherche) -> Result<Vec<Ligne>> {
        let Some(filtre) = self.backend.filtre() else {
            return self.lire_sans_filtre(r);
        };
        let f = recherche::analyser(&filtre)
            .map_err(|e| anyhow::anyhow!("Error in 'search' command: srchFilter: {e}"))?;
        if f.earliest.is_some() || f.latest.is_some() {
            bail!("Error in 'search' command: srchFilter cannot contain time operators.");
        }
        let f = match self.backend.context() {
            Some(c) => f.r.avec_tags(&c.connaissances.tags),
            None => f.r,
        };
        self.lire_sans_filtre(&recherche::Recherche {
            r: recherche::R::Et(vec![r.r.clone(), f]),
            ..*r
        })
    }

    fn lire_sans_filtre(&self, r: &recherche::Recherche) -> Result<Vec<Ligne>> {
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let mut req = SearchRequest {
            indexes: r.r.valeurs_imposees("index").unwrap_or_default(),
            earliest: self.periode.earliest.map(ms),
            latest: self.periode.latest.map(|t| ms(t) - 1),
            limit: self.limite,
            ..Default::default()
        };
        let mut mots = Vec::new();
        r.r.mots_imposes(&mut mots);
        req.terms = mots.into_iter().map(|m| (0, m)).collect();
        for champ in ["host", "source", "sourcetype"] {
            if let Some(v) = r.r.valeurs_imposees(champ) {
                req.metadata_any.push((champ.to_string(), v));
            }
        }
        let mut events = self.backend.search(&req)?;
        if events.len() >= self.limite {
            self.bilan.tronque.set(true);
        }
        events.sort_by_key(|e| std::cmp::Reverse(e.time));
        let mut lignes = self.enrichir(&events)?;
        lignes.retain(|l| r.accepte(l));
        self.bilan.lus.set(self.bilan.lus.get() + lignes.len());
        Ok(lignes)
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

/// Champs indexes et metadonnees d'un evenement.
fn ligne_de_base(e: &Event) -> Ligne {
    let mut l = Ligne::new();
    for (k, v) in &e.fields {
        let v = match v {
            FieldValue::Null => continue,
            FieldValue::Multi(m) => Val::liste(m.iter().map(FieldValue::to_text).collect()),
            v => Val::Txt(v.to_text()),
        };
        l.insert(k.clone(), v);
    }
    let t = e.time as f64 / 1000.0;
    let dec = [(1000, 0), (100, 1), (10, 2)]
        .iter()
        .find(|(p, _)| e.time % p == 0)
        .map_or(3, |p| p.1);
    l.insert(
        "_time".into(),
        Val::Num(if dec == 0 {
            Nb::exact(t)
        } else {
            Nb::avec(t, dec)
        }),
    );
    for (k, v) in [
        ("_raw", &e.raw),
        ("host", &e.host),
        ("source", &e.source),
        ("sourcetype", &e.sourcetype),
        ("index", &e.index),
    ] {
        l.insert(k.into(), Val::txt(v));
    }
    l.insert(
        "linecount".into(),
        Val::nb(e.raw.split('\n').count() as f64),
    );
    l.insert("splunk_server".into(), Val::txt("urbex"));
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

/// Retire les commentaires ```...```.
fn sans_commentaires(s: &str) -> String {
    let mut out = String::new();
    let mut r = s;
    while let Some(i) = r.find("```") {
        out += &r[..i];
        let Some(j) = r[i + 3..].find("```") else {
            break;
        };
        r = &r[i + 3 + j + 3..];
    }
    out + r
}

/// Decoupe une recherche en commandes : (nom, arguments).
pub(crate) fn decouper(requete: &str) -> Result<Vec<(String, String)>> {
    let q = sans_commentaires(requete);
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

#[cfg(test)]
mod tests;

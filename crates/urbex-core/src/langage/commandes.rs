//! Commandes du pipeline, sauf `chart` et ses voisines (voir `graphes`).

use super::agregats::{self, Accu, Agregat, Arg, Plan, Reduit, F};
use super::expr::{self, E, T};
use super::flux::{Connu, Lecture, Prepare};
use super::geo::{booleen, option};
use super::graphes::Intervalle;
use super::metriques::{rendre_l_heure, TRANCHE};
use super::temps::{self, Pas};
use super::valeur::{captures_joker, comparer, comparer_axe, fixe, joker, Ligne, Nb, Val};
use super::{
    extraire, graphes, json, mots, nu, paires, predire, recherche, regrouper, Moteur, Options, Tab,
};
use crate::backend::Genre;
use crate::kvstore::KvTable;
use anyhow::{anyhow, bail, Result};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

const CONNUES: &str = " abstract accum addcoltotals addinfo addtotals anomalydetection append appendcols appendpipe autoregress bin \
bucket chart cluster collect contingency convert correlate datamodel dbinspect dbxlookup dbxoutput dbxquery dedup \
delta discretize eval eventcount eventstats extract fieldformat fields fieldsummary filldown fillnull \
foreach format from gentimes geostats head highlight iconify inputlookup iplocation join kmeans kv loadjob \
lookup makecontinuous makemv makeresults map mcatalog metadata mstats multikv multisearch mvcombine mvexpand \
nomv outlier outputlookup pivot predict rangemap rare regex rename replace rest return reverse rex \
savedsearch search selfjoin set sichart sirare sistats sitimechart sitop sort spath stats strcat streamstats summaryindex \
table tags tail timechart timewrap top transaction transpose trendline tstats union untable where xmlkv \
xpath xyseries ";

/// Commandes de Splunk qu'urbex n'offre pas.
const ABSENTES: &str = " analyzefields anomalies anomalousvalue arules associate audit bucketdir cofilter diff dump erex \
findtypes folderize gauge geom geomfilter history input inputcsv localize localop mcollect meventcollect \
mpreview msearch nearestneighbor outputcsv outputtext overlap rawstats redistribute relevancy reltime \
require run script scrub searchtxn sendalert sendemail setfields tscollect typeahead typelearner typer \
walklex x11 ";

/// Champs que `collect` renomme `orig_*` : l'evenement ecrit a les siens.
const ORIGINES: &[&str] = &["host", "index", "source", "sourcetype"];

fn echapper(t: &str) -> String {
    t.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn connue(nom: &str) -> bool {
    !nom.is_empty()
        && [CONNUES, ABSENTES]
            .iter()
            .any(|l| l.contains(&format!(" {nom} ")))
}

/// Refuse une commande qui doit ouvrir la recherche et ne l'ouvre pas.
pub fn bien_placee(nom: &str, premiere: bool) -> Result<()> {
    match nom {
        "savedsearch" | "pivot" if !premiere => bail!("Error in 'SearchParser': The {nom} command can only be used as the first command on a search"),
        "rest" | "loadjob" | "dbxquery" | "dbinspect" | "mcatalog" if !premiere => bail!("Error in '{nom}' command: This command must be the first command of a search."),
        _ => Ok(()),
    }
}

pub(super) fn sur_erreur(nom: &str) -> impl Fn(anyhow::Error) -> anyhow::Error + '_ {
    let nom = if nom == "eval" { "EvalCommand" } else { nom };
    move |e| {
        let s = e.to_string();
        // Une sous-recherche ou `Percentile must be...` portent deja leur texte.
        if s.starts_with("Error in ")
            || s.starts_with("Unknown search command")
            || s.starts_with("Percentile")
        {
            e
        } else {
            anyhow!("Error in '{nom}' command: {s}")
        }
    }
}

/// Decoupe sur les virgules de premier niveau.
pub(crate) fn virgules(s: &str) -> Vec<&str> {
    let (mut out, mut d, mut n, mut cite, mut echap) = (Vec::new(), 0, 0i32, None, false);
    for (i, c) in s.char_indices() {
        match (cite, c) {
            _ if echap => echap = false,
            (_, '\\') => echap = true,
            (Some(q), c) => {
                if c == q {
                    cite = None;
                }
            }
            (None, '"' | '\'') => cite = Some(c),
            (None, '(' | '[') => n += 1,
            (None, ')' | ']') => n -= 1,
            (None, ',') if n == 0 => {
                out.push(&s[d..i]);
                d = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[d..]);
    out
}

/// Affectations d'un `eval`.
pub fn affectations(args: &str) -> Result<Vec<(String, E)>> {
    let erreur = |m: &str| anyhow!("Error in 'EvalCommand': {m}");
    let usage =
        || erreur("Failed to parse the provided arguments. Usage: eval dest_key = expression.");
    let mut out = Vec::new();
    for a in virgules(args) {
        let a = a.trim();
        let fin = match a.chars().next() {
            Some(q @ ('"' | '\'')) => a[1..].find(q).map(|i| i + 2).ok_or_else(usage)?,
            _ => a.find('=').ok_or_else(usage)?,
        };
        let (dest, reste) = a.split_at(fin);
        let corps = reste
            .trim_start()
            .strip_prefix('=')
            .ok_or_else(usage)?
            .trim();
        let dest = nu(dest.trim());
        if dest.is_empty() || corps.is_empty() {
            return Err(usage());
        }
        let e = expr::analyser(corps).map_err(|e| erreur(&e.to_string()))?;
        if matches!(expr::typer(&e), Ok(T::Bool)) {
            return Err(erreur(
                "Fields cannot be assigned a boolean result. Instead, try if([bool expr], [expr], [expr]).",
            ));
        }
        out.push((dest, e));
    }
    Ok(out)
}

/// `p_{champ}` : la valeur du champ entre dans le nom.
fn nom_dynamique(dest: &str, l: &Ligne) -> Option<String> {
    if !dest.contains('{') || dest.contains("{}") {
        return Some(dest.to_string());
    }
    let mut out = String::new();
    let mut r = dest;
    while let Some((avant, apres)) = r.split_once('{') {
        let (champ, reste) = apres.split_once('}')?;
        out += avant;
        out += &l.get(champ)?.texte();
        r = reste;
    }
    Some(out + r)
}

pub(super) fn poser(l: &mut Ligne, nom: String, v: Val) {
    match v {
        Val::Nul | Val::Bool(_) => drop(l.remove(&nom)),
        v => drop(l.insert(nom, v)),
    }
}

/// Champs de la ligne que designe une liste de noms ou de motifs.
fn choisir(motifs: &[String], cols: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in motifs {
        if m.contains('*') {
            for c in cols {
                // Un champ nomme garde sa place, meme apres le joker.
                if captures_joker(m, c).is_some()
                    && !motifs.contains(c)
                    && (m.starts_with('_') || !c.starts_with('_'))
                    && !out.contains(c)
                {
                    out.push(c.clone());
                }
            }
        } else if !out.contains(m) {
            out.push(m.clone());
        }
    }
    out
}

fn noms(l: &[String]) -> Vec<String> {
    l.iter().map(|s| nu(s)).collect()
}

/// Separe `x as y` : (x, y).
pub(super) fn alias(m: &[String]) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut i = 0;
    while i < m.len() {
        if m[i].eq_ignore_ascii_case("as") && i + 1 < m.len() && !out.is_empty() {
            out.last_mut().unwrap().1 = Some(nu(&m[i + 1]));
            i += 2;
        } else {
            out.push((nu(&m[i]), None));
            i += 1;
        }
    }
    out
}

/// Contenu du premier crochet et texte qui le precede.
fn sous_recherche(args: &str) -> Result<(&str, &str)> {
    match super::crochets(args).first() {
        Some((a, b)) => Ok((args[..*a].trim(), args[a + 1..*b].trim())),
        None => bail!("The last argument must be a subsearch."),
    }
}

/// Separateurs de `format`.
pub struct Format {
    s: [String; 6],
    mvsep: String,
    max: usize,
}

impl Default for Format {
    fn default() -> Self {
        Format {
            s: ["(", "(", "AND", ")", "OR", ")"].map(String::from),
            mvsep: "OR".into(),
            max: usize::MAX,
        }
    }
}

/// Transforme des lignes en condition de recherche.
pub fn formater(tab: &Tab, f: &Format) -> String {
    let [ouvre, col, et, fin_col, ou, ferme] = &f.s;
    let lignes: Vec<String> = tab
        .lignes
        .iter()
        .take(f.max)
        .filter_map(|l| {
            let termes: Vec<String> = l
                .iter()
                .filter(|(k, v)| !k.starts_with('_') && !v.est_nul())
                .map(|(k, v)| {
                    let un = |x: &String| match k.as_str() {
                        "search" | "query" => x.clone(),
                        _ => format!("{k}=\"{}\"", x.replace('\\', "\\\\").replace('"', "\\\"")),
                    };
                    let l: Vec<String> = v.valeurs().iter().map(un).collect();
                    if l.len() == 1 {
                        l[0].clone()
                    } else {
                        format!("( {} )", l.join(&format!(" {} ", f.mvsep)))
                    }
                })
                .collect();
            (!termes.is_empty())
                .then(|| format!("{col} {} {fin_col}", termes.join(&format!(" {et} "))))
        })
        .collect();
    if lignes.is_empty() {
        return "NOT ()".into();
    }
    format!("{ouvre} {} {ferme}", lignes.join(&format!(" {ou} ")))
}

/// Une cle de tri.
struct Cle {
    champ: String,
    desc: bool,
    genre: String,
}

fn ip(s: &str) -> Option<Vec<u32>> {
    s.split('.')
        .map(|x| x.parse().ok())
        .collect::<Option<Vec<_>>>()
        .filter(|l| l.len() == 4)
}

fn trier(lignes: &mut [Ligne], cles: &[Cle]) {
    lignes.sort_by(|a, b| {
        for c in cles {
            let o = match (a.get(&c.champ), b.get(&c.champ)) {
                (None, None) => continue,
                (None, _) => return Ordering::Greater,
                (_, None) => return Ordering::Less,
                (Some(x), Some(y)) => {
                    let (x, y) = (x.texte(), y.texte());
                    match c.genre.as_str() {
                        "str" => x.cmp(&y),
                        "ip" => ip(&x).cmp(&ip(&y)).then_with(|| x.cmp(&y)),
                        _ => comparer(&x, &y),
                    }
                }
            };
            let o = if c.desc { o.reverse() } else { o };
            if o != Ordering::Equal {
                return o;
            }
        }
        Ordering::Equal
    });
}

fn cles_de_tri(m: &[String]) -> Vec<Cle> {
    let (mut out, mut desc) = (Vec::new(), false);
    for s in m {
        let (signe, corps) = match s.strip_prefix('-') {
            Some(r) => (Some(true), r),
            None => (
                s.strip_prefix('+').map(|_| false),
                s.strip_prefix('+').unwrap_or(s),
            ),
        };
        // « - a b » : un signe isole vaut pour tous les champs qui suivent.
        if let (Some(d), true) = (signe, corps.is_empty()) {
            desc = d;
            continue;
        }
        let (genre, champ) = match corps.split_once('(') {
            Some((g @ ("ip" | "num" | "str" | "auto"), r)) if r.ends_with(')') => {
                (g, &r[..r.len() - 1])
            }
            _ => ("auto", corps),
        };
        out.push(Cle {
            champ: nu(champ),
            desc: signe.unwrap_or(desc),
            genre: genre.into(),
        });
    }
    out
}

/// Somme qui garde les decimales, comme `stats sum`.
fn somme<'a>(valeurs: impl Iterator<Item = &'a Val>) -> Val {
    let g = Agregat {
        f: F::Sum,
        arg: Arg::Champ("x".into()),
        nom: String::new(),
        par_defaut: true,
    };
    let mut a = g.accu();
    for v in valeurs {
        g.pousser(&mut a, &Ligne::from([("x".to_string(), v.clone())]));
    }
    a.resultat()
}

fn sed(s: &str, texte: &str) -> Result<String> {
    let mut it = s.chars();
    let cmd = it.next();
    let sep = it
        .next()
        .ok_or_else(|| anyhow!("Failed to initialize sed."))?;
    let mut parts = vec![String::new()];
    let mut echap = false;
    for c in it {
        if echap {
            if c != sep {
                parts.last_mut().unwrap().push('\\');
            }
            parts.last_mut().unwrap().push(c);
            echap = false;
        } else if c == '\\' {
            echap = true;
        } else if c == sep {
            parts.push(String::new());
        } else {
            parts.last_mut().unwrap().push(c);
        }
    }
    if parts.len() < 3 {
        bail!("Failed to initialize sed. Failed to parse the expression.");
    }
    if cmd == Some('y') {
        let (a, b): (Vec<char>, Vec<char>) =
            (parts[0].chars().collect(), parts[1].chars().collect());
        return Ok(texte
            .chars()
            .map(|c| {
                a.iter()
                    .position(|x| *x == c)
                    .and_then(|i| b.get(i))
                    .copied()
                    .unwrap_or(c)
            })
            .collect());
    }
    let re = expr::regex(&parts[0])?;
    let rep = expr::remplacement(&parts[1]);
    let n = if parts[2].contains('g') {
        0
    } else {
        parts[2].parse().unwrap_or(1)
    };
    if n > 1 {
        // `s/x/y/2` : remplace la deuxieme occurrence seulement.
        let mut k = 0;
        return Ok(re
            .replace_all(texte, |c: &fancy_regex::Captures<_>| {
                k += 1;
                if k == n {
                    let mut out = String::new();
                    c.expand(&rep, &mut out);
                    out
                } else {
                    c[0].to_string()
                }
            })
            .into_owned());
    }
    Ok(re.replacen(texte, n, rep.as_str()).into_owned())
}

fn rex(args: &str, tab: &mut Tab) -> Result<()> {
    let o = Options::lire(args, &["field", "max_match", "mode", "offset_field"]);
    let champ = o.ou("field", "_raw");
    let motif = nu(o
        .reste
        .first()
        .ok_or_else(|| anyhow!("The regex is missing."))?);
    if o.texte("mode") == Some("sed") {
        for l in &mut tab.lignes {
            if let Some(v) = l.get(&champ) {
                let v = v
                    .valeurs()
                    .iter()
                    .map(|s| sed(&motif, s))
                    .collect::<Result<Vec<_>>>()?;
                l.insert(champ.clone(), Val::liste(v));
            }
        }
        return Ok(());
    }
    let re = expr::regex(&motif)?;
    let groupes: Vec<String> = re.capture_names().flatten().map(String::from).collect();
    if groupes.is_empty() {
        bail!("The regex '{motif}' does not extract anything. It should specify at least one named group. Format: (?<name>...).");
    }
    let max = match o.nombre("max_match", 1)? {
        0 => usize::MAX,
        n => n,
    };
    for l in &mut tab.lignes {
        let Some(v) = l.get(&champ) else { continue };
        let mut trouve: HashMap<&String, Vec<String>> = HashMap::new();
        let mut places = Vec::new();
        for texte in v.valeurs() {
            for c in re.captures_iter(&texte).flatten().take(max) {
                for g in &groupes {
                    if let Some(m) = c.name(g) {
                        trouve.entry(g).or_default().push(m.as_str().to_string());
                        places.push(format!(
                            "{g}={}-{}",
                            m.start(),
                            m.end().max(m.start() + 1) - 1
                        ));
                    }
                }
            }
        }
        for (g, v) in trouve {
            l.insert(g.clone(), Val::liste(v));
        }
        if let (Some(c), false) = (o.texte("offset_field"), places.is_empty()) {
            l.insert(c.to_string(), Val::Txt(places.join("&")));
        }
    }
    Ok(())
}

fn spath(args: &str, tab: &mut Tab) -> Result<()> {
    let o = Options::lire(args, &["input", "output", "path"]);
    let entree = o.ou("input", "_raw");
    let chemin = o
        .texte("path")
        .map(String::from)
        .or_else(|| o.reste.first().map(|s| nu(s)));
    for l in &mut tab.lignes {
        let Some(doc) = l.get(&entree).map(Val::texte) else {
            continue;
        };
        let j = json::J::lire(doc.trim());
        match &chemin {
            Some(c) => {
                let v: Vec<String> = match &j {
                    Some(j) => j.chemin(c).into_iter().map(json::J::texte).collect(),
                    None => json::xml(&doc)
                        .into_iter()
                        .filter(|(k, _)| k == c)
                        .map(|p| p.1)
                        .collect(),
                };
                poser(l, o.ou("output", c), Val::liste(v));
            }
            None => {
                let tous = j.map_or_else(|| json::xml(&doc), |j| j.aplatir());
                for (k, v) in regrouper(tous) {
                    let mut tout = l.get(&k).map(Val::valeurs).unwrap_or_default();
                    tout.extend(v.valeurs());
                    l.insert(k, Val::liste(tout));
                }
            }
        }
    }
    Ok(())
}

fn convertir(f: &str, v: &str, format: &str) -> Option<Val> {
    let tete = |s: &str| {
        let re = regex::Regex::new(r"^\s*([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)").unwrap();
        re.captures(s).and_then(|c| Nb::lire(&c[1])).map(Val::Num)
    };
    let duree = |s: &str| {
        let (jours, r) = s.split_once('+').unwrap_or(("0", s));
        let p: Vec<f64> = r
            .split(':')
            .map(|x| x.parse().ok())
            .collect::<Option<_>>()?;
        let hms = match p.as_slice() {
            [h, m, s] => h * 3600.0 + m * 60.0 + s,
            _ => return None,
        };
        Some(Val::nb(jours.parse::<f64>().ok()? * 86400.0 + hms))
    };
    let num = |s: &str| Nb::lire(s.trim()).map(Val::Num);
    match f {
        "ctime" => temps::strftime(num(v)?.f64()?, format).map(Val::Txt),
        "mktime" => temps::strptime(v, format).map(Val::nb),
        "dur2sec" => duree(v),
        "mstime" => {
            let (m, s) = v.split_once(':').unwrap_or(("0", v));
            Some(Val::nb(
                m.parse::<f64>().ok()? * 60.0 + s.parse::<f64>().ok()?,
            ))
        }
        "memk" => {
            let re = regex::Regex::new(r"^(\d+(?:\.\d+)?)([kKmMgG]?)$").unwrap();
            let c = re.captures(v)?;
            let u = match c[2].to_lowercase().as_str() {
                "m" => 1024.0,
                "g" => 1048576.0,
                _ => 1.0,
            };
            Some(Val::nb(c[1].parse::<f64>().ok()? * u))
        }
        "rmcomma" => num(&v.replace(',', "")).or_else(|| Some(Val::Txt(v.replace(',', "")))),
        "rmunit" => tete(v),
        "none" => Some(Val::txt(v)),
        // `num` rend nul ce qu'il ne sait pas lire ; `auto` le laisse.
        "num" => num(v)
            .or_else(|| num(&v.replace(',', "")))
            .or_else(|| duree(v))
            .or_else(|| tete(v)),
        _ => convertir("num", v, format).or_else(|| Some(Val::txt(v))),
    }
}

fn convert(args: &str, tab: &mut Tab) -> Result<()> {
    let o = Options::lire(args, &["timeformat"]);
    let format = o.ou("timeformat", "%m/%d/%Y %H:%M:%S");
    let mut taches: Vec<(String, String, Option<String>)> = Vec::new();
    for (x, y) in alias(&o.reste) {
        let Some((f, c)) = x
            .split_once('(')
            .and_then(|(f, c)| Some((f, c.strip_suffix(')')?)))
        else {
            bail!("The argument '{x}' is invalid.");
        };
        const F: &[&str] = &[
            "auto", "ctime", "dur2sec", "memk", "mktime", "mstime", "none", "num", "rmcomma",
            "rmunit",
        ];
        if !F.contains(&f.to_lowercase().as_str()) {
            bail!("The conversion type '{f}' is invalid.");
        }
        let c = nu(c.trim());
        if taches.iter().any(|t| t.1 == c) {
            bail!("The field '{c}' is specified multiple times. It should be specified no more than once.");
        }
        taches.push((f.to_lowercase(), c, y));
    }
    let cols = tab.colonnes();
    for (f, c, dest) in &taches {
        for champ in choisir(std::slice::from_ref(c), &cols) {
            for l in &mut tab.lignes {
                let Some(v) = l.get(&champ) else { continue };
                let v = v
                    .valeurs()
                    .iter()
                    .filter_map(|x| convertir(f, x, &format))
                    .map(|v| v.texte())
                    .collect();
                poser(
                    l,
                    dest.clone().unwrap_or_else(|| champ.clone()),
                    Val::liste(v),
                );
            }
        }
    }
    Ok(())
}

fn renommer(args: &str, tab: &mut Tab) -> Result<()> {
    let m = mots(args);
    let mut i = 0;
    while i < m.len() {
        if i + 2 >= m.len() || !m[i + 1].eq_ignore_ascii_case("as") {
            bail!("Usage: rename [old_name AS/TO/-> new_name]+.");
        }
        let (de, a) = (nu(&m[i]), nu(&m[i + 2]));
        i += 3;
        let paires: Vec<(String, String)> = if de.contains('*') {
            if de.matches('*').count() != a.matches('*').count() {
                bail!("The number of wildcards between field specifier '{de}' and rename specifier '{a}' do not match.");
            }
            tab.colonnes()
                .iter()
                .filter_map(|c| {
                    let mut n = a.clone();
                    for x in captures_joker(&de, c)? {
                        n = n.replacen('*', &x, 1);
                    }
                    Some((c.clone(), n))
                })
                .collect()
        } else {
            vec![(de, a)]
        };
        for (de, a) in paires.into_iter().filter(|(x, y)| x != y) {
            if tab.cols.contains(&de) {
                tab.cols.retain(|c| *c != a);
            }
            tab.cols
                .iter_mut()
                .filter(|c| **c == de)
                .for_each(|c| *c = a.clone());
            tab.formats
                .iter_mut()
                .filter(|f| f.0 == de)
                .for_each(|f| f.0 = a.clone());
            for l in &mut tab.lignes {
                let v = l.remove(&de);
                l.remove(&a);
                l.extend(v.map(|v| (a.clone(), v)));
            }
        }
    }
    Ok(())
}

fn dedup(args: &str, tab: &mut Tab) -> Result<()> {
    let o = Options::lire(args, &["keepevents", "keepempty", "consecutive"]);
    let m = &o.reste;
    let fin = m
        .iter()
        .position(|x| x.eq_ignore_ascii_case("sortby"))
        .unwrap_or(m.len());
    let mut champs = noms(&m[..fin]);
    let n = match champs.first().and_then(|s| s.parse::<usize>().ok()) {
        Some(n) => {
            champs.remove(0);
            n
        }
        None => 1,
    };
    if champs.is_empty() || n == 0 {
        bail!("Missing or invalid arguments.");
    }
    let (vide, suite) = (o.bool("keepempty", false), o.bool("consecutive", false));
    if fin < m.len() {
        trier(&mut tab.lignes, &cles_de_tri(&m[fin + 1..]));
    }
    let mut vus: HashMap<Vec<String>, usize> = HashMap::new();
    let mut avant = None;
    let garde_tout = o.bool("keepevents", false);
    tab.lignes.retain_mut(|l| {
        let k: Option<Vec<String>> = champs.iter().map(|c| l.get(c).map(Val::texte)).collect();
        let Some(k) = k else { return vide };
        if suite && avant.as_ref() != Some(&k) {
            vus.clear();
            avant = Some(k.clone());
        }
        let v = vus.entry(k).or_default();
        *v += 1;
        // `keepevents` garde la ligne mais efface les champs repetes.
        if *v > n && garde_tout {
            champs.iter().for_each(|c| drop(l.remove(c)));
        }
        *v <= n || garde_tout
    });
    Ok(())
}

/// `top` et `rare`.
pub(super) fn frequences<'a>(nom: &str, args: &str) -> Result<Prepare<'a>> {
    let o = Options::lire(
        args,
        &[
            "limit",
            "countfield",
            "percentfield",
            "showcount",
            "showperc",
            "useother",
            "otherstr",
        ],
    );
    let (mut champs, by) = agregats::aggs_by(&o.reste.join(" "));
    let mut max = o.nombre("limit", 10)?;
    if let Some(n) = champs.first().and_then(|s| s.parse().ok()) {
        max = n;
        champs.remove(0);
    }
    if champs.is_empty() {
        bail!("Missing or invalid field list.");
    }
    let champs = noms(&champs);
    let plan = Plan::par_champs(
        vec![Agregat::lire("count")?],
        [by.clone(), champs.clone()].concat(),
    );
    let croissant = nom == "rare";
    let finir = move |r| Ok(classer(r, &o, max, by, champs, croissant));
    Ok(Prepare::pret(plan, finir))
}

/// Classe les valeurs comptees par `top` ou `rare`.
fn classer(
    r: Reduit,
    o: &Options,
    max: usize,
    by: Vec<String>,
    champs: Vec<String>,
    croissant: bool,
) -> Tab {
    let mut groupes: BTreeMap<Vec<String>, Vec<(Vec<String>, u64)>> = BTreeMap::new();
    for (mut g, n) in r.tries() {
        let v = g.split_off(by.len());
        groupes.entry(g).or_default().push((v, n[0].compte()));
    }
    let (cc, cp) = (o.ou("countfield", "count"), o.ou("percentfield", "percent"));
    let mut lignes = Vec::new();
    for (g, mut l) in groupes {
        let total: u64 = l.iter().map(|x| x.1).sum();
        if croissant {
            l.sort_by_key(|a| a.1);
        } else {
            l.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        }
        let reste = if max > 0 && l.len() > max {
            l.split_off(max)
        } else {
            Vec::new()
        };
        if o.bool("useother", false) && !reste.is_empty() {
            l.push((
                vec![o.ou("otherstr", "OTHER"); champs.len()],
                reste.iter().map(|x| x.1).sum(),
            ));
        }
        for (v, n) in l {
            let mut r: Ligne = by
                .iter()
                .zip(&g)
                .chain(champs.iter().zip(&v))
                .map(|(k, v)| (k.clone(), Val::txt(v)))
                .collect();
            if o.bool("showcount", true) {
                r.insert(cc.clone(), Val::nb(n as f64));
            }
            if o.bool("showperc", true) {
                r.insert(
                    cp.clone(),
                    Val::Txt(fixe(100.0 * n as f64 / total as f64, 6)),
                );
            }
            lignes.push(r);
        }
    }
    let mut cols = [by, champs].concat();
    if o.bool("showcount", true) {
        cols.push(cc);
    }
    if o.bool("showperc", true) {
        cols.push(cp);
    }
    Tab::de(cols, lignes)
}

fn addtotals(args: &str, mut tab: Tab, colonne_seule: bool) -> Result<Tab> {
    let o = Options::lire(args, &["row", "col", "labelfield", "label", "fieldname"]);
    let cols = tab.colonnes();
    let voulus = noms(&o.reste);
    let vises: Vec<String> = if voulus.is_empty() {
        cols.iter()
            .filter(|c| !c.starts_with('_') && Some(c.as_str()) != o.texte("labelfield"))
            .cloned()
            .collect()
    } else {
        choisir(&voulus, &cols)
    };
    let total = o.ou("fieldname", "Total");
    let mut sommes = vises.clone();
    if o.bool("row", !colonne_seule) {
        for l in &mut tab.lignes {
            let s = somme(vises.iter().filter_map(|c| l.get(c)));
            l.insert(total.clone(), if s.est_nul() { Val::nb(0.0) } else { s });
        }
        // Le total suit les champs visibles ; les champs internes que la
        // recherche n'a pas places restent a la fin.
        let mut ordre: Vec<String> = cols
            .iter()
            .filter(|c| !c.starts_with('_') || tab.cols.contains(c))
            .cloned()
            .collect();
        ordre.push(total.clone());
        tab.cols = ordre;
        sommes.push(total);
    }
    if o.bool("col", colonne_seule) {
        let mut l = Ligne::new();
        for c in &sommes {
            poser(
                &mut l,
                c.clone(),
                somme(tab.lignes.iter().filter_map(|l| l.get(c))),
            );
        }
        if let Some(c) = o.texte("labelfield") {
            l.insert(c.to_string(), Val::Txt(o.ou("label", "Total")));
        }
        tab.lignes.push(l);
    }
    Ok(tab)
}

/// Un agregat sur une expression doit recevoir un nom.
pub(super) fn nommes(aggs: &[Agregat]) -> Result<()> {
    let noms: Vec<&str> = aggs.iter().map(|a| a.nom.as_str()).collect();
    let doubles = (0..noms.len()).filter(|i| noms[..*i].contains(&noms[*i]));
    let doubles: Vec<&str> = doubles.map(|i| noms[i]).collect();
    if !doubles.is_empty() {
        bail!(
            "{} duplicate rename field(s). Original renames: [{}]. Duplicate renames: [{}].",
            doubles.len(),
            noms.join(" "),
            doubles.join(" ")
        );
    }
    match aggs.iter().find(|a| a.par_defaut && matches!(a.arg, Arg::Eval(_))) {
        Some(a) => bail!(
            "You must specify a rename for the aggregation specifier on the dynamically evaluated field '{}'.",
            a.nom
        ),
        None => Ok(()),
    }
}

fn streamstats(args: &str, mut tab: Tab) -> Result<Tab> {
    let o = Options::lire(
        args,
        &[
            "window",
            "current",
            "global",
            "allnum",
            "reset_on_change",
            "reset_before",
            "reset_after",
            "time_window",
        ],
    );
    let (a, by) = agregats::aggs_by(&o.reste.join(" "));
    let aggs = Agregat::liste_stats(&a)?;
    nommes(&aggs)?;
    let aggs = Agregat::developper(aggs, &tab.colonnes());
    let fenetre = o.nombre("window", 0)?;
    let duree = o
        .texte("time_window")
        .and_then(Pas::lire)
        .map(|p| p.secondes());
    let (courant, global) = (o.bool("current", true), o.bool("global", true));
    let condition = |n: &str| o.texte(n).map(expr::analyser).transpose();
    let (avant, apres) = (condition("reset_before")?, condition("reset_after")?);
    let change = o.bool("reset_on_change", false);
    let neuf = || aggs.iter().map(Agregat::accu).collect::<Vec<Accu>>();
    let mut cumuls: HashMap<Vec<String>, Vec<Accu>> = HashMap::new();
    let mut recents: HashMap<Vec<String>, VecDeque<(Vec<String>, Ligne)>> = HashMap::new();
    let mut derniere: Option<Vec<String>> = None;
    for l in &mut tab.lignes {
        let k: Option<Vec<String>> = by.iter().map(|c| l.get(c).map(Val::texte)).collect();
        let Some(k) = k else { continue };
        if (change && derniere.as_ref().is_some_and(|d| *d != k))
            || avant.as_ref().is_some_and(|e| e.vrai(l))
        {
            cumuls.clear();
            recents.clear();
        }
        derniere = Some(k.clone());
        let origine = l.clone();
        let resultats: Vec<Val> = if fenetre > 0 || duree.is_some() {
            let f = recents
                .entry(if global { Vec::new() } else { k.clone() })
                .or_default();
            f.push_back((k.clone(), origine));
            if let Some(d) = duree {
                let t = |l: &Ligne| l.get("_time").and_then(Val::f64).unwrap_or(0.0);
                let ici = t(l);
                f.retain(|x| (t(&x.1) - ici).abs() <= d);
            }
            // Sans la ligne courante, la fenetre porte sur les precedentes.
            let garde = if fenetre > 0 {
                fenetre + usize::from(!courant)
            } else {
                usize::MAX
            };
            while f.len() > garde {
                f.pop_front();
            }
            let mut acc = neuf();
            let n = f.len() - usize::from(!courant);
            for (kk, x) in f.iter().take(n).filter(|x| x.0 == k) {
                let _ = kk;
                aggs.iter().zip(&mut acc).for_each(|(g, a)| g.pousser(a, x));
            }
            acc.iter().map(Accu::resultat).collect()
        } else {
            let acc = cumuls.entry(k).or_insert_with(neuf);
            let avant: Vec<Val> = if courant {
                Vec::new()
            } else {
                acc.iter().map(Accu::resultat).collect()
            };
            aggs.iter()
                .zip(acc.iter_mut())
                .for_each(|(g, a)| g.pousser(a, &origine));
            if courant {
                acc.iter().map(Accu::resultat).collect()
            } else {
                avant
            }
        };
        for (g, v) in aggs.iter().zip(resultats) {
            poser(l, g.nom.clone(), v);
        }
        if apres.as_ref().is_some_and(|e| e.vrai(l)) {
            cumuls.clear();
            recents.clear();
        }
    }
    Ok(tab)
}

fn trendline(args: &str, mut tab: Tab) -> Result<Tab> {
    let re = regex::Regex::new(r"^(sma|ema|wma)(\d+)\((.+)\)$")?;
    for (x, nom) in alias(&mots(args)) {
        let Some(c) = re.captures(&x) else {
            bail!("The argument '{x}' is invalid.")
        };
        let (genre, n, champ) = (c[1].to_string(), c[2].parse::<usize>()?, nu(&c[3]));
        if !(2..=10000).contains(&n) {
            bail!("Invalid trend period '{n}'. It must be between 2 and 10000.");
        }
        let mut f: VecDeque<f64> = VecDeque::new();
        let mut ema = None;
        let mut vus = 0;
        for l in &mut tab.lignes {
            let Some(v) = l.get(&champ).and_then(Val::nombre) else {
                continue;
            };
            f.push_back(v.v);
            if f.len() > n {
                f.pop_front();
            }
            vus += 1;
            let a = 2.0 / (n as f64 + 1.0);
            if vus < n {
                continue;
            }
            ema = Some(ema.map_or(v.v, |e: f64| a * v.v + (1.0 - a) * e));
            let r = match genre.as_str() {
                "sma" => f.iter().sum::<f64>() / n as f64,
                "wma" => {
                    f.iter()
                        .enumerate()
                        .map(|(i, v)| (i + 1) as f64 * v)
                        .sum::<f64>()
                        / (n * (n + 1) / 2) as f64
                }
                _ => ema.unwrap(),
            };
            let s = Val::nb(r).texte();
            l.insert(
                nom.clone().unwrap_or(x.clone()),
                Val::Txt(if s.contains('.') { s } else { format!("{s}.0") }),
            );
        }
    }
    Ok(tab)
}

/// Lignes et colonnes d'un tableau croise.
fn xyseries(args: &str, tab: Tab) -> Result<Tab> {
    let o = Options::lire(args, &["sep", "format", "grouped"]);
    let m = noms(&o.reste);
    if m.len() < 3 {
        bail!("Usage: xyseries [grouped=<bool>] <x-field> <y-name-field> <y-data-field>...");
    }
    let (x, y, data) = (&m[0], &m[1], &m[2..]);
    let mut lignes: BTreeMap<String, Ligne> = BTreeMap::new();
    let mut cols: Vec<String> = Vec::new();
    for l in &tab.lignes {
        let (Some(vx), Some(vy)) = (l.get(x), l.get(y).map(Val::texte)) else {
            continue;
        };
        let r = lignes.entry(vx.texte()).or_default();
        r.insert(x.clone(), vx.clone());
        for d in data {
            let nom = match o.texte("format") {
                _ if data.len() == 1 => vy.clone(),
                Some(f) => f.replace("$AGG$", d).replace("$VAL$", &vy),
                None => format!("{d}{}{vy}", o.ou("sep", ": ")),
            };
            if !cols.contains(&nom) {
                cols.push(nom.clone());
            }
            poser(r, nom, l.get(d).cloned().unwrap_or(Val::Nul));
        }
    }
    cols.sort();
    cols.insert(0, x.clone());
    let mut l: Vec<(String, Ligne)> = lignes.into_iter().collect();
    l.sort_by(|a, b| comparer_axe(&a.0, &b.0));
    Ok(Tab::de(cols, l.into_iter().map(|p| p.1).collect()))
}

fn contingency(args: &str, tab: Tab) -> Result<Tab> {
    let o = Options::lire(
        args,
        &[
            "maxrows",
            "maxcols",
            "mincolcover",
            "minrowcover",
            "usetotal",
            "totalstr",
            "maxopts",
        ],
    );
    let m = noms(&o.reste);
    let [x, y] = m.as_slice() else {
        bail!("Usage: contingency <field1> <field2>")
    };
    let mut cases: HashMap<(String, String), u64> = HashMap::new();
    let (mut tx, mut ty): (BTreeMap<String, u64>, BTreeMap<String, u64>) = Default::default();
    for l in &tab.lignes {
        for k in agregats::cles(l, &m) {
            *tx.entry(k[0].clone()).or_default() += 1;
            *ty.entry(k[1].clone()).or_default() += 1;
            *cases.entry((k[0].clone(), k[1].clone())).or_default() += 1;
        }
    }
    let _ = y;
    let ordre = |t: BTreeMap<String, u64>, max: usize| {
        let mut l: Vec<(String, u64)> = t.into_iter().collect();
        l.sort_by_key(|x| std::cmp::Reverse(x.1));
        if max > 0 {
            l.truncate(max);
        }
        l
    };
    let (lx, ly) = (
        ordre(tx, o.nombre("maxrows", 1000)?),
        ordre(ty, o.nombre("maxcols", 100)?),
    );
    let (total, t) = (o.bool("usetotal", true), o.ou("totalstr", "TOTAL"));
    let mut lignes = Vec::new();
    for (vx, n) in &lx {
        let mut l = Ligne::from([(x.clone(), Val::txt(vx))]);
        for (vy, _) in &ly {
            l.insert(
                vy.clone(),
                Val::nb(cases.get(&(vx.clone(), vy.clone())).copied().unwrap_or(0) as f64),
            );
        }
        if total {
            l.insert(t.clone(), Val::nb(*n as f64));
        }
        lignes.push(l);
    }
    let mut cols = vec![x.clone()];
    cols.extend(ly.iter().map(|p| p.0.clone()));
    if total {
        let mut l = Ligne::from([(x.clone(), Val::txt(&t))]);
        l.extend(ly.iter().map(|(k, n)| (k.clone(), Val::nb(*n as f64))));
        l.insert(
            t.clone(),
            Val::nb(ly.iter().map(|p| p.1).sum::<u64>() as f64),
        );
        lignes.push(l);
        cols.push(t);
    }
    Ok(Tab::de(cols, lignes))
}

fn fieldsummary(args: &str, tab: Tab) -> Result<Tab> {
    let o = Options::lire(args, &["maxvals"]);
    let max = o.nombre("maxvals", 100)?;
    let cols = tab.colonnes();
    let mut vises = if o.reste.is_empty() {
        cols.iter()
            .filter(|c| !c.starts_with('_'))
            .cloned()
            .collect()
    } else {
        choisir(&noms(&o.reste), &cols)
    };
    vises.sort();
    let mut lignes = Vec::new();
    for c in vises {
        let mut n: BTreeMap<String, u64> = BTreeMap::new();
        for l in &tab.lignes {
            l.get(&c)
                .map(Val::valeurs)
                .unwrap_or_default()
                .into_iter()
                .for_each(|v| *n.entry(v).or_default() += 1);
        }
        let nombres = n
            .iter()
            .filter(|(k, _)| Nb::lire(k).is_some())
            .map(|x| x.1)
            .sum::<u64>();
        let mut l = Ligne::from([
            ("field".to_string(), Val::txt(&c)),
            ("count".into(), Val::nb(n.values().sum::<u64>() as f64)),
            ("distinct_count".into(), Val::nb(n.len() as f64)),
            ("is_exact".into(), Val::nb(1.0)),
            ("numeric_count".into(), Val::nb(nombres as f64)),
        ]);
        if nombres > 0 {
            let aggs =
                Agregat::liste(&["max(x)", "mean(x)", "min(x)", "stdev(x)"].map(String::from))?;
            let vals: Vec<Ligne> = tab
                .lignes
                .iter()
                .filter_map(|l| Some(Ligne::from([("x".to_string(), l.get(&c)?.clone())])))
                .collect();
            for (g, a) in aggs.iter().zip(&agregats::stats(&vals, &aggs, &[])[0].1) {
                l.insert(g.nom[..g.nom.len() - 3].to_string(), a.resultat());
            }
        }
        let mut v: Vec<(String, u64)> = n.into_iter().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        if max > 0 {
            v.truncate(max);
        }
        let texte = |(k, n): &(String, u64)| {
            format!(
                "{{\"value\":{},\"count\":{n}}}",
                serde_json::Value::from(k.as_str())
            )
        };
        l.insert(
            "values".into(),
            Val::Txt(format!(
                "[{}]",
                v.iter().map(texte).collect::<Vec<_>>().join(",")
            )),
        );
        lignes.push(l);
    }
    let cols = [
        "field",
        "count",
        "distinct_count",
        "is_exact",
        "max",
        "mean",
        "min",
        "numeric_count",
        "stdev",
        "values",
    ];
    Ok(Tab::de(cols.map(String::from).to_vec(), lignes))
}

fn transpose(args: &str, tab: Tab) -> Result<Tab> {
    let o = Options::lire(args, &["column_name", "header_field", "include_empty"]);
    let n = match o.reste.first() {
        Some(s) => s
            .parse::<usize>()
            .map_err(|_| anyhow!("Invalid argument: '{s}'"))?,
        None => 5,
    };
    let n = if n == 0 { usize::MAX } else { n };
    let nom = o.ou("column_name", "column");
    let tete = o.texte("header_field");
    let lignes: Vec<&Ligne> = tab.lignes.iter().take(n).collect();
    let noms: Vec<String> = lignes
        .iter()
        .enumerate()
        .map(|(i, l)| {
            tete.and_then(|c| l.get(c))
                .map_or_else(|| format!("row {}", i + 1), Val::texte)
        })
        .collect();
    let mut out = Vec::new();
    for c in tab.colonnes().iter().filter(|c| Some(c.as_str()) != tete) {
        let mut r = Ligne::from([(nom.clone(), Val::txt(c))]);
        for (k, l) in noms.iter().zip(&lignes) {
            poser(&mut r, k.clone(), l.get(c).cloned().unwrap_or(Val::Nul));
        }
        out.push(r);
    }
    let mut cols = vec![nom];
    cols.extend(noms);
    Ok(Tab::de(cols, out))
}

fn retourner(args: &str, tab: Tab) -> Result<Tab> {
    let mut m = mots(args);
    let n = m.first().and_then(|s| s.parse::<usize>().ok());
    if n.is_some() {
        m.remove(0);
    }
    let lignes: Vec<String> = tab
        .lignes
        .iter()
        .take(n.unwrap_or(1))
        .map(|l| {
            let termes: Vec<String> = m
                .iter()
                .filter_map(|x| {
                    let v = |c: &str| l.get(&nu(c)).map(Val::texte);
                    if let Some(c) = x.strip_prefix('$') {
                        return v(c);
                    }
                    let (nom, c) = x.split_once('=').unwrap_or((x, x));
                    Some(format!(
                        "{}=\"{}\"",
                        nu(nom),
                        v(c)?.replace('\\', "\\\\").replace('"', "\\\"")
                    ))
                })
                .collect();
            termes.join(" ")
        })
        .filter(|s| !s.is_empty())
        .collect();
    let s = if lignes.len() == 1 {
        lignes[0].clone()
    } else {
        lignes
            .iter()
            .map(|s| format!("({s})"))
            .collect::<Vec<_>>()
            .join(" OR ")
    };
    Ok(Tab::de(
        vec!["search".into()],
        vec![Ligne::from([("search".to_string(), Val::Txt(s))])],
    ))
}

fn makeresults(args: &str) -> Result<Tab> {
    let o = Options::lire(
        args,
        &[
            "count",
            "annotate",
            "format",
            "data",
            "splunk_server",
            "splunk_server_group",
        ],
    );
    if let (Some(f), Some(data)) = (o.texte("format"), o.texte("data")) {
        let mut lignes = Vec::new();
        let mut cols = Vec::new();
        if f == "csv" {
            let mut r = crate::kvstore::parse_csv(data.trim()).into_iter();
            cols = r
                .next()
                .unwrap_or_default()
                .iter()
                .map(|c| c.trim().to_string())
                .collect::<Vec<_>>();
            for l in r {
                let vals = l.iter().map(|v| v.trim()).map(Val::txt);
                lignes.push(
                    cols.iter()
                        .cloned()
                        .zip(vals)
                        .filter(|p| p.1 != Val::txt(""))
                        .collect(),
                );
            }
        } else {
            let Some(json::J::Tab(l)) = json::J::lire(data.trim()) else {
                bail!("Invalid JSON data: an array of objects is expected.");
            };
            for j in l {
                let json::J::Obj(o) = &j else { continue };
                let mut r: Ligne = o
                    .iter()
                    .map(|(k, v)| (k.clone(), Val::Txt(v.texte())))
                    .collect();
                r.insert("_raw".into(), Val::Txt(j.ecrire()));
                r.insert("_time".into(), Val::nb(temps::maintenant()));
                lignes.push(r);
            }
        }
        return Ok(Tab::de(cols, lignes));
    }
    let mut l = Ligne::from([("_time".to_string(), Val::nb(temps::maintenant()))]);
    let mut cols = Vec::new();
    if o.bool("annotate", false) {
        l.insert("splunk_server".into(), Val::txt("urbex"));
        cols = [
            "_raw",
            "_time",
            "host",
            "source",
            "sourcetype",
            "splunk_server",
        ]
        .map(String::from)
        .to_vec();
    }
    Ok(Tab::de(cols, vec![l; o.nombre("count", 1)?.min(1_000_000)]))
}

fn joindre(gauche: Tab, droite: Tab, args: &str) -> Result<Tab> {
    let o = Options::lire(
        args,
        &[
            "type",
            "max",
            "overwrite",
            "usetime",
            "earlier",
            "left",
            "right",
        ],
    );
    let exterieur = matches!(o.ou("type", "inner").as_str(), "left" | "outer");
    let max = match o.nombre("max", 1)? {
        0 => usize::MAX,
        n => n,
    };
    let mut champs = noms(&o.reste);
    if champs.is_empty() {
        let d = droite.colonnes();
        champs = gauche
            .colonnes()
            .into_iter()
            .filter(|c| !c.starts_with('_') && d.contains(c))
            .collect();
    }
    let cle = |l: &Ligne| {
        champs
            .iter()
            .map(|c| l.get(c).map(Val::texte))
            .collect::<Option<Vec<_>>>()
    };
    let mut index: HashMap<Vec<String>, Vec<&Ligne>> = HashMap::new();
    for l in &droite.lignes {
        if let Some(k) = cle(l) {
            index.entry(k).or_default().push(l);
        }
    }
    let ecrase = o.bool("overwrite", true);
    let mut lignes = Vec::new();
    for l in gauche.lignes {
        match cle(&l).and_then(|k| index.get(&k)) {
            Some(d) => {
                for x in d.iter().take(max) {
                    let mut r = l.clone();
                    for (k, v) in x
                        .iter()
                        .filter(|(k, _)| !k.starts_with('_') || !l.contains_key(*k))
                    {
                        if ecrase || !r.contains_key(k) {
                            r.insert(k.clone(), v.clone());
                        }
                    }
                    lignes.push(r);
                }
            }
            None if exterieur => lignes.push(l),
            None => {}
        }
    }
    Ok(Tab {
        lignes,
        ..Tab::de(gauche.cols, Vec::new())
    })
}

/// Transaction en cours : evenements du plus recent au plus ancien.
struct Transaction {
    cle: Vec<Option<String>>,
    ev: Vec<Ligne>,
    fin: f64,
    debut: f64,
    ouverte: bool,
    complete: bool,
}

fn transaction(args: &str, tab: Tab) -> Result<Tab> {
    let o = Options::lire(
        args,
        &[
            "maxspan",
            "maxpause",
            "maxevents",
            "startswith",
            "endswith",
            "keepevicted",
            "keeporphans",
            "mvlist",
            "delim",
            "connected",
            "unifyends",
            "mvraw",
            "nullstr",
            "maxopentxn",
            "maxopenevents",
            "name",
        ],
    );
    let champs = noms(&o.reste);
    let duree = |n: &str| match o.texte(n) {
        Some(s) if !s.starts_with('-') => Pas::lire(s)
            .map(|p| p.secondes())
            .ok_or_else(|| anyhow!("The value for option {n} ({s}) is invalid.")),
        _ => Ok(f64::INFINITY),
    };
    let (span, pause) = (duree("maxspan")?, duree("maxpause")?);
    let max = o.nombre("maxevents", 1000)?;
    type Test = Box<dyn Fn(&Ligne) -> bool>;
    let test = |n: &str| -> Result<Option<Test>> {
        let Some(s) = o.texte(n) else { return Ok(None) };
        if let Some(e) = s.strip_prefix("eval(").and_then(|s| s.strip_suffix(')')) {
            let e = expr::analyser(e)?;
            return Ok(Some(Box::new(move |l| e.vrai(l))));
        }
        let r = recherche::analyser(s)?;
        Ok(Some(Box::new(move |l| r.accepte(l))))
    };
    let (debut, fin) = (test("startswith")?, test("endswith")?);
    let mut evs = tab.lignes;
    let t = |l: &Ligne| l.get("_time").and_then(Val::f64).unwrap_or(0.0);
    evs.sort_by(|a, b| t(b).total_cmp(&t(a)));
    let mut tx: Vec<Transaction> = Vec::new();
    for l in evs {
        let cle: Vec<Option<String>> = champs.iter().map(|c| l.get(c).map(Val::texte)).collect();
        if !champs.is_empty() && cle.iter().all(Option::is_none) {
            continue;
        }
        let ici = t(&l);
        let (est_debut, est_fin) = (
            debut.as_ref().is_some_and(|f| f(&l)),
            fin.as_ref().is_some_and(|f| f(&l)),
        );
        // Un champ absent n'empeche pas de rejoindre une transaction.
        let compatible = |c: &[Option<String>]| {
            c.iter()
                .zip(&cle)
                .all(|(a, b)| a.is_none() || b.is_none() || a == b)
                && (champs.is_empty() || c.iter().zip(&cle).any(|(a, b)| a.is_some() && a == b))
        };
        // Une fin s'empile sur la transaction en cours, que rejoindra un debut
        // plus ancien.
        let empile = est_fin && debut.is_some();
        let i = tx
            .iter()
            .rposition(|x| x.ouverte && compatible(&x.cle))
            .filter(|_| !empile);
        let i = i.filter(|i| {
            let x = &mut tx[*i];
            let garde =
                !est_fin && x.fin - ici <= span && x.debut - ici <= pause && x.ev.len() < max;
            x.ouverte = garde;
            x.complete |= !garde && debut.is_none();
            garde
        });
        let i = match i {
            Some(i) => i,
            None if fin.is_some() && !est_fin && !o.bool("keepevicted", false) => continue,
            None => {
                tx.push(Transaction {
                    cle: cle.clone(),
                    ev: Vec::new(),
                    fin: ici,
                    debut: ici,
                    ouverte: true,
                    complete: false,
                });
                tx.len() - 1
            }
        };
        let x = &mut tx[i];
        x.cle
            .iter_mut()
            .zip(cle)
            .for_each(|(a, b)| *a = a.take().or(b));
        x.debut = ici;
        x.ev.push(l);
        if est_debut {
            (x.ouverte, x.complete) = (false, true);
        }
    }
    let garde = o.bool("keepevicted", false) || debut.is_none();
    let mvlist = o.bool("mvlist", false);
    let mut lignes: Vec<Ligne> = Vec::new();
    for x in tx.into_iter().filter(|x| garde || x.complete) {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for l in x.ev.iter().rev() {
            for (k, v) in l {
                m.entry(k.clone()).or_default().extend(v.valeurs());
            }
        }
        let raw = m.remove("_raw").map(|l| l.join("\n"));
        let mut l: Ligne = m
            .into_iter()
            .map(|(k, mut v)| {
                if !mvlist {
                    v.sort();
                    v.dedup();
                }
                (k, Val::liste(v))
            })
            .collect();
        l.extend(raw.map(|r| ("_raw".to_string(), Val::Txt(r))));
        l.insert(
            "_time".into(),
            x.ev.last()
                .and_then(|l| l.get("_time"))
                .cloned()
                .unwrap_or(Val::Nul),
        );
        l.insert(
            "duration".into(),
            somme([Val::nb(((x.fin - x.debut) * 1e6).round() / 1e6)].iter()),
        );
        l.insert("eventcount".into(), Val::nb(x.ev.len() as f64));
        l.insert(
            "closed_txn".into(),
            Val::nb(f64::from(u8::from(x.complete))),
        );
        lignes.push(l);
    }
    lignes.sort_by(|a, b| t(b).total_cmp(&t(a)));
    Ok(Tab {
        lignes,
        ..Default::default()
    })
}

fn rangemap(args: &str, tab: &mut Tab) -> Result<()> {
    let m = mots(args);
    let (mut champ, mut defaut, mut plages) = (None, "None".to_string(), Vec::new());
    let re = regex::Regex::new(r"^(-?[\d.]+)-(-?[\d.]+)$")?;
    for x in &m {
        let Some((k, v)) = x.split_once('=') else {
            bail!("Invalid argument: '{x}'")
        };
        let v = nu(v);
        match k {
            "field" => champ = Some(v),
            "default" => defaut = v,
            k => {
                let c = re
                    .captures(&v)
                    .ok_or_else(|| anyhow!("Invalid range: '{v}'"))?;
                plages.push((nu(k), c[1].parse::<f64>()?, c[2].parse::<f64>()?));
            }
        }
    }
    let champ = champ.ok_or_else(|| anyhow!("The 'field' argument is required."))?;
    for l in &mut tab.lignes {
        let v = l.get(&champ).and_then(Val::f64);
        let r: Vec<String> = plages
            .iter()
            .filter(|p| v.is_some_and(|v| p.1 <= v && v <= p.2))
            .map(|p| p.0.clone())
            .collect();
        l.insert(
            "range".into(),
            if r.is_empty() {
                Val::txt(&defaut)
            } else {
                Val::liste(r)
            },
        );
    }
    Ok(())
}

fn remplacer(args: &str, tab: &mut Tab) -> Result<()> {
    let m = mots(args);
    let fin = m
        .iter()
        .position(|x| x.eq_ignore_ascii_case("in"))
        .unwrap_or(m.len());
    let mut regles = Vec::new();
    for r in m[..fin].chunks(3) {
        let [a, w, b] = r else {
            bail!("Usage: replace [orig_str WITH new_str]+ [IN field1, field2, ...]")
        };
        if !w.eq_ignore_ascii_case("with") {
            bail!("Usage: replace [orig_str WITH new_str]+ [IN field1, field2, ...]");
        }
        regles.push((nu(a), nu(b)));
    }
    let cols = tab.colonnes();
    let vises: Vec<String> = match m.get(fin + 1..) {
        Some(l) if !l.is_empty() => choisir(&noms(l), &cols),
        _ => cols.into_iter().filter(|c| !c.starts_with('_')).collect(),
    };
    let un = |s: &str| {
        let mut s = s.to_string();
        for (a, b) in &regles {
            if let Some(caps) = captures_joker(a, &s) {
                let mut n = b.clone();
                for x in caps {
                    n = n.replacen('*', &x, 1);
                }
                s = n;
            }
        }
        s
    };
    for l in &mut tab.lignes {
        for c in &vises {
            if let Some(v) = l.get_mut(c) {
                if !matches!(v, Val::Num(_)) || regles.iter().any(|r| joker(&r.0, &v.texte())) {
                    *v = Val::liste(v.valeurs().iter().map(|s| un(s)).collect());
                }
            }
        }
    }
    Ok(())
}

/// Tableau texte (`ps`, `netstat`) : une ligne d'entete, une ligne par rang.
fn multikv(tab: &mut Tab) {
    let mut out = Vec::new();
    for l in std::mem::take(&mut tab.lignes) {
        let raw = l.get("_raw").map(Val::texte).unwrap_or_default();
        let lignes: Vec<&str> = raw.lines().filter(|s| !s.trim().is_empty()).collect();
        if lignes.len() < 2 {
            out.push(l);
            continue;
        }
        let tete: Vec<String> = lignes[0]
            .split_whitespace()
            .map(|s| s.replace(|c: char| !(c.is_alphanumeric() || c == '_'), "_"))
            .collect();
        for x in &lignes[1..] {
            let mut r = l.clone();
            r.insert("_raw".into(), Val::txt(*x));
            r.extend(tete.iter().cloned().zip(x.split_whitespace().map(Val::txt)));
            out.push(r);
        }
    }
    tab.lignes = out;
}

/// Ramene a la limite les valeurs trop eloignees de la mediane.
/// Ramene les valeurs trop eloignees des quartiles a la borne, ou les retire.
pub(super) fn outlier(args: &str, tab: &mut Tab) -> Result<()> {
    let o = Options::lire(args, &["action", "param", "uselower", "mark"]);
    let retire = match o.ou("action", "tf").to_lowercase().as_str() {
        "tf" | "transform" => false,
        "rm" | "remove" => true,
        _ => bail!("The 'action' option value is invalid for this method. It must be 'tf' (default), 'transform', 'rm', or 'remove'."),
    };
    let nombre = |v: &str| Nb::lire(v).map(|n| n.v);
    let param = option(&o, "param", "numerical", nombre)?.unwrap_or(2.5);
    if param < 0.0 {
        bail!("The 'param' option value is invalid. It must be >= 0.0.");
    }
    let (basses, marque) = (booleen(&o, "uselower", false)?, booleen(&o, "mark", false)?);
    if let Some(x) = o.reste.iter().find(|x| x.contains('=')) {
        bail!("Invalid argument: '{x}'");
    }
    let mut vises = noms(&o.reste);
    if let Some(x) = vises
        .iter()
        .enumerate()
        .find(|(i, c)| vises[..*i].contains(c))
    {
        bail!("Field '{}' should not be specified more than once.", x.1);
    }
    if vises.is_empty() {
        vises = tab.colonnes();
        vises.retain(|c| !c.starts_with('_'));
    }
    let nombre = |l: &Ligne, c: &str| l.get(c).filter(|v| !matches!(v, Val::Mv(_)))?.f64();
    vises.retain(|c| tab.lignes.iter().any(|l| nombre(l, c).is_some()));
    if vises.is_empty() {
        *tab = Tab::default();
    }
    for c in &vises {
        let mut v: Vec<f64> = tab.lignes.iter().filter_map(|l| nombre(l, c)).collect();
        v.sort_by(f64::total_cmp);
        // Splunk interpole entre les deux valeurs voisines en echangeant
        // leurs poids.
        let quartile = |p: f64| {
            let place = (v.len() - 1) as f64 * p;
            let (i, reste) = (place.floor() as usize, place.fract());
            match reste > 0.0 {
                true => v[i] * reste + v[i + 1] * (1.0 - reste),
                false => v[i],
            }
        };
        let (q1, q3) = (quartile(0.25), quartile(0.75));
        if v.len() < 10 || q1 == q3 {
            continue;
        }
        let (bas, haut) = (q1 - param * (q3 - q1), q3 + param * (q3 - q1));
        for l in &mut tab.lignes {
            let borne = match nombre(l, c) {
                Some(x) if x > haut => haut,
                Some(x) if x < bas && basses => bas,
                _ => continue,
            };
            // La borne prend les decimales de la valeur remplacee.
            let texte = l[c].texte();
            let decimales = texte.split_once('.').map_or(0, |p| p.1.len());
            let borne = Nb::avec(borne, decimales as i32);
            let valeur = match (retire, marque) {
                (true, _) => Val::Nul,
                (_, false) => Val::Num(borne),
                (_, true) => {
                    let t = borne.texte();
                    Val::Txt(match t.strip_prefix('-') {
                        Some(t) => format!("-000{t}"),
                        None => format!("000{t}"),
                    })
                }
            };
            poser(l, c.clone(), valeur);
        }
    }
    Ok(())
}

fn correler(tab: Tab) -> Tab {
    let mut c: Vec<String> = tab
        .colonnes()
        .into_iter()
        .filter(|c| !c.starts_with('_'))
        .collect();
    c.sort();
    let lignes = c
        .iter()
        .map(|a| {
            let mut l = Ligne::from([("RowField".to_string(), Val::txt(a))]);
            for b in &c {
                let n = |f: &dyn Fn(bool, bool) -> bool| {
                    tab.lignes
                        .iter()
                        .filter(|l| f(l.contains_key(a), l.contains_key(b)))
                        .count() as f64
                };
                let (deux, un) = (n(&|x, y| x && y), n(&|x, y| x || y));
                l.insert(
                    b.clone(),
                    Val::Txt(fixe(if un > 0.0 { deux / un } else { 0.0 }, 2)),
                );
            }
            l
        })
        .collect();
    c.insert(0, "RowField".into());
    Tab::de(c, lignes)
}

/// Applique `f` a la valeur d'un champ de chaque ligne.
fn sur_champ(tab: &mut Tab, champ: &str, f: impl Fn(&Val) -> Val) {
    for l in &mut tab.lignes {
        if let Some(v) = l.get(champ).map(&f) {
            poser(l, champ.to_string(), v);
        }
    }
}

/// Analyse les arguments de `stats`.
pub(super) fn arguments_de_stats(args: &str) -> Result<(Vec<Agregat>, Vec<String>)> {
    let o = Options::lire(args, &["allnum", "delim", "partitions", "dedup_splitvals"]);
    let (a, by) = agregats::aggs_by(&o.reste.join(" "));
    let aggs = Agregat::liste_stats(&a)?;
    nommes(&aggs)?;
    if by.is_empty() && o.reste.last().is_some_and(|s| s.eq_ignore_ascii_case("by")) {
        bail!("You must specify at least one field after 'by'.");
    }
    if let Some(c) = by.iter().enumerate().find(|(i, c)| by[..*i].contains(c)) {
        bail!("Repeated group-by field '{}'.", c.1);
    }
    if let Some(a) = aggs.iter().find(|a| by.contains(&a.nom)) {
        bail!(
            "The output field '{}' cannot have the same name as a group-by field.",
            a.nom
        );
    }
    Ok((aggs, by))
}

/// Nombre d'evenements par tranche de temps, dans l'ecriture de Splunk.
pub(super) fn sparkline(a: &Accu, etendue: Option<(f64, f64)>, periode: super::Periode) -> Val {
    let Some((min, max)) = etendue else {
        return Val::Nul;
    };
    let (debut, fin) = (
        periode.earliest.unwrap_or(min),
        periode.latest.unwrap_or(max + 0.001),
    );
    let pas = Pas::automatique(fin - debut, 100, 0.0);
    let mut x = pas.plancher(debut);
    let mut out = vec!["##__SPARKLINE__##".to_string()];
    while x < fin && out.len() < 1000 {
        let y = pas.suivant(x);
        let n = a.instants().iter().filter(|t| **t >= x && **t < y).count();
        out.push(n.to_string());
        x = y;
    }
    Val::Mv(out)
}

/// Les tsidx datent les evenements a la seconde ; `i` decoupe le temps.
fn dater(lignes: &mut Vec<Ligne>, i: Option<&Intervalle>) {
    for l in lignes {
        if let Some(t) = l.get("_time").and_then(Val::f64) {
            let t = Val::nb(t.floor());
            if let Some(i) = i {
                l.insert(TRANCHE.into(), i.placer(&t));
            }
            l.insert("_time".into(), t);
        }
    }
}

impl Moteur<'_> {
    pub(super) fn commande(
        &mut self,
        nom: &str,
        args: &str,
        tab: Tab,
        premiere: bool,
    ) -> Result<Tab> {
        if ABSENTES.contains(&format!(" {nom} ")) {
            bail!("The search command '{nom}' is not supported by urbex.");
        }
        if !connue(nom) {
            bail!("Unknown search command '{nom}'.");
        }
        bien_placee(nom, premiere)?;
        // Seule, avec `append`, elle peut suivre une autre commande.
        if nom == "mstats" {
            let r = self.mstats(args, tab, premiere);
            return r.map_err(sur_erreur(nom));
        }
        self.appliquer(nom, args, tab).map_err(sur_erreur(nom))
    }

    fn appliquer(&mut self, nom: &str, args: &str, mut tab: Tab) -> Result<Tab> {
        match nom {
            "search" => {
                let r = recherche::analyser(&self.substituer(args)?)?;
                tab.lignes.retain(|l| r.accepte(l));
            }
            "where" if args.is_empty() => {}
            "where" => {
                let e = expr::analyser(&self.substituer(args)?)?;
                tab.lignes.retain(|l| e.vrai(l));
            }
            "eval" => {
                let a = affectations(&self.substituer(args)?)?;
                for l in &mut tab.lignes {
                    for (dest, e) in &a {
                        let v = e.calc(l);
                        if let Some(n) = nom_dynamique(dest, l) {
                            poser(l, n, v);
                        }
                    }
                }
            }
            "fieldformat" => tab.formats.extend(affectations(args)?),
            "regex" => {
                let (neg, champ, motif) = match args.find('=').filter(|_| !args.starts_with('"')) {
                    Some(i) => (
                        args[..i].ends_with('!'),
                        args[..i].trim_end_matches('!').trim(),
                        args[i + 1..].trim(),
                    ),
                    None => (false, "_raw", args),
                };
                let re = expr::regex(&nu(motif))?;
                tab.lignes.retain(|l| {
                    l.get(champ).map_or(neg, |v| {
                        v.valeurs().iter().any(|s| re.is_match(s).unwrap_or(false)) != neg
                    })
                });
            }
            "rex" => rex(args, &mut tab)?,
            "spath" => spath(args, &mut tab)?,
            "xpath" => return super::xpath::commande(args, tab),
            "cluster" => return super::cluster::commande(args, tab),
            "kmeans" => return super::kmeans::commande(args, tab),
            "anomalydetection" => return super::anomalies::commande(args, tab),
            "extract" | "kv" => {
                let o = Options::lire(
                    args,
                    &[
                        "pairdelim",
                        "kvdelim",
                        "limit",
                        "maxchars",
                        "mv_add",
                        "clean_keys",
                    ],
                );
                for l in &mut tab.lignes {
                    let Some(raw) = l.get("_raw").map(Val::texte) else {
                        continue;
                    };
                    if o.texte("pairdelim").is_none() && o.texte("kvdelim").is_none() {
                        l.extend(extraire(&raw));
                        continue;
                    }
                    for (k, v) in paires(&raw, o.texte("pairdelim"), o.texte("kvdelim")) {
                        l.insert(k, Val::Txt(v));
                    }
                }
            }
            "xmlkv" => {
                let re = regex::Regex::new(r"<([\w:.-]+)[^<>]*>([^<]+)</")?;
                for l in &mut tab.lignes {
                    let raw = l.get("_raw").map(Val::texte).unwrap_or_default();
                    l.extend(
                        re.captures_iter(&raw)
                            .map(|c| (c[1].to_string(), Val::txt(&c[2]))),
                    );
                }
            }
            "multikv" => multikv(&mut tab),
            "convert" => convert(args, &mut tab)?,
            "rename" => renommer(args, &mut tab)?,
            "replace" => remplacer(args, &mut tab)?,
            "rangemap" => rangemap(args, &mut tab)?,
            "outlier" => outlier(args, &mut tab)?,
            "correlate" => return Ok(correler(tab)),
            "iconify" | "highlight" | "abstract" => {}
            // Resultats partiels : la commande finale (`stats`, `chart`...)
            // recalcule sur les evenements, qui passent donc tels quels.
            "sistats" | "sichart" | "sitimechart" | "sitop" | "sirare" => {}

            "fields" | "table" => {
                let mut m = noms(&mots(args));
                let retire = m.first().is_some_and(|s| s.starts_with('-'));
                if let Some(s) = m.first_mut().filter(|s| s.starts_with(['-', '+'])) {
                    s.remove(0);
                }
                m.retain(|s| !s.is_empty());
                if m.is_empty() {
                    bail!("Invalid field list.");
                }
                let mut cols = tab.colonnes();
                if retire {
                    let vises: HashSet<String> = choisir(&m, &cols).into_iter().collect();
                    tab.cols.retain(|c| !vises.contains(c));
                    tab.lignes
                        .iter_mut()
                        .for_each(|l| l.retain(|k, _| !vises.contains(k)));
                } else {
                    // Un joker rend ses colonnes par ordre alphabetique.
                    cols.sort();
                    tab.cols = choisir(&m, &cols);
                    let garde: HashSet<&String> = tab.cols.iter().collect();
                    // `*` garde aussi les champs internes, sans les nommer.
                    let interne = nom == "fields" || m.iter().any(|x| x == "*");
                    tab.lignes.iter_mut().for_each(|l| {
                        l.retain(|k, _| garde.contains(k) || (interne && k.starts_with('_')))
                    });
                }
            }
            "sort" => {
                let o = Options::lire(args, &["limit"]);
                let mut m = o.reste.clone();
                let mut n = o.nombre("limit", 10_000)?;
                if let Some(x) = m.first().and_then(|s| s.parse().ok()) {
                    n = x;
                    m.remove(0);
                }
                // `sort x d` : tri inverse ; `sort - d` : tri sur le champ d.
                let desc = m.len() > 1
                    && !matches!(m[m.len() - 2].as_str(), "-" | "+")
                    && matches!(m[m.len() - 1].to_lowercase().as_str(), "d" | "desc");
                if desc {
                    m.pop();
                }
                let mut cles = cles_de_tri(&m);
                if cles.is_empty() {
                    bail!("Missing or invalid field list.");
                }
                cles.iter_mut().for_each(|c| c.desc ^= desc);
                trier(&mut tab.lignes, &cles);
                if n > 0 {
                    tab.lignes.truncate(n);
                }
            }
            "reverse" => tab.lignes.reverse(),
            "tail" => {
                let n = if args.is_empty() {
                    10
                } else {
                    args.parse::<usize>()?
                };
                tab.lignes.reverse();
                tab.lignes.truncate(n);
            }
            "head" => {
                let o = Options::lire(args, &["limit", "null", "keeplast"]);
                let reste = o.reste.join(" ");
                let invalide =
                    || anyhow!("The argument must be a positive number or a boolean expression.");
                let mut n = o.nombre("limit", if reste.is_empty() { 10 } else { usize::MAX })?;
                if let Ok(x) = reste.parse() {
                    n = x;
                } else if !reste.is_empty() {
                    let e = expr::analyser(&reste).map_err(|_| invalide())?;
                    if !matches!(expr::typer(&e), Ok(T::Bool)) {
                        return Err(invalide());
                    }
                    let i = tab
                        .lignes
                        .iter()
                        .position(|l| !e.vrai(l))
                        .unwrap_or(tab.lignes.len());
                    n = n.min(i + usize::from(o.bool("keeplast", false)));
                }
                tab.lignes.truncate(n);
            }
            "dedup" => dedup(args, &mut tab)?,

            "stats" | "chart" | "timechart" | "top" | "rare" | "geostats" => {
                return self.reduire(nom, args, &tab)
            }
            "eventstats" => {
                let o = Options::lire(args, &["allnum"]);
                let (a, by) = agregats::aggs_by(&o.reste.join(" "));
                let aggs = Agregat::liste_stats(&a)?;
                nommes(&aggs)?;
                let aggs = Agregat::developper(aggs, &tab.colonnes());
                let g: HashMap<Vec<String>, Vec<Accu>> = agregats::stats(&tab.lignes, &aggs, &by)
                    .into_iter()
                    .collect();
                for l in &mut tab.lignes {
                    let Some(k) = agregats::cles(l, &by).into_iter().next() else {
                        continue;
                    };
                    for (x, a) in aggs.iter().zip(&g[&k]) {
                        poser(l, x.nom.clone(), a.resultat());
                    }
                }
            }
            "streamstats" => return streamstats(args, tab),
            "timewrap" => return graphes::timewrap(args, tab),
            "predict" => return predire::predict(args, tab),
            "bin" | "bucket" | "discretize" => {
                return graphes::bin(args, tab, self.periode.bornes())
            }
            "makecontinuous" => return graphes::makecontinuous(args, tab, self.periode.earliest),
            "trendline" => return trendline(args, tab),
            "addtotals" => return addtotals(args, tab, false),
            "addcoltotals" => return addtotals(args, tab, true),
            "xyseries" => return xyseries(args, tab),
            "contingency" => return contingency(args, tab),
            "fieldsummary" => return fieldsummary(args, tab),
            "transpose" => return transpose(args, tab),
            "return" => return retourner(args, tab),
            "makeresults" => return makeresults(args),
            "transaction" => return transaction(args, tab),

            "fillnull" => {
                let o = Options::lire(args, &["value"]);
                let v = Val::Txt(o.ou("value", "0"));
                let vises = noms(&o.reste);
                let vises = if vises.is_empty() {
                    tab.colonnes()
                        .into_iter()
                        .filter(|c| !c.starts_with('_'))
                        .collect()
                } else {
                    vises
                };
                for l in &mut tab.lignes {
                    for c in &vises {
                        l.entry(c.clone()).or_insert_with(|| v.clone());
                    }
                }
            }
            "filldown" => {
                let cols = tab.colonnes();
                let vises = noms(&mots(args));
                let vises = if vises.is_empty() {
                    cols
                } else {
                    choisir(&vises, &cols)
                };
                let mut dernier: HashMap<&String, Val> = HashMap::new();
                for l in &mut tab.lignes {
                    for c in &vises {
                        match (l.get(c), dernier.get(c)) {
                            (Some(v), _) => drop(dernier.insert(c, v.clone())),
                            (None, Some(v)) => drop(l.insert(c.clone(), v.clone())),
                            _ => {}
                        }
                    }
                }
            }
            "accum" | "delta" => {
                let o = Options::lire(args, &["p"]);
                let (champ, dest) = alias(&o.reste)
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow!("The field is missing."))?;
                if nom == "accum" {
                    let dest = dest.unwrap_or_else(|| champ.clone());
                    let mut cumul: Option<Val> = None;
                    for l in &mut tab.lignes {
                        let Some(v) = l.get(&champ).filter(|v| v.f64().is_some()) else {
                            continue;
                        };
                        let s = somme(cumul.iter().chain([v]));
                        cumul = Some(s.clone());
                        l.insert(dest.clone(), s);
                    }
                } else {
                    let dest = dest.unwrap_or_else(|| format!("delta({champ})"));
                    let p = o.nombre("p", 1)?;
                    let vals: Vec<Option<Nb>> =
                        tab.lignes.iter().map(|l| l.get(&champ)?.nombre()).collect();
                    for (i, l) in tab.lignes.iter_mut().enumerate().skip(p) {
                        if let (Some(a), Some(b)) = (&vals[i - p], &vals[i]) {
                            let oppose = Val::Num(Nb {
                                v: -a.v,
                                dec: a.dec,
                                txt: None,
                            });
                            l.insert(dest.clone(), somme([oppose, Val::Num(b.clone())].iter()));
                        }
                    }
                }
            }
            "autoregress" => {
                let o = Options::lire(args, &["p"]);
                let (champ, dest) = alias(&o.reste)
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow!("The field is missing."))?;
                let p = o.ou("p", "1");
                let (a, b) = p.split_once('-').unwrap_or((&p, &p));
                let (a, b): (usize, usize) = (a.parse()?, b.parse()?);
                let vals: Vec<Option<Val>> =
                    tab.lignes.iter().map(|l| l.get(&champ).cloned()).collect();
                for (i, l) in tab.lignes.iter_mut().enumerate() {
                    for k in (a..=b).filter(|k| *k <= i) {
                        let n = dest
                            .clone()
                            .filter(|_| a == b)
                            .unwrap_or_else(|| format!("{champ}_p{k}"));
                        l.extend(vals[i - k].clone().map(|v| (n, v)));
                    }
                }
            }
            "strcat" => {
                let o = Options::lire(args, &["allrequired"]);
                let Some((dest, src)) = o.reste.split_last() else {
                    bail!("The destination field is missing.")
                };
                for l in &mut tab.lignes {
                    let mut manque = false;
                    let mut s = String::new();
                    for x in src {
                        if x.starts_with('"') {
                            s += &nu(x);
                        } else {
                            match l.get(x) {
                                Some(v) => s += &v.texte(),
                                None => manque = true,
                            }
                        }
                    }
                    if !(manque && o.bool("allrequired", false)) {
                        l.insert(nu(dest), Val::Txt(s));
                    }
                }
            }
            "makemv" => {
                let o = Options::lire(args, &["delim", "tokenizer", "allowempty", "setsv"]);
                let champ = nu(o
                    .reste
                    .first()
                    .ok_or_else(|| anyhow!("The field is missing."))?);
                let re = o.texte("tokenizer").map(expr::regex).transpose()?;
                let (delim, vide) = (o.ou("delim", " "), o.bool("allowempty", false));
                sur_champ(&mut tab, &champ, |v| {
                    let s = v.texte();
                    Val::liste(match &re {
                        Some(re) => re
                            .captures_iter(&s)
                            .flatten()
                            .filter_map(|c| Some(c.get(1).or(c.get(0))?.as_str().to_string()))
                            .collect(),
                        None => s
                            .split(&*delim)
                            .filter(|x| vide || !x.is_empty())
                            .map(String::from)
                            .collect(),
                    })
                });
            }
            "nomv" => {
                let champ = nu(args.trim());
                let d = tab
                    .delims
                    .get(&champ)
                    .cloned()
                    .unwrap_or_else(|| " ".into());
                sur_champ(&mut tab, &champ, |v| Val::Txt(v.valeurs().join(&d)));
            }
            "mvexpand" => {
                let o = Options::lire(args, &["limit"]);
                let champ = nu(o
                    .reste
                    .first()
                    .ok_or_else(|| anyhow!("The field is missing."))?);
                let max = match o.nombre("limit", 0)? {
                    0 => usize::MAX,
                    n => n,
                };
                tab.lignes = tab
                    .lignes
                    .into_iter()
                    .flat_map(|mut l| {
                        if !matches!(l.get(&champ), Some(Val::Mv(_))) {
                            return vec![l];
                        }
                        // La liste quitte la ligne : la recopier avec chaque
                        // valeur couterait le carre de sa longueur.
                        let liste = l.insert(champ.clone(), Val::Txt(String::new()));
                        let Some(Val::Mv(v)) = liste else {
                            return vec![l];
                        };
                        let lignes = v.iter().take(max).map(|x| {
                            let mut r = l.clone();
                            r.insert(champ.clone(), Val::txt(x));
                            r
                        });
                        lignes.collect()
                    })
                    .collect();
            }
            "mvcombine" => {
                let o = Options::lire(args, &["delim"]);
                let champ = nu(o
                    .reste
                    .first()
                    .ok_or_else(|| anyhow!("The field is missing."))?);
                let mut g = BTreeMap::new();
                for mut l in tab.lignes {
                    let v = l.remove(&champ);
                    let k: Vec<(String, String)> =
                        l.iter().map(|(k, v)| (k.clone(), v.texte())).collect();
                    g.entry(k)
                        .or_insert_with(|| (l, Vec::new()))
                        .1
                        .extend(v.map(|v| v.texte()));
                }
                tab.lignes = g
                    .into_values()
                    .map(|(mut l, v)| {
                        poser(&mut l, champ.clone(), Val::liste(v));
                        l
                    })
                    .collect();
                tab.delims.insert(champ, o.ou("delim", " "));
            }
            "untable" => {
                let m = noms(&mots(args));
                let [x, y, z] = m.as_slice() else {
                    bail!("Usage: untable <x-field> <y-name-field> <y-data-field>")
                };
                let cols: Vec<String> = tab
                    .colonnes()
                    .into_iter()
                    .filter(|c| c != x && !c.starts_with('_'))
                    .collect();
                let mut lignes = Vec::new();
                for l in &tab.lignes {
                    let Some(vx) = l.get(x) else { continue };
                    for c in &cols {
                        let Some(v) = l.get(c) else { continue };
                        lignes.push(
                            [(x, vx.clone()), (y, Val::txt(c)), (z, v.clone())]
                                .map(|(k, v)| (k.clone(), v))
                                .into(),
                        );
                    }
                }
                return Ok(Tab::de(m, lignes));
            }
            "format" => {
                let o = Options::lire(args, &["mvsep", "maxresults"]);
                let mut f = Format {
                    mvsep: o.ou("mvsep", "OR"),
                    ..Default::default()
                };
                if o.nombre("maxresults", 0)? > 0 {
                    f.max = o.nombre("maxresults", 0)?;
                }
                if o.reste.len() == 6 {
                    f.s.iter_mut().zip(&o.reste).for_each(|(a, b)| *a = nu(b));
                } else if !o.reste.is_empty() {
                    bail!("The six arguments must be specified together.");
                }
                let s = formater(&tab, &f);
                let mut cols: Vec<String> = tab
                    .colonnes()
                    .into_iter()
                    .filter(|c| !c.starts_with('_') && c != "search")
                    .collect();
                cols.push("search".into());
                return Ok(Tab::de(
                    cols,
                    vec![Ligne::from([("search".to_string(), Val::Txt(s))])],
                ));
            }

            "append" => {
                let (_, q) = sous_recherche(args)?;
                let mut s = self.sous(q)?;
                // Des lignes sans ordre de colonnes n'en recoivent pas un.
                if tab.cols.is_empty() && !tab.lignes.is_empty() {
                    s.cols.clear();
                }
                self.ajouter(&mut tab, s);
            }
            "appendpipe" => {
                let (_, q) = sous_recherche(args)?;
                let s = self.pipeline(q, Some(tab.clone()))?;
                self.ajouter(&mut tab, s);
            }
            "appendcols" => {
                let (avant, q) = sous_recherche(args)?;
                let ecrase = Options::lire(avant, &["override"]).bool("override", false);
                let s = self.sous(q)?;
                for c in &s.cols {
                    if !tab.cols.contains(c) {
                        tab.cols.push(c.clone());
                    }
                }
                for (i, x) in s.lignes.into_iter().enumerate() {
                    if i >= tab.lignes.len() {
                        tab.lignes.push(Ligne::new());
                    }
                    for (k, v) in x {
                        if ecrase || !tab.lignes[i].contains_key(&k) {
                            tab.lignes[i].insert(k, v);
                        }
                    }
                }
            }
            "join" => {
                let (avant, q) = sous_recherche(args)?;
                return joindre(tab, self.sous(q)?, avant);
            }
            "selfjoin" => {
                let o = Options::lire(args, &["overwrite", "max", "keepsingle"]);
                let champs = noms(&o.reste);
                let mut vues: HashMap<Vec<String>, Ligne> = HashMap::new();
                let mut lignes = Vec::new();
                for l in tab.lignes {
                    let Some(k) = champs
                        .iter()
                        .map(|c| l.get(c).map(Val::texte))
                        .collect::<Option<Vec<_>>>()
                    else {
                        continue;
                    };
                    match vues.get(&k) {
                        Some(a) => {
                            let mut r = a.clone();
                            r.extend(l.clone());
                            lignes.push(r);
                        }
                        None if o.bool("keepsingle", false) => lignes.push(l.clone()),
                        None => {}
                    }
                    vues.insert(k, l);
                }
                tab.lignes = lignes;
            }
            "multisearch" | "union" => {
                for (a, b) in super::crochets(args) {
                    let s = self.sous(&args[a + 1..b])?;
                    self.ajouter(&mut tab, s);
                }
                // Des evenements restent du plus recent au plus ancien.
                if tab.cols.is_empty() {
                    trier(
                        &mut tab.lignes,
                        &[Cle {
                            champ: "_time".into(),
                            desc: true,
                            genre: "num".into(),
                        }],
                    );
                }
            }
            "set" => {
                let c = super::crochets(args);
                let [(a, b), (x, y)] = c.as_slice() else {
                    bail!("Usage: set (union|diff|intersect) [..] [..]")
                };
                let cle = |l: &Ligne| {
                    l.iter()
                        .filter(|(k, _)| !k.starts_with('_'))
                        .map(|(k, v)| (k.clone(), v.texte()))
                        .collect::<Vec<_>>()
                };
                let (g, d) = (self.sous(&args[a + 1..*b])?, self.sous(&args[x + 1..*y])?);
                let (kg, kd): (HashSet<_>, HashSet<_>) = (
                    g.lignes.iter().map(cle).collect(),
                    d.lignes.iter().map(cle).collect(),
                );
                let op = args[..*a].trim().to_lowercase();
                let mut vues = HashSet::new();
                tab = Tab::de(g.cols, Vec::new());
                for l in g.lignes.into_iter().chain(d.lignes) {
                    let k = cle(&l);
                    let garde = match op.as_str() {
                        "union" => true,
                        "intersect" => kg.contains(&k) && kd.contains(&k),
                        "diff" => kg.contains(&k) != kd.contains(&k),
                        _ => bail!("Invalid set operation '{op}'."),
                    };
                    if vues.insert(k) && garde {
                        tab.lignes.push(l);
                    }
                }
            }
            "map" => {
                let o = Options::lire(args, &["search", "maxsearches"]);
                let q = match o.texte("search") {
                    Some(q) => q.to_string(),
                    None => sous_recherche(args)?.1.to_string(),
                };
                let mut out = Tab::default();
                let re = regex::Regex::new(r"\$([^$\s]+)\$")?;
                for l in tab.lignes.iter().take(o.nombre("maxsearches", 10)?) {
                    let q = re.replace_all(&q, |c: &regex::Captures| {
                        l.get(&c[1])
                            .map_or_else(|| c[0].to_string(), |v| v.texte().replace('"', "\\\""))
                    });
                    let s = self.sous(&q)?;
                    self.ajouter(&mut out, s);
                }
                return Ok(out);
            }
            "foreach" => return self.pour_chaque(args, tab),
            "addinfo" => {
                let t = |v: Option<f64>, d: &str| v.map_or(Val::txt(d), |v| Val::Txt(fixe(v, 3)));
                let (a, b) = (
                    t(self.periode.earliest, "0.000"),
                    t(self.periode.latest, "+Infinity"),
                );
                let ici = Val::Txt(fixe(temps::maintenant(), 3));
                for l in &mut tab.lignes {
                    l.insert("info_min_time".into(), a.clone());
                    l.insert("info_max_time".into(), b.clone());
                    l.insert("info_search_time".into(), ici.clone());
                }
            }
            "gentimes" => {
                let o = Options::lire(args, &["start", "end", "increment"]);
                let t = temps::maintenant();
                let lire = |s: &str| {
                    let n = match s.matches(':').count() {
                        0 => "%m/%d/%Y",
                        _ => "%m/%d/%Y:%H:%M:%S",
                    };
                    match s.parse::<f64>() {
                        Ok(j) => {
                            Pas::lire("1d").map(|p| temps::decaler_jours(p.plancher(t), j as i64))
                        }
                        Err(_) => temps::strptime(s, n),
                    }
                    .ok_or_else(|| anyhow!("Invalid time: '{s}'"))
                };
                let mut a = lire(
                    o.texte("start")
                        .ok_or_else(|| anyhow!("The 'start' argument is required."))?,
                )?;
                let b = o.texte("end").map_or(Ok(t), lire)?;
                let pas = o.ou("increment", "1d");
                let pas = Pas::lire(&pas).ok_or_else(|| anyhow!("Invalid increment: '{pas}'"))?;
                let lisible =
                    |t| Val::Txt(temps::strftime(t, "%a %b %d %H:%M:%S %Y %z").unwrap_or_default());
                let mut lignes = Vec::new();
                while a < b && lignes.len() < 100_000 {
                    let fin = pas.suivant(a) - 1.0;
                    lignes.push(Ligne::from([
                        ("starttime".to_string(), Val::nb(a)),
                        ("starthuman".into(), lisible(a)),
                        ("endtime".into(), Val::nb(fin)),
                        ("endhuman".into(), lisible(fin)),
                    ]));
                    a = pas.suivant(a);
                }
                return Ok(Tab::de(Vec::new(), lignes));
            }
            "dbinspect" => return self.dbinspect(args),
            "mcatalog" => return self.mcatalog(args),
            "rest" => return self.rest(args),
            "loadjob" => return self.charger_job(args),
            "tstats" => return self.tstats(args),
            "metadata" | "eventcount" => return self.metadonnees(nom, args),
            "lookup" => return self.lookup(args, tab),
            "iplocation" => return self.iplocation(args, tab),
            "dbxlookup" => return self.dbxlookup(args, tab),
            "dbxoutput" => self.dbxoutput(args, &tab)?,
            "inputlookup" => return self.inputlookup(args, tab),
            "outputlookup" => {
                let o = Options::lire(
                    args,
                    &[
                        "append",
                        "create_empty",
                        "override_if_empty",
                        "key_field",
                        "max",
                        "createinapp",
                    ],
                );
                let nom = nu(o
                    .reste
                    .first()
                    .ok_or_else(|| anyhow!("The lookup table name is missing."))?);
                if !self.backend.peut("output_file") {
                    bail!("You do not have permission to write to '{nom}' (requires capability: output_file).");
                }
                if tab.lignes.is_empty() && !o.bool("override_if_empty", true) {
                    return Ok(tab);
                }
                let c = self.contexte()?;
                let nom = nom.trim_end_matches(".csv");
                // Splunk garde aussi les colonnes internes, dont `_time`.
                let cols = tab.colonnes();
                let remplir = |t: &mut KvTable| -> Result<()> {
                    for c in &cols {
                        if t.index_of(c).is_none() {
                            t.add_column(c.clone());
                        }
                    }
                    let colonnes = t.columns.clone();
                    for l in &tab.lignes {
                        let texte = |c| l.get(c).map(Val::texte).unwrap_or_default();
                        t.add_row(colonnes.iter().map(texte).collect())?;
                    }
                    Ok(())
                };
                if o.bool("append", false) {
                    c.completer_table(nom, remplir)?;
                } else {
                    let mut t = KvTable::new(nom);
                    remplir(&mut t)?;
                    c.write_table(t)?;
                }
            }
            "collect" | "summaryindex" => {
                let o = Options::lire(
                    args,
                    &[
                        "index",
                        "source",
                        "sourcetype",
                        "host",
                        "testmode",
                        "addtime",
                        "marker",
                        "file",
                        "spool",
                        "uselb",
                        "name",
                    ],
                );
                let essai = o.bool("testmode", false);
                if !self.backend.peut("run_collect") {
                    bail!("You do not have permission to run '{nom}' (requires capability: run_collect).");
                }
                let index = match o.texte("index") {
                    Some(i) => i,
                    None if essai => "",
                    None => bail!("The 'index' argument is required."),
                };
                let textes: Vec<Option<String>> =
                    tab.lignes.iter().map(|l| self.resume(l, &o)).collect();
                if essai {
                    for (l, t) in tab.lignes.iter_mut().zip(textes) {
                        l.extend(t.map(|t| ("_raw".to_string(), Val::Txt(t))));
                    }
                    return Ok(tab);
                }
                let ev: Vec<crate::event::Event> = tab
                    .lignes
                    .iter()
                    .zip(textes)
                    .map(|(l, t)| super::evenement(&self.a_ecrire(l, t, index, &o)))
                    .collect();
                self.backend.collect(index, &ev)?;
            }
            "tags" => {
                let o = Options::lire(
                    args,
                    &["outputfield", "inclname", "inclvalue", "allowed_tags"],
                );
                let options = super::enrichir::OptionsTags {
                    champs: noms(&o.reste),
                    permis: o
                        .texte("allowed_tags")
                        .map(|t| t.split(',').map(|t| t.trim().to_string()).collect()),
                    sortie: o.texte("outputfield").map(String::from),
                    avec_nom: o.bool("inclname", false),
                    avec_valeur: o.bool("inclvalue", false),
                };
                if let Some(c) = self.backend.context() {
                    let c = c.connaissances();
                    for l in &mut tab.lignes {
                        super::enrichir::taguer(&c.tags, l, &options);
                    }
                }
            }
            "datamodel" => return self.datamodel(args),
            "pivot" => return self.pivot(args),
            "from" => return self.depuis(args),
            _ => bail!("Unknown search command '{nom}'."),
        }
        Ok(tab)
    }

    /// Date d'un resume sans `_time` : le debut de la periode.
    fn date_du_resume(&self, l: &Ligne) -> f64 {
        l.get("_time")
            .and_then(Val::f64)
            .or(self.periode.earliest)
            .unwrap_or_else(temps::maintenant)
    }

    /// L'evenement que `collect` ecrit pour une ligne ; `texte` remplace le
    /// sien.
    fn a_ecrire(&self, l: &Ligne, texte: Option<String>, index: &str, o: &Options) -> Ligne {
        let mut e = l.clone();
        if let Some(t) = texte {
            if e.insert("_raw".into(), Val::Txt(t)).is_none() {
                e.insert("_time".into(), Val::nb(self.date_du_resume(l)));
                for c in ORIGINES {
                    if let Some(v) = e.remove(*c) {
                        e.insert(format!("orig_{c}"), v);
                    }
                }
            }
        }
        e.insert("index".into(), Val::txt(index));
        e.insert("sourcetype".into(), Val::Txt(o.ou("sourcetype", "stash")));
        for c in ["source", "host"] {
            e.extend(o.texte(c).map(|v| (c.to_string(), Val::txt(v))));
        }
        e
    }

    /// Texte de l'evenement que `collect` ecrit pour une ligne ; rien si elle
    /// garde le sien.
    fn resume(&self, l: &Ligne, o: &Options) -> Option<String> {
        let suite = o.texte("marker").filter(|m| !m.is_empty());
        if let Some(brut) = l.get("_raw") {
            return Some(format!("{}, {}", brut.texte(), suite?));
        }
        let mut m = Vec::new();
        if o.bool("addtime", true) {
            m.extend(temps::strftime(
                self.date_du_resume(l),
                "%m/%d/%Y %H:%M:%S %z",
            ));
        }
        let ici = temps::maintenant();
        if let Some(n) = o.texte("name") {
            m.push(format!("search_name=\"{}\"", echapper(n)));
            m.push(format!("search_now={}", fixe(ici.floor(), 3)));
        }
        for (nom, t) in [
            ("info_min_time", self.periode.earliest),
            ("info_max_time", self.periode.latest),
            ("info_search_time", Some(ici)),
        ] {
            m.extend(t.map(|t| format!("{nom}={}", fixe(t, 3))));
        }
        let mut champs: Vec<(bool, String, String)> = l
            .iter()
            .filter(|(k, v)| !k.starts_with('_') && !v.est_nul())
            .map(|(k, v)| match ORIGINES.contains(&k.as_str()) {
                true => (true, format!("orig_{k}"), v.valeurs().join("\n")),
                false => (false, k.clone(), v.valeurs().join("\n")),
            })
            .collect();
        champs.sort();
        for (_, k, v) in champs {
            let nue = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
            m.push(if !v.is_empty() && v.bytes().all(nue) {
                format!("{k}={v}")
            } else {
                format!("{k}=\"{}\"", echapper(&v))
            });
        }
        m.extend(suite.map(str::to_string));
        Some(m.join(", "))
    }

    pub(super) fn contexte(&self) -> Result<std::sync::Arc<crate::context::Contexte>> {
        self.backend
            .context()
            .ok_or_else(|| anyhow!("Lookup tables are not available."))
    }

    fn table(&self, nom: &str) -> Result<KvTable> {
        let c = self.contexte()?;
        c.table(nom)
            .or_else(|| c.table(nom.trim_end_matches(".csv")))
            .or_else(|| c.table(&format!("{nom}.csv")))
            .ok_or_else(|| anyhow!("Could not find the lookup table '{nom}'."))
    }

    pub(super) fn inputlookup(&self, args: &str, mut tab: Tab) -> Result<Tab> {
        let o = Options::lire(args, &["append", "start", "max", "strict"]);
        let m = &o.reste;
        let t = self.table(&nu(m
            .first()
            .ok_or_else(|| anyhow!("The lookup table name is missing."))?))?;
        let filtre = match m.iter().position(|x| x.eq_ignore_ascii_case("where")) {
            Some(i) => Some(recherche::analyser(
                &self.substituer(&m[i + 1..].join(" "))?,
            )?),
            None => None,
        };
        let lignes = t
            .rows
            .iter()
            .map(|r| {
                let paires = t.columns.iter().cloned().zip(r.iter().map(Val::txt));
                paires.filter(|p| p.1 != Val::txt("")).collect::<Ligne>()
            })
            .filter(|l| filtre.as_ref().is_none_or(|f| f.accepte(l)))
            .skip(o.nombre("start", 0)?)
            .take(o.nombre("max", usize::MAX)?)
            .collect();
        let s = Tab::de(t.columns, lignes);
        if !o.bool("append", false) {
            return Ok(s);
        }
        self.ajouter(&mut tab, s);
        Ok(tab)
    }

    /// `lookup t cle AS champ OUTPUT a AS b` ; plusieurs lignes qui
    /// correspondent donnent un champ a plusieurs valeurs.
    pub(super) fn lookup(&self, args: &str, tab: Tab) -> Result<Tab> {
        let o = Options::lire(args, &["local", "update", "event_time_field"]);
        let (nom, m) = o
            .reste
            .split_first()
            .ok_or_else(|| anyhow!("The lookup table name is missing."))?;
        self.completer_par(&self.table(&nu(nom))?, m, tab)
    }

    /// Complete les lignes par celles d'une table : `cle [AS champ]... [OUTPUT
    /// colonne [AS champ]...]`.
    pub(super) fn completer_par(&self, t: &KvTable, m: &[String], mut tab: Tab) -> Result<Tab> {
        let i = m
            .iter()
            .position(|x| matches!(x.to_uppercase().as_str(), "OUTPUT" | "OUTPUTNEW"))
            .unwrap_or(m.len());
        let nouveau = m
            .get(i)
            .is_some_and(|x| x.eq_ignore_ascii_case("outputnew"));
        let colonne = |c: &str| {
            t.index_of(c).ok_or_else(|| {
                anyhow!(
                    "Could not find field '{c}' in the lookup table '{}'.",
                    t.name
                )
            })
        };
        let paires = |l: &[String]| -> Result<Vec<(usize, String)>> {
            alias(l)
                .into_iter()
                .map(|(c, a)| Ok((colonne(&c)?, a.unwrap_or(c))))
                .collect()
        };
        let cles = paires(&m[..i])?;
        if cles.is_empty() {
            bail!("Must specify one or more lookup fields.");
        }
        let sorties = match m.get(i + 1..) {
            Some(l) if !l.is_empty() => paires(l)?,
            _ => (0..t.columns.len())
                .filter(|c| !cles.iter().any(|k| k.0 == *c))
                .map(|c| (c, t.columns[c].clone()))
                .collect(),
        };
        let mut index: HashMap<Vec<&str>, Vec<usize>> = HashMap::new();
        for (n, r) in t.rows.iter().enumerate() {
            index
                .entry(cles.iter().map(|k| r[k.0].as_str()).collect())
                .or_default()
                .push(n);
        }
        for l in &mut tab.lignes {
            let Some(k) = cles
                .iter()
                .map(|k| l.get(&k.1).map(Val::valeurs))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            // Un champ a plusieurs valeurs cherche chacune d'elles.
            let n = k.iter().map(Vec::len).max().unwrap_or(0);
            let mut trouve: Vec<usize> = Vec::new();
            for j in 0..n {
                let cle: Vec<&str> = k
                    .iter()
                    .filter_map(|v| v.get(j).or(v.first()).map(String::as_str))
                    .collect();
                trouve.extend(index.get(&cle).into_iter().flatten());
            }
            for (c, nom) in &sorties {
                if nouveau && l.contains_key(nom) {
                    continue;
                }
                let v: Vec<String> = trouve
                    .iter()
                    .map(|r| t.rows[*r][*c].clone())
                    .filter(|v| !v.is_empty())
                    .collect();
                if !v.is_empty() || !nouveau {
                    poser(l, nom.clone(), Val::liste(v));
                }
            }
        }
        Ok(tab)
    }

    pub(super) fn ajouter(&self, tab: &mut Tab, s: Tab) {
        if tab.cols.is_empty() && tab.lignes.is_empty() {
            tab.cols = s.cols;
        } else {
            for c in s.cols {
                if !tab.cols.contains(&c) {
                    tab.cols.push(c);
                }
            }
        }
        tab.lignes.extend(s.lignes);
    }

    /// `stats` et les commandes qui s'y ramenent.
    pub(super) fn preparer_stats<'a>(
        &self,
        aggs: Vec<Agregat>,
        by: Vec<String>,
        connu: &Connu,
    ) -> Result<Prepare<'a>> {
        if aggs.is_empty() {
            bail!("You must specify at least one aggregation.");
        }
        let a_joker = |a: &Agregat| matches!(&a.arg, Arg::Champ(c) if c.contains('*'));
        let aggs = match &connu.colonnes {
            None if aggs.iter().any(a_joker) => return Ok(Prepare::Colonnes),
            None => aggs,
            Some(cols) => {
                let cols = cols.iter().filter(|c| !by.contains(c)).cloned();
                Agregat::developper(aggs, &cols.collect::<Vec<_>>())
            }
        };
        let periode = self.periode;
        let plan = Plan::par_champs(aggs.clone(), by.clone());
        Ok(Prepare::pret(plan, move |r: Reduit| {
            let (etendue, vide) = (r.etendue, r.lignes == 0);
            let mut groupes = r.tries();
            if by.is_empty() {
                groupes
                    .entry(Vec::new())
                    .or_insert_with(|| aggs.iter().map(Agregat::accu).collect());
            }
            let mut lignes = Vec::new();
            for (k, accus) in groupes {
                let mut l: Ligne = by
                    .iter()
                    .cloned()
                    .zip(k.into_iter().map(Val::Txt))
                    .collect();
                for (g, a) in aggs.iter().zip(&accus) {
                    let v = if g.f == F::Sparkline {
                        sparkline(a, etendue, periode)
                    } else {
                        a.resultat()
                    };
                    poser(&mut l, g.nom.clone(), v);
                }
                lignes.push(l);
            }
            // Sans evenement, seuls les comptages rendent une ligne.
            if vide && !aggs.iter().any(|g| g.f.compte()) {
                lignes.clear();
            }
            let mut cols = by;
            for g in &aggs {
                if !cols.contains(&g.nom) {
                    cols.push(g.nom.clone());
                }
            }
            Ok(Tab::de(cols, lignes))
        }))
    }

    fn pour_chaque(&mut self, args: &str, mut tab: Tab) -> Result<Tab> {
        let (avant, modele) = sous_recherche(args)?;
        let o = Options::lire(
            avant,
            &[
                "mode",
                "fieldstr",
                "matchstr",
                "matchseg1",
                "matchseg2",
                "matchseg3",
                "itemstr",
            ],
        );
        let motifs = noms(&o.reste);
        let jeton = |n: &str, d: &str| o.ou(n, d);
        if matches!(o.texte("mode"), Some("multivalue" | "json_array")) {
            let champ = motifs
                .first()
                .ok_or_else(|| anyhow!("The field is missing."))?;
            let (cols, formats, delims) = (tab.cols, tab.formats, tab.delims);
            let mut lignes = Vec::new();
            for l in tab.lignes {
                let items: Vec<String> = match (o.texte("mode"), l.get(champ)) {
                    (_, None) => Vec::new(),
                    (Some("json_array"), Some(v)) => match json::J::lire(&v.texte()) {
                        Some(json::J::Tab(t)) => t.iter().map(json::J::texte).collect(),
                        _ => Vec::new(),
                    },
                    (_, Some(v)) => v.valeurs(),
                };
                let mut t = Tab::de(cols.clone(), vec![l]);
                for x in items {
                    // Un element qui n'est pas un nombre est un texte.
                    let lit = if Nb::lire(&x).is_some() {
                        x
                    } else {
                        format!("\"{}\"", x.replace('"', "\\\""))
                    };
                    let m = jeton("itemstr", "<<ITEM>>");
                    let q = modele
                        .replace(&format!("'{m}'"), &lit)
                        .replace(&format!("\"{m}\""), &lit)
                        .replace(&m, &lit);
                    t = self.pipeline(&q, Some(t))?;
                }
                lignes.extend(t.lignes);
            }
            return Ok(Tab {
                cols,
                lignes,
                formats,
                delims,
            });
        }
        let mut cols = tab.colonnes();
        cols.sort();
        for motif in &motifs {
            for c in choisir(std::slice::from_ref(motif), &cols) {
                let segs = captures_joker(motif, &c).unwrap_or_default();
                let mut q = modele
                    .replace(&jeton("fieldstr", "<<FIELD>>"), &c)
                    .replace(&jeton("matchstr", "<<MATCHSTR>>"), &segs.concat());
                for (i, s) in segs.iter().enumerate().take(3) {
                    q = q.replace(
                        &jeton(
                            &format!("matchseg{}", i + 1),
                            &format!("<<MATCHSEG{}>>", i + 1),
                        ),
                        s,
                    );
                }
                tab = self.pipeline(&q, Some(tab))?;
            }
        }
        Ok(tab)
    }

    fn tstats(&self, args: &str) -> Result<Tab> {
        let o = Options::lire(
            args,
            &[
                "prestats",
                "local",
                "append",
                "summariesonly",
                "allow_old_summaries",
                "chunk_size",
                "span",
                "fillnull_value",
            ],
        );
        let m = &o.reste;
        let pos = |mot: &str| {
            m.iter()
                .position(|x| x.eq_ignore_ascii_case(mot))
                .unwrap_or(m.len())
        };
        let (de, ou, by) = (pos("from"), pos("where"), pos("by"));
        let aggs = Agregat::liste(&m[..de.min(ou).min(by)])?;
        let source = m.get(de + 1).map(|s| {
            let nom = s.strip_prefix("datamodel=").ok_or_else(|| {
                anyhow!(
                    "Error in 'TsidxStats': Invalid source '{s}': only 'datamodel=' is supported."
                )
            })?;
            Ok::<_, anyhow::Error>(nu(nom).replace('"', ""))
        });
        let filtre = if ou < by {
            m[ou + 1..by].join(" ")
        } else {
            String::new()
        };
        let champs = if by < m.len() {
            noms(&m[by + 1..])
        } else {
            Vec::new()
        };
        let r = recherche::analyser(&filtre)?;
        let mut m = Moteur {
            niveau: self.niveau,
            ..*self
        };
        m.periode.earliest = r.earliest.or(self.periode.earliest);
        m.periode.latest = r.latest.or(self.periode.latest);
        if o.bool("prestats", false) {
            let mut lignes = match source.transpose()? {
                None => m.lire(&r, Lecture::default())?,
                Some(s) => m.lignes_du_modele(&s, &r, &o)?,
            };
            dater(&mut lignes, None);
            return Ok(Tab::de(Vec::new(), lignes));
        }
        let source = source.transpose()?;
        let du_modele = source.map(|s| m.lignes_du_modele(&s, &r, &o)).transpose()?;
        let par_temps = champs.iter().any(|c| c == "_time");
        // Les calculs gardent l'heure de l'evenement : seul le groupe a la tranche.
        let mut groupes = champs.clone();
        for c in groupes.iter_mut().filter(|c| *c == "_time") {
            *c = TRANCHE.into();
        }
        let preparer = |connu: &Connu| -> Result<(Prepare, Option<Intervalle>)> {
            let i = match graphes::intervalle("_time", &o, false, connu, m.periode.bornes()) {
                _ if !par_temps => None,
                Ok(Some(i)) => Some(i.unwrap_or(Intervalle::Temps(Pas::fixe(1.0)))),
                Ok(None) => return Ok((Prepare::Etendue("_time".into()), None)),
                Err(e) => return Err(e),
            };
            let p = m.preparer_stats(aggs.clone(), groupes.clone(), connu)?;
            Ok((p, i))
        };
        let mut tab = match du_modele {
            None => m.reduire_les_comptes(&r, Lecture::default(), preparer, dater),
            Some(lignes) => super::flux::reduire_avec(preparer, |plan, i| {
                let mut lignes = lignes.clone();
                dater(&mut lignes, i);
                Ok(plan.reduire(&lignes))
            }),
        }?;
        rendre_l_heure(&mut tab);
        Ok(tab)
    }

    /// Lignes de `tstats from datamodel=`, filtrees par son `where`.
    fn lignes_du_modele(
        &mut self,
        source: &str,
        r: &recherche::Recherche,
        o: &Options,
    ) -> Result<Vec<Ligne>> {
        let mut l = self.evenements_du_modele(source, o.bool("summariesonly", false))?;
        l.retain(|l| r.accepte(l));
        Ok(l)
    }

    fn metadonnees(&self, nom: &str, args: &str) -> Result<Tab> {
        let o = Options::lire(
            args,
            &[
                "type",
                "summarize",
                "report_size",
                "list_vix",
                "splunk_server",
                "datatype",
            ],
        );
        let index: Vec<String> = o
            .reste
            .iter()
            .filter(|m| m.to_lowercase().starts_with("index="))
            .cloned()
            .collect();
        let r = recherche::analyser(&index.join(" OR "))?;
        let aggs = |l: &str| Agregat::liste(&mots(l));
        if nom == "eventcount" {
            let m = Moteur {
                periode: super::Periode {
                    earliest: None,
                    latest: None,
                },
                niveau: self.niveau,
                ..*self
            };
            let detail = !o.bool("summarize", true);
            let by = detail.then(|| "index".to_string());
            let lecture = Lecture {
                // Splunk compte l'index entier, sans le filtre du role.
                sans_filtre: true,
                genre: Genre::Tous,
                ..Default::default()
            };
            let a = aggs("count")?;
            let mut tab = m.reduire_les_comptes(
                &r,
                lecture,
                |connu| {
                    let by = by.iter().cloned().collect();
                    Ok((m.preparer_stats(a.clone(), by, connu)?, None))
                },
                dater,
            )?;
            if detail {
                tab.cols.insert(1, "server".into());
                for l in &mut tab.lignes {
                    l.insert("server".into(), Val::txt("urbex"));
                }
            }
            return Ok(tab);
        }
        let champ = match o.ou("type", "").as_str() {
            "hosts" => "host",
            "sources" => "source",
            "sourcetypes" => "sourcetype",
            t => bail!(
                "Invalid value '{t}' for option 'type'. It must be hosts, sources or sourcetypes."
            ),
        };
        let a = aggs("min(_time) as firstTime max(_time) as lastTime max(_time) as recentTime count as totalCount")?;
        let mut t = self.reduire_les_comptes(
            &r,
            Lecture::default(),
            |connu| {
                let by = vec![champ.to_string()];
                Ok((self.preparer_stats(a.clone(), by, connu)?, None))
            },
            dater,
        )?;
        t.cols = Vec::new();
        t.lignes
            .iter_mut()
            .for_each(|l| drop(l.insert("type".into(), Val::Txt(format!("{champ}s")))));
        Ok(t)
    }
}

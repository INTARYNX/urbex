//! `chart`, `timechart`, `timewrap` et decoupage en intervalles (`bin`).

use super::agregats::{
    trier_series, verser, Accu, Agregat, Axe, Cle, Groupes, Plan, Reduit, Serie, F, SANS_SERIE,
};
use super::flux::{Connu, Prepare};
use super::temps::{Pas, Unite};
use super::valeur::{comparer_axe, court, fixe, Ligne, Nb, Val};
use super::{expr, mots, nu, Moteur, Options, Tab};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, HashMap, HashSet};

const OPTIONS: &[&str] = &[
    "limit",
    "useother",
    "usenull",
    "otherstr",
    "nullstr",
    "span",
    "bins",
    "cont",
    "partial",
    "fixedrange",
    "sep",
    "format",
    "agg",
    "minspan",
    "aligntime",
    "start",
    "end",
];

/// Decoupage d'un nombre en intervalles.
#[derive(Clone)]
pub enum Intervalle {
    Temps(Pas),
    Lineaire { pas: f64, dec: usize },
    Log { coef: f64, base: f64 },
}

impl Intervalle {
    pub fn lire(span: &str, temporel: bool) -> Result<Intervalle> {
        let invalide = || anyhow::anyhow!("The value for option span ({span}) is invalid.");
        if let Some((c, b)) = span.split_once("log") {
            let coef = if c.is_empty() { 1.0 } else { c.parse()? };
            return Ok(Intervalle::Log {
                coef,
                base: if b.is_empty() { 10.0 } else { b.parse()? },
            });
        }
        match Nb::lire(span) {
            Some(n) if !temporel && n.v > 0.0 => Ok(Intervalle::Lineaire {
                pas: n.v,
                dec: n.dec.unwrap_or(0) as usize,
            }),
            _ => Pas::lire(span).map(Intervalle::Temps).ok_or_else(invalide),
        }
    }

    /// Puissance de dix qui donne au plus `bins` intervalles.
    fn automatique(etendue: f64, bins: usize, strict: bool) -> Intervalle {
        let mut e = if etendue > 0.0 {
            etendue.log10().floor() as i32 - 2
        } else {
            0
        };
        // `chart` veut strictement moins d'intervalles que `bins`.
        let trop = |e: i32| {
            let n = etendue / 10f64.powi(e);
            n > bins as f64 || (strict && n == bins as f64)
        };
        while trop(e) {
            e += 1;
        }
        Intervalle::Lineaire {
            pas: 10f64.powi(e),
            dec: (-e).max(0) as usize,
        }
    }

    /// Tous les intervalles entre deux valeurs.
    fn toutes(&self, (min, max): (f64, f64)) -> Vec<String> {
        let mut out = Vec::new();
        let mut x = match self {
            Intervalle::Temps(p) => p.plancher(min),
            Intervalle::Lineaire { pas, .. } => (min / pas + 1e-9).floor() * pas,
            Intervalle::Log { .. } => return out,
        };
        while x <= max && out.len() < 50_000 {
            out.push(self.placer(&Val::nb(x)).texte());
            x = match self {
                Intervalle::Temps(p) => p.suivant(x),
                Intervalle::Lineaire { pas, .. } => x + pas,
                Intervalle::Log { .. } => break,
            };
        }
        out
    }

    pub fn placer(&self, v: &Val) -> Val {
        if let (Intervalle::Temps(p), Some(t)) = (self, v.f64()) {
            return Val::nb(p.plancher(t));
        }
        // Les bornes se calculent sur le nombre tel qu'il s'affiche.
        let Some(x) = Nb::lire(&v.texte()).map(|n| n.v) else {
            return v.clone();
        };
        match self {
            Intervalle::Temps(p) => Val::nb(p.plancher(x)),
            Intervalle::Lineaire { pas, dec } => {
                let d = (x / pas + 1e-9).floor() * pas;
                Val::Txt(format!("{}-{}", fixe(d, *dec), fixe(d + pas, *dec)))
            }
            Intervalle::Log { coef, base } => {
                if x <= 0.0 {
                    return Val::Nul;
                }
                let d = coef * base.powf(((x / coef).ln() / base.ln() + 1e-12).floor());
                let f = d * base;
                let ecrire = |x: f64| {
                    if d.fract() == 0.0 && f.fract() == 0.0 {
                        court(x)
                    } else {
                        fixe(x, 6)
                    }
                };
                Val::Txt(format!("{}-{}", ecrire(d), ecrire(f)))
            }
        }
    }
}

fn minimum(o: &Options) -> f64 {
    o.texte("minspan")
        .and_then(Pas::lire)
        .map_or(0.0, |p| p.secondes())
}

/// Agregat, ou expression sur des agregats : `eval(sum(x)/count) as r`.
struct Mesure {
    nom: String,
    aggs: Vec<Agregat>,
    calcul: Option<expr::E>,
}

impl Mesure {
    fn liste(mots: &[String]) -> Result<Vec<Mesure>> {
        let re = regex::Regex::new(
            r"\b(count|c|dc|distinct_count|sum|avg|mean|min|max|median|range|stdevp?|varp?|perc\d+|p\d+|first|last|earliest|latest|mode)\b(\([^()]*\))?",
        )?;
        let mut out: Vec<Mesure> = Vec::new();
        let mut i = 0;
        while i < mots.len() {
            let m = &mots[i];
            if m.eq_ignore_ascii_case("as") && i + 1 < mots.len() && !out.is_empty() {
                let d = out.last_mut().unwrap();
                d.nom = nu(&mots[i + 1]);
                i += 2;
                continue;
            }
            i += 1;
            if !m.to_lowercase().starts_with("eval(") || !m.ends_with(')') {
                let a = Agregat::lire(m)?;
                out.push(Mesure {
                    nom: a.nom.clone(),
                    aggs: vec![a],
                    calcul: None,
                });
                continue;
            }
            // Chaque appel d'agregat devient un champ de l'expression.
            let corps = &m[5..m.len() - 1];
            let mut aggs = Vec::new();
            let e = re.replace_all(corps, |c: &regex::Captures| match Agregat::lire(&c[0]) {
                Ok(a) => {
                    aggs.push(a);
                    format!("'{}'", &c[0])
                }
                Err(_) => c[0].to_string(),
            });
            out.push(Mesure {
                nom: m.clone(),
                calcul: Some(expr::analyser(&e)?),
                aggs,
            });
        }
        Ok(out)
    }

    /// Valeur d'une case ; `None` pour une case sans evenement.
    fn valeur(&self, a: Option<&[Accu]>, pas: f64) -> Val {
        let Some(a) = a.filter(|a| a.iter().any(|x| !x.vide())) else {
            return if self.calcul.is_none() && self.aggs[0].f.compte() {
                Val::nb(0.0)
            } else {
                Val::Nul
            };
        };
        if let Some(e) = &self.calcul {
            let l: Ligne = self
                .aggs
                .iter()
                .zip(a)
                .map(|(g, x)| (g.nom.clone(), x.resultat()))
                .collect();
            return e.calc(&l);
        }
        match (self.aggs[0].f, a[0].resultat()) {
            (F::Par(_), Val::Num(n)) => Val::Txt(fixe(n.v / pas, 6)),
            (_, v) => v,
        }
    }
}

/// Condition `where max in top5` ou `where sum > 10` sur les series.
struct Choix {
    f: String,
    garder: Garde,
}

enum Garde {
    Haut(usize),
    Bas(usize),
    Si(String, f64),
}

fn limite(s: &str) -> Result<Garde> {
    let nombre = |s: &str| {
        s.parse()
            .map_err(|_| anyhow::anyhow!("The value for option limit ({s}) is invalid."))
    };
    Ok(match (s.strip_prefix("top"), s.strip_prefix("bottom")) {
        (_, Some(n)) => Garde::Bas(nombre(n)?),
        (Some(n), _) => Garde::Haut(nombre(n)?),
        _ => Garde::Haut(nombre(s)?),
    })
}

struct Demande {
    /// Aucun agregat demande : `count`.
    par_defaut: bool,
    mesures: Vec<Mesure>,
    by: Option<String>,
    choix: Choix,
    useother: bool,
    usenull: bool,
    otherstr: String,
    nullstr: String,
    sep: String,
    format: Option<String>,
}

impl Demande {
    fn nom(&self, mesure: &str, serie: &str) -> String {
        match &self.format {
            Some(f) => f.replace("$AGG$", mesure).replace("$VAL$", serie),
            None => format!("{mesure}{}{serie}", self.sep),
        }
    }

    fn plan(&self, x: Axe, etendue: Option<String>) -> Plan {
        Plan {
            cle: Cle::Case {
                x,
                serie: Serie {
                    champ: self.by.clone(),
                    sans_valeur: self.usenull.then(|| self.nullstr.clone()),
                },
            },
            aggs: self.mesures.iter().flat_map(|m| m.aggs.clone()).collect(),
            etendue,
            colonnes: false,
        }
    }

    /// Construit le tableau a partir des cases [abscisse, serie].
    fn tableau(&self, mut cases: Groupes, pas: f64) -> (Vec<String>, HashMap<String, Ligne>) {
        let xs: HashSet<String> = cases.keys().map(|k| k[0].clone()).collect();
        cases.retain(|k, _| k[1] != SANS_SERIE);
        // Place des accumulateurs de chaque mesure dans une case.
        let mut fin = 0;
        let places: Vec<_> = self
            .mesures
            .iter()
            .map(|m| {
                fin += m.aggs.len();
                fin - m.aggs.len()..fin
            })
            .collect();
        let null = |s: &String| self.usenull && *s == self.nullstr;
        let mut series: Vec<String> = cases
            .keys()
            .map(|k| k[1].clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        trier_series(&mut series);
        if self.by.is_some() {
            // Score d'une serie : cumul de ses cases pour la premiere mesure.
            let mut scores: HashMap<&String, Vec<f64>> = HashMap::new();
            for (k, c) in &cases {
                if let Some(v) = self.mesures[0]
                    .valeur(Some(&c[places[0].clone()]), pas)
                    .f64()
                {
                    scores.entry(&k[1]).or_default().push(v);
                }
            }
            let score = |s: &String| {
                let l = scores.get(s).cloned().unwrap_or_default();
                match self.choix.f.as_str() {
                    "max" => l.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                    "min" => l.iter().copied().fold(f64::INFINITY, f64::min),
                    "avg" | "mean" => l.iter().sum::<f64>() / l.len().max(1) as f64,
                    _ => l.iter().sum(),
                }
            };
            let mut rang: Vec<String> = series.iter().filter(|s| !null(s)).cloned().collect();
            let total = rang.len();
            match &self.choix.garder {
                Garde::Haut(0) | Garde::Bas(0) => {}
                Garde::Haut(n) => {
                    rang.sort_by(|a, b| score(b).total_cmp(&score(a)));
                    rang.truncate(*n);
                }
                Garde::Bas(n) => {
                    rang.sort_by(|a, b| score(a).total_cmp(&score(b)));
                    rang.truncate(*n);
                }
                Garde::Si(o, v) => rang.retain(|s| match o.as_str() {
                    ">" => score(s) > *v,
                    ">=" => score(s) >= *v,
                    "<" => score(s) < *v,
                    "<=" => score(s) <= *v,
                    "!=" => score(s) != *v,
                    _ => score(s) == *v,
                }),
            }
            let a_null = series.iter().any(null);
            if rang.len() < total {
                let gardees: HashSet<String> = rang.iter().cloned().collect();
                let mut autres: Vec<_> = cases
                    .extract_if(|k, _| !gardees.contains(&k[1]) && !null(&k[1]))
                    .filter(|_| self.useother)
                    .collect();
                autres.sort_by(|a, b| a.0.cmp(&b.0));
                for (mut k, accus) in autres {
                    k[1] = self.otherstr.clone();
                    verser(&mut cases, k, accus);
                }
            }
            let autres = rang.len() < total && self.useother;
            trier_series(&mut rang);
            if autres {
                rang.push(self.otherstr.clone());
            }
            if a_null {
                rang.push(self.nullstr.clone());
            }
            series = rang;
        }

        let mut cols = Vec::new();
        for m in &self.mesures {
            for s in &series {
                cols.push(match (&self.by, self.mesures.len()) {
                    (None, _) => m.nom.clone(),
                    (_, 1) => s.clone(),
                    _ => self.nom(&m.nom, s),
                });
            }
        }
        // Deux mesures du meme nom n'ont qu'une colonne.
        let mut uniques = Vec::new();
        for c in &cols {
            if !uniques.contains(c) {
                uniques.push(c.clone());
            }
        }
        let mut out = HashMap::new();
        for x in xs {
            let mut l = Ligne::new();
            let mut i = 0;
            for (place, m) in places.iter().zip(&self.mesures) {
                for s in &series {
                    let c = cases.get(&[x.clone(), s.clone()][..]);
                    let c = c.map(|c| &c[place.clone()]);
                    l.insert(cols[i].clone(), m.valeur(c, pas));
                    i += 1;
                }
            }
            out.insert(x, l);
        }
        let mut cols = uniques;
        if self.by.is_some() {
            // Une serie sans aucune valeur n'a pas de colonne, ni une abscisse
            // sans aucune valeur de ligne.
            cols.retain(|c| out.values().any(|l: &Ligne| !l[c].est_nul()));
            for l in out.values_mut() {
                l.retain(|_, v| !v.est_nul());
            }
            out.retain(|_, l| !l.is_empty());
            if self.mesures.len() > 1 {
                cols.sort();
            }
        }
        (cols, out)
    }

    fn vide(&self, cols: &[String], pas: f64) -> Ligne {
        // Une case sans evenement vaut 0 pour un comptage.
        cols.iter()
            .map(|c| {
                let m = self.mesures.iter().find(|m| m.nom == *c).or_else(|| {
                    match self.mesures.len() {
                        1 => self.mesures.first(),
                        _ => self.mesures.iter().find(|m| c.contains(&m.nom)),
                    }
                });
                (c.clone(), m.map_or(Val::Nul, |m| m.valeur(None, pas)))
            })
            .collect()
    }
}

/// Analyse commune a `chart` et `timechart` : (demande, over, by restants).
fn demande(args: &str) -> Result<(Demande, Vec<String>, Options)> {
    let o = Options::lire(args, OPTIONS);
    let m = &o.reste;
    let pos = |mot: &str| m.iter().position(|x| x.eq_ignore_ascii_case(mot));
    let fin_ou = pos("where").unwrap_or(m.len());
    let (over, by) = (
        pos("over").filter(|i| *i < fin_ou),
        pos("by").filter(|i| *i < fin_ou),
    );
    let fin = over
        .unwrap_or(m.len())
        .min(by.unwrap_or(m.len()))
        .min(fin_ou);
    let mut mesures = Mesure::liste(&m[..fin])?;
    let par_defaut = mesures.is_empty();
    if par_defaut {
        mesures = Mesure::liste(&["count".to_string()])?;
    }
    let mut axes = Vec::new();
    if let Some(i) = over {
        axes.extend(
            m[i + 1..by.filter(|b| *b > i).unwrap_or(fin_ou)]
                .iter()
                .map(|s| nu(s)),
        );
    }
    if let Some(i) = by {
        axes.extend(m[i + 1..fin_ou].iter().map(|s| nu(s)));
    }
    let mut choix = Choix {
        f: "sum".into(),
        garder: limite(&o.ou("limit", "10"))?,
    };
    if let Some(f) = o.texte("agg") {
        choix.f = f.to_string();
    }
    if fin_ou < m.len() {
        let c = m[fin_ou + 1..].join(" ");
        let re =
            regex::Regex::new(r"^(\w+)\s*(?:\([^)]*\))?\s*(in|notin|>=|<=|!=|=|>|<)\s*(\S+)$")?;
        let Some(c) = re.captures(&c) else {
            bail!("Invalid where clause: {c}")
        };
        choix.f = c[1].to_string();
        choix.garder = if &c[2] == "in" {
            limite(&c[3])?
        } else {
            Garde::Si(c[2].into(), c[3].parse()?)
        };
    }
    Ok((
        Demande {
            par_defaut,
            mesures,
            by: None,
            choix,
            useother: o.bool("useother", true),
            usenull: o.bool("usenull", true),
            otherstr: o.ou("otherstr", "OTHER"),
            nullstr: o.ou("nullstr", "NULL"),
            sep: o.ou("sep", ": "),
            format: o.texte("format").map(String::from),
        },
        axes,
        o,
    ))
}

/// `chart`.
pub(super) fn chart<'a>(
    args: &str,
    connu: &Connu,
    bornes: (Option<f64>, Option<f64>),
) -> Result<Prepare<'a>> {
    let (mut d, axes, o) = demande(args)?;
    d.by = axes.get(1).cloned();
    if d.par_defaut {
        bail!("You must specify data field(s) to chart.");
    }
    let x = axes.first().cloned();
    let mut decoupe = None;
    if let Some(x) = &x {
        if o.texte("span").is_some() || o.texte("bins").is_some() {
            decoupe = match intervalle(x, &o, true, connu, bornes)? {
                Some(i) => i,
                None => return Ok(Prepare::Etendue(x.clone())),
            };
        }
    }
    let plan = match (&x, &decoupe) {
        (None, _) => d.plan(Axe::Aucun, None),
        (Some(x), None) => d.plan(Axe::Champ(x.clone()), None),
        (Some(x), Some(i)) => d.plan(Axe::Decoupe(x.clone(), i.clone()), Some(x.clone())),
    };
    Ok(Prepare::pret(plan, move |r: Reduit| {
        // Un decoupage demande laisse voir les intervalles vides.
        let (mut plages, mut largeur) = (Vec::new(), None);
        if let (Some(i), Some(etendue), true) = (&decoupe, r.etendue, o.bool("cont", true)) {
            plages = i.toutes(etendue);
            if let (Intervalle::Temps(p), Some("_time")) = (i, x.as_deref()) {
                largeur = Some(p.secondes());
            }
        }
        let (cols, cases) = d.tableau(r.groupes, 1.0);
        let mut out: Vec<(String, Ligne)> = cases.into_iter().collect();
        let presentes: HashSet<String> = out.iter().map(|l| l.0.clone()).collect();
        for p in plages {
            if !presentes.contains(&p) {
                out.push((p, d.vide(&cols, 1.0)));
            }
        }
        out.sort_by(|a, b| comparer_axe(&a.0, &b.0).then_with(|| a.0.cmp(&b.0)));
        let lignes = out
            .into_iter()
            .map(|(v, mut l)| {
                if let Some(x) = &x {
                    l.insert(x.clone(), Val::Txt(v));
                }
                l.extend(largeur.map(|p| ("_span".to_string(), Val::nb(p))));
                l
            })
            .collect();
        let entete = x.into_iter().chain(cols).collect();
        Ok(Tab::de(entete, lignes))
    }))
}

impl Moteur<'_> {
    pub(super) fn timechart<'a>(&self, args: &str, connu: &Connu) -> Result<Prepare<'a>> {
        let (mut d, axes, o) = demande(args)?;
        if let Some(c) = axes.get(1) {
            bail!("The argument '{c}' is invalid.");
        }
        d.by = axes.into_iter().next();
        // Une borne absente est celle des donnees.
        let bornes = match o.bool("fixedrange", true) {
            true => (self.periode.earliest, self.periode.latest),
            false => (None, None),
        };
        let etendre = move |e: (f64, f64)| {
            let (debut, fin) = bornes;
            (debut.unwrap_or(e.0), fin.unwrap_or(e.1 + 0.001))
        };
        // Le `span` d'un champ de decoupage ne vaut pas pour le temps.
        let apres_by = args
            .to_lowercase()
            .split_once(" by ")
            .is_some_and(|(avant, apres)| apres.contains("span=") && !avant.contains("span="));
        let pas = match o.texte("span").filter(|_| !apres_by) {
            Some(s) => Pas::lire(s)
                .ok_or_else(|| anyhow::anyhow!("The value for option span ({s}) is invalid."))?
                .aligne(self.periode.earliest),
            None => {
                let (debut, fin) = match (bornes, connu.etendue) {
                    ((Some(e), Some(l)), _) => (e, l),
                    (_, None) => return Ok(Prepare::Etendue("_time".into())),
                    (_, Some(e)) => e.map_or((0.0, 0.0), etendre),
                };
                Pas::automatique(fin - debut, o.nombre("bins", 100)?, minimum(&o))
            }
        };
        let plan = d.plan(Axe::Temps(pas), Some("_time".into()));
        Ok(Prepare::pret(plan, move |r: Reduit| {
            let Some((premier, dernier)) = r.etendue else {
                return Ok(Tab::default());
            };
            let (debut, fin) = etendre((premier, dernier));
            let secondes = pas.secondes();
            let (cols, mut cases) = d.tableau(r.groupes, secondes);
            let cont = o.bool("cont", true);
            let mut out = Vec::new();
            if cont {
                // Des evenements hors de la periode (`eval _time=...`) l'etendent.
                let mut t = pas.plancher(debut.min(premier));
                while t < fin || t <= dernier {
                    if out.len() >= 50_000 {
                        bail!("The specified span would result in too many (>50000) rows.");
                    }
                    let mut l = cases
                        .remove(&court(t))
                        .unwrap_or_else(|| d.vide(&cols, secondes));
                    l.insert("_time".into(), Val::nb(t));
                    let suivant = pas.suivant(t);
                    if suivant > debut && t < fin {
                        l.insert("_span".into(), Val::nb(suivant - t));
                    }
                    if secondes >= 86400.0 {
                        l.insert("_spandays".into(), Val::nb((secondes / 86400.0).round()));
                    }
                    out.push(l);
                    t = pas.suivant(t);
                }
            } else {
                for (t, mut l) in cases {
                    l.insert("_time".into(), Val::txt(t));
                    out.push(l);
                }
                out.sort_by(|a, b| a["_time"].f64().partial_cmp(&b["_time"].f64()).unwrap());
            }
            let mut entete = vec!["_time".to_string()];
            entete.extend(cols);
            Ok(Tab::de(entete, out))
        }))
    }
}

/// Decoupage que demandent `span` ou `bins` ; `None` s'il faut d'abord
/// connaitre l'etendue du champ, `Some(None)` s'il n'y a rien a decouper.
pub(super) fn intervalle(
    champ: &str,
    o: &Options,
    strict: bool,
    connu: &Connu,
    (debut, fin): (Option<f64>, Option<f64>),
) -> Result<Option<Option<Intervalle>>> {
    if let Some(s) = o.texte("span") {
        return Intervalle::lire(s, champ == "_time").map(|i| {
            Some(Some(match i {
                Intervalle::Temps(p) if champ == "_time" => Intervalle::Temps(p.aligne(debut)),
                i => i,
            }))
        });
    }
    let Some(etendue) = connu.etendue else {
        return Ok(None);
    };
    let Some((mut min, mut max)) = etendue else {
        return Ok(Some(None));
    };
    if champ == "_time" {
        // Comme `timechart` : la periode de la recherche, si elle en a une.
        (min, max) = (debut.unwrap_or(min), fin.unwrap_or(max));
    }
    // `start` et `end` ne font qu'elargir l'etendue.
    for n in ["start", "end"] {
        if let Some(v) = o.texte(n).and_then(|v| v.parse::<f64>().ok()) {
            (min, max) = (min.min(v), max.max(v));
        }
    }
    Ok(Some(Some(if champ == "_time" {
        Intervalle::Temps(Pas::automatique(
            max - min,
            o.nombre("bins", 100)?,
            minimum(o),
        ))
    } else {
        Intervalle::automatique(max - min, o.nombre("bins", 10)?, strict)
    })))
}

pub fn bin(args: &str, mut tab: Tab, bornes: (Option<f64>, Option<f64>)) -> Result<Tab> {
    let o = Options::lire(args, OPTIONS);
    let Some(champ) = o.reste.first().map(|s| nu(s)) else {
        bail!("The field to discretize is missing.");
    };
    let sortie = match o.reste.get(1) {
        Some(a) if a.eq_ignore_ascii_case("as") && o.reste.len() > 2 => nu(&o.reste[2]),
        _ => champ.clone(),
    };
    let connu = Connu {
        etendue: Some(
            Plan::releve(Some(champ.clone()))
                .reduire(&tab.lignes)
                .etendue,
        ),
        colonnes: None,
    };
    if let Some(Some(i)) = intervalle(&champ, &o, false, &connu, bornes)? {
        for l in &mut tab.lignes {
            if let Some(v) = l.get(&champ).map(|v| i.placer(v)) {
                l.insert(sortie.clone(), v);
            }
        }
    }
    Ok(tab)
}

pub fn makecontinuous(args: &str, tab: Tab, debut: Option<f64>) -> Result<Tab> {
    let o = Options::lire(args, OPTIONS);
    let champ = o.reste.first().map_or("_time".to_string(), |s| nu(s));
    let mut presents: BTreeMap<String, Vec<Ligne>> = BTreeMap::new();
    let valeurs: Vec<f64> = tab
        .lignes
        .iter()
        .filter_map(|l| l.get(&champ)?.f64())
        .collect();
    let (Some(min), Some(max)) = (
        valeurs.iter().copied().reduce(f64::min),
        valeurs.iter().copied().reduce(f64::max),
    ) else {
        return Ok(tab);
    };
    let pas = match o.texte("span") {
        Some(s) => Pas::lire(s)
            .ok_or_else(|| anyhow::anyhow!("The value for option span ({s}) is invalid."))?
            .aligne(debut),
        None => Pas::automatique(max - min, o.nombre("bins", 100)?, minimum(&o)),
    };
    for l in tab.lignes {
        if let Some(v) = l.get(&champ).and_then(Val::f64) {
            presents.entry(court(pas.plancher(v))).or_default().push(l);
        }
    }
    let (mut t, mut out) = (pas.plancher(min), Vec::new());
    while t <= max && out.len() < 50_000 {
        for mut l in presents
            .remove(&court(t))
            .unwrap_or_else(|| vec![Ligne::new()])
        {
            l.insert(champ.clone(), Val::nb(t));
            if champ == "_time" {
                l.insert("_span".into(), Val::nb(pas.secondes()));
            }
            out.push(l);
        }
        t = pas.suivant(t);
    }
    Ok(Tab {
        lignes: out,
        ..tab_vide(tab.cols)
    })
}

fn tab_vide(cols: Vec<String>) -> Tab {
    Tab::de(cols, Vec::new())
}

/// `timewrap 1d` : superpose les periodes successives d'un `timechart`.
pub fn timewrap(args: &str, tab: Tab) -> Result<Tab> {
    let m = mots(args);
    let Some(pas) = m.first().and_then(|s| Pas::lire(s)) else {
        bail!("The timewrap span is invalid.");
    };
    let unite = match pas.unite {
        Unite::Fixe(1.0) => "second",
        Unite::Fixe(60.0) => "minute",
        Unite::Fixe(3600.0) => "hour",
        Unite::Fixe(_) | Unite::Jour => "day",
        Unite::Semaine => "week",
        Unite::Mois(1) => "month",
        Unite::Mois(3) => "quarter",
        Unite::Mois(_) => "year",
    };
    let largeur = pas.secondes();
    let temps: Vec<f64> = tab
        .lignes
        .iter()
        .filter_map(|l| l.get("_time")?.f64())
        .collect();
    let (Some(&premier), Some(&dernier)) = (temps.first(), temps.last()) else {
        return Ok(tab);
    };
    let ecart = if temps.len() > 1 {
        temps[1] - temps[0]
    } else {
        largeur
    };
    let fin = dernier + ecart;
    let periodes = ((fin - premier) / largeur).ceil() as usize;
    let mesures: Vec<String> = tab
        .cols
        .iter()
        .filter(|c| !c.starts_with('_'))
        .cloned()
        .collect();
    let nom = |c: &str, k: usize| {
        let n = pas.n as usize;
        let s = if k == 0 {
            if n == 1 {
                format!("latest_{unite}")
            } else {
                format!("latest_{n}{unite}s")
            }
        } else {
            let n = n * k;
            format!("{n}{unite}{}_before", if n > 1 { "s" } else { "" })
        };
        if mesures.len() == 1 {
            s
        } else {
            format!("{c}_{s}")
        }
    };
    let mut out: BTreeMap<i64, Ligne> = BTreeMap::new();
    for l in &tab.lignes {
        let Some(t) = l.get("_time").and_then(Val::f64) else {
            continue;
        };
        let k = ((fin - t - 1e-6) / largeur).floor().max(0.0) as usize;
        let place = t + k as f64 * largeur;
        let r = out.entry(place as i64).or_default();
        r.insert("_time".into(), Val::nb(place));
        r.extend(l.get("_span").map(|s| ("_span".to_string(), s.clone())));
        for c in &mesures {
            r.insert(nom(c, k), l.get(c).cloned().unwrap_or(Val::Nul));
        }
    }
    let mut cols = vec!["_time".to_string()];
    for c in &mesures {
        cols.extend((0..periodes).rev().map(|k| nom(c, k)));
    }
    Ok(Tab::de(cols, out.into_values().collect()))
}

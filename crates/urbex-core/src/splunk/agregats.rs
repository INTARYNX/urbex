//! Fonctions d'agregation de `stats` et des commandes voisines.

use super::expr::{self, E};
use super::valeur::{arrondir, comparer, fixe, Ligne, Nb, Val};
use super::{mots, nu};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum F {
    Count,
    Dc,
    Sum,
    Avg,
    Min,
    Max,
    Range,
    Stdev,
    Stdevp,
    Var,
    Varp,
    Sumsq,
    Mode,
    Median,
    Perc(f64),
    ExactPerc(f64),
    Values,
    List,
    First,
    Last,
    Earliest,
    Latest,
    EarliestTime,
    LatestTime,
    Rate,
    /// `per_second` et ses variantes : somme par unite de temps.
    Par(f64),
    Sparkline,
}

impl F {
    fn lire(nom: &str) -> Option<F> {
        let n = nom.to_lowercase();
        Some(match n.as_str() {
            "count" | "c" => F::Count,
            "dc" | "distinct_count" | "estdc" => F::Dc,
            "sum" => F::Sum,
            "avg" | "mean" => F::Avg,
            "min" => F::Min,
            "max" => F::Max,
            "range" => F::Range,
            "stdev" => F::Stdev,
            "stdevp" => F::Stdevp,
            "var" => F::Var,
            "varp" => F::Varp,
            "sumsq" => F::Sumsq,
            "mode" => F::Mode,
            "median" => F::Median,
            "values" => F::Values,
            "list" => F::List,
            "first" => F::First,
            "last" => F::Last,
            "earliest" => F::Earliest,
            "latest" => F::Latest,
            "earliest_time" => F::EarliestTime,
            "latest_time" => F::LatestTime,
            "rate" => F::Rate,
            "per_second" => F::Par(1.0),
            "per_minute" => F::Par(60.0),
            "per_hour" => F::Par(3600.0),
            "per_day" => F::Par(86400.0),
            "sparkline" => F::Sparkline,
            _ => {
                let (exact, p) = if let Some(p) = n.strip_prefix("exactperc") {
                    (true, p)
                } else {
                    (
                        false,
                        n.strip_prefix("upperperc")
                            .or(n.strip_prefix("perc"))
                            .or(n.strip_prefix('p'))?,
                    )
                };
                let p: f64 = p.parse().ok().filter(|p| (0.0..100.0).contains(p))?;
                if exact {
                    F::ExactPerc(p)
                } else {
                    F::Perc(p)
                }
            }
        })
    }

    /// Vaut 0, et non rien, quand aucun evenement ne correspond.
    pub fn compte(&self) -> bool {
        matches!(self, F::Count | F::Dc)
    }

    fn garde_valeurs(&self) -> bool {
        matches!(
            self,
            F::Dc | F::Mode | F::Median | F::Perc(_) | F::ExactPerc(_) | F::Values | F::List
        )
    }
}

#[derive(Debug, Clone)]
pub enum Arg {
    Rien,
    Champ(String),
    Eval(E),
}

#[derive(Debug, Clone)]
pub struct Agregat {
    pub f: F,
    pub arg: Arg,
    pub nom: String,
    /// Aucun `as` : le nom est celui de l'expression.
    pub par_defaut: bool,
}

impl Agregat {
    /// Lit `avg(x)`, `count`, `count(eval(a=1))`.
    pub fn lire(mot: &str) -> Result<Agregat> {
        let invalide = || anyhow::anyhow!("The argument '{mot}' is invalid.");
        let (nom, arg) = match mot.find('(') {
            Some(i) if mot.ends_with(')') => (&mot[..i], mot[i + 1..mot.len() - 1].trim()),
            Some(_) => return Err(invalide()),
            None => (mot, ""),
        };
        let f = match F::lire(nom) {
            Some(f) => f,
            None if nom.contains("perc") && !arg.is_empty() => {
                bail!("Percentile must be a floating point number that is >= 0 and < 100.")
            }
            None => return Err(invalide()),
        };
        let arg = if arg.is_empty() || f == F::Sparkline {
            if !matches!(f, F::Count | F::Sparkline) {
                return Err(invalide());
            }
            Arg::Rien
        } else if arg.to_lowercase().starts_with("eval(") && arg.ends_with(')') {
            Arg::Eval(expr::analyser(&arg[5..arg.len() - 1])?)
        } else {
            Arg::Champ(nu(arg.trim_matches('\'')))
        };
        Ok(Agregat {
            f,
            arg,
            nom: mot.to_string(),
            par_defaut: true,
        })
    }

    /// Lit une suite d'agregats et de leurs `as`.
    pub fn liste(mots: &[String]) -> Result<Vec<Agregat>> {
        let mut out: Vec<Agregat> = Vec::new();
        let mut i = 0;
        while i < mots.len() {
            if mots[i].eq_ignore_ascii_case("as") && i + 1 < mots.len() && !out.is_empty() {
                let a = out.last_mut().unwrap();
                a.nom = nu(&mots[i + 1]);
                a.par_defaut = false;
                i += 2;
                continue;
            }
            out.push(Agregat::lire(&mots[i])?);
            i += 1;
        }
        Ok(out)
    }

    /// Remplace un agregat a joker par un agregat par champ existant.
    pub fn developper(liste: Vec<Agregat>, champs: &[String]) -> Vec<Agregat> {
        let mut out = Vec::new();
        for a in liste {
            match &a.arg {
                Arg::Champ(motif) if motif.contains('*') => {
                    for c in champs.iter().filter(|c| !c.starts_with('_')) {
                        let Some(caps) = super::valeur::captures_joker(motif, c) else {
                            continue;
                        };
                        let mut nom = a.nom.clone();
                        if a.par_defaut {
                            nom = nom.replace(motif.as_str(), c);
                        } else {
                            for x in caps {
                                nom = nom.replacen('*', &x, 1);
                            }
                        }
                        out.push(Agregat {
                            arg: Arg::Champ(c.clone()),
                            nom,
                            ..a.clone()
                        });
                    }
                }
                _ => out.push(a),
            }
        }
        out
    }

    pub fn accu(&self) -> Accu {
        Accu {
            f: Some(self.f),
            ..Default::default()
        }
    }

    /// Ajoute une ligne a un accumulateur.
    pub fn pousser(&self, a: &mut Accu, l: &Ligne) {
        let t = || l.get("_time").and_then(Val::f64).unwrap_or(0.0);
        match &self.arg {
            Arg::Rien => {
                a.n += 1;
                if self.f == F::Sparkline {
                    a.temps.push(t());
                }
            }
            Arg::Champ(c) => {
                if let Some(v) = l.get(c) {
                    a.pousser(v, t());
                }
            }
            Arg::Eval(e) => match e.calc(l) {
                Val::Bool(true) => a.n += 1,
                Val::Bool(false) => {}
                v => a.pousser(&v, t()),
            },
        }
    }
}

/// Etat d'une agregation en cours.
#[derive(Debug, Clone, Default)]
pub struct Accu {
    f: Option<F>,
    n: u64,
    nombres: u64,
    somme: f64,
    carres: f64,
    /// Moyenne et ecarts cumules (methode de Welford).
    moy: f64,
    ecarts: f64,
    dec: i32,
    /// Un nombre exact non entier a ete vu : pas d'arrondi a l'affichage.
    exact: bool,
    min: Option<Nb>,
    max: Option<Nb>,
    min_t: Option<String>,
    max_t: Option<String>,
    valeurs: Vec<String>,
    premier: Option<String>,
    dernier: Option<String>,
    tot: Option<(f64, String)>,
    tard: Option<(f64, String)>,
    temps: Vec<f64>,
}

impl Accu {
    fn pousser(&mut self, v: &Val, t: f64) {
        match v {
            Val::Nul => {}
            Val::Mv(l) => l.iter().for_each(|s| self.un(s, Nb::lire(s), t)),
            Val::Num(n) => self.un(&n.texte(), Some(n.clone()), t),
            v => {
                let s = v.texte();
                self.un(&s, Nb::lire(&s), t);
            }
        }
    }

    fn un(&mut self, s: &str, nb: Option<Nb>, t: f64) {
        self.n += 1;
        if self.f.is_some_and(|f| f.garde_valeurs()) {
            self.valeurs.push(s.to_string());
        }
        if self.premier.is_none() {
            self.premier = Some(s.to_string());
        }
        if self.f == Some(F::Last) {
            self.dernier = Some(s.to_string());
        }
        if self.tot.as_ref().is_none_or(|x| t < x.0) {
            self.tot = Some((t, s.to_string()));
        }
        if self.tard.as_ref().is_none_or(|x| t > x.0) {
            self.tard = Some((t, s.to_string()));
        }
        let Some(nb) = nb else {
            if self.min_t.as_deref().is_none_or(|m| s < m) {
                self.min_t = Some(s.to_string());
            }
            if self.max_t.as_deref().is_none_or(|m| s > m) {
                self.max_t = Some(s.to_string());
            }
            return;
        };
        self.nombres += 1;
        self.somme += nb.v;
        self.carres += nb.v * nb.v;
        let d = nb.v - self.moy;
        self.moy += d / self.nombres as f64;
        self.ecarts += d * (nb.v - self.moy);
        match nb.dec {
            Some(d) => self.dec = self.dec.max(d),
            None => self.exact |= nb.v.fract() != 0.0,
        }
        if self.min.as_ref().is_none_or(|m| nb.v < m.v) {
            self.min = Some(nb.clone());
        }
        if self.max.as_ref().is_none_or(|m| nb.v > m.v) {
            self.max = Some(nb);
        }
    }

    pub fn vide(&self) -> bool {
        self.n == 0
    }

    fn avec_dec(&self, v: f64) -> Val {
        Val::Num(if self.exact || self.dec == 0 {
            Nb::exact(v)
        } else {
            Nb::avec(v, self.dec)
        })
    }

    pub fn resultat(&self) -> Val {
        let texte = |v: &Option<String>| v.as_ref().map_or(Val::Nul, Val::txt);
        let n = self.nombres as f64;
        let nombres = |v: f64| {
            if self.nombres == 0 {
                Val::Nul
            } else {
                Val::nb(v)
            }
        };
        let variance = |d: f64| if d > 0.0 { self.ecarts / d } else { 0.0 };
        let tries = || {
            let mut l: Vec<f64> = self
                .valeurs
                .iter()
                .filter_map(|s| Nb::lire(s))
                .map(|n| n.v)
                .collect();
            l.sort_by(f64::total_cmp);
            l
        };
        let interpole = |p: f64| {
            let l = tries();
            let r = p / 100.0 * (l.len().max(1) - 1) as f64;
            let (i, f) = (r.floor() as usize, r.fract());
            Some(l.get(i)? + f * (l.get(i + 1).unwrap_or(l.get(i)?) - l.get(i)?))
        };
        match self.f.unwrap_or(F::Count) {
            F::Count => Val::nb(self.n as f64),
            F::Dc => {
                let mut l: Vec<&String> = self.valeurs.iter().collect();
                l.sort_unstable();
                l.dedup();
                Val::nb(l.len() as f64)
            }
            F::Sum | F::Par(_) if self.nombres == 0 => Val::Nul,
            F::Sum => self.avec_dec(self.somme),
            // Divise par la largeur du seau dans `timechart`.
            F::Par(u) => Val::nb(self.somme * u),
            F::Avg => nombres(self.somme / n),
            // Les bornes prennent les decimales du groupe : 10 et 2.5 ont
            // pour maximum 10.0.
            F::Min => match &self.min {
                Some(m) if self.dec > m.dec.unwrap_or(0) => self.avec_dec(m.v),
                Some(m) => Val::Num(m.clone()),
                None => texte(&self.min_t),
            },
            F::Max => match &self.max {
                Some(m) if self.dec > m.dec.unwrap_or(0) => self.avec_dec(m.v),
                Some(m) => Val::Num(m.clone()),
                None => texte(&self.max_t),
            },
            F::Range => match (&self.min, &self.max) {
                (Some(a), Some(b)) => self.avec_dec(b.v - a.v),
                _ => Val::Nul,
            },
            F::Stdev => nombres(variance(n - 1.0).sqrt()),
            F::Stdevp => nombres(variance(n).sqrt()),
            F::Var => nombres(variance(n - 1.0)),
            F::Varp => nombres(variance(n)),
            F::Sumsq => nombres(self.carres),
            F::Mode => {
                let mut m: BTreeMap<&str, usize> = BTreeMap::new();
                self.valeurs
                    .iter()
                    .for_each(|v| *m.entry(v).or_default() += 1);
                let max = m.values().max().copied().unwrap_or(0);
                m.iter()
                    .find(|(_, n)| **n == max)
                    .map_or(Val::Nul, |(v, _)| Val::txt(*v))
            }
            F::Median => interpole(50.0).map_or(Val::Nul, |v| {
                if self.exact {
                    Val::nb(v)
                } else {
                    Val::Num(Nb::avec(arrondir(v, self.dec), self.dec))
                }
            }),
            F::Perc(p) => interpole(p).map_or(Val::Nul, |v| self.avec_dec(v)),
            F::ExactPerc(p) => {
                let l = tries();
                let i = (p / 100.0 * l.len() as f64).floor() as usize;
                l.get(i.min(l.len().max(1) - 1))
                    .map_or(Val::Nul, |v| Val::nb(*v))
            }
            F::Values => {
                let mut l = self.valeurs.clone();
                l.sort();
                l.dedup();
                Val::liste(l)
            }
            F::List => Val::liste(self.valeurs.iter().take(100).cloned().collect()),
            F::First => texte(&self.premier),
            F::Last => texte(&self.dernier),
            F::Earliest => self.tot.as_ref().map_or(Val::Nul, |x| Val::txt(&x.1)),
            F::Latest => self.tard.as_ref().map_or(Val::Nul, |x| Val::txt(&x.1)),
            F::EarliestTime => self
                .tot
                .as_ref()
                .map_or(Val::Nul, |x| Val::Txt(fixe(x.0, 6))),
            F::LatestTime => self
                .tard
                .as_ref()
                .map_or(Val::Nul, |x| Val::Txt(fixe(x.0, 6))),
            F::Rate => match (&self.tot, &self.tard) {
                (Some(a), Some(b)) if b.0 > a.0 => match (Nb::lire(&a.1), Nb::lire(&b.1)) {
                    (Some(x), Some(y)) => Val::nb((y.v - x.v) / (b.0 - a.0)),
                    _ => Val::Nul,
                },
                _ => Val::Nul,
            },
            F::Sparkline => Val::Nul,
        }
    }

    /// Instants vus, pour `sparkline`.
    pub fn instants(&self) -> &[f64] {
        &self.temps
    }
}

/// Combinaisons des valeurs de regroupement d'une ligne ; aucune si un des
/// champs manque.
pub fn cles(l: &Ligne, by: &[String]) -> Vec<Vec<String>> {
    let mut out = vec![Vec::new()];
    for c in by {
        let v = l.get(c).map(Val::valeurs).unwrap_or_default();
        out = out
            .into_iter()
            .flat_map(|k: Vec<String>| {
                v.iter().map(move |x| {
                    let mut k = k.clone();
                    k.push(x.clone());
                    k
                })
            })
            .collect();
    }
    out
}

/// `stats` : une ligne par groupe, groupes tries comme des textes.
pub fn stats(lignes: &[Ligne], aggs: &[Agregat], by: &[String]) -> Vec<(Vec<String>, Vec<Accu>)> {
    let neuf = || aggs.iter().map(Agregat::accu).collect::<Vec<_>>();
    let mut groupes: BTreeMap<Vec<String>, Vec<Accu>> = BTreeMap::new();
    if by.is_empty() {
        groupes.insert(Vec::new(), neuf());
    }
    for l in lignes {
        for k in cles(l, by) {
            let g = groupes.entry(k).or_insert_with(neuf);
            aggs.iter()
                .zip(g.iter_mut())
                .for_each(|(a, x)| a.pousser(x, l));
        }
    }
    groupes.into_iter().collect()
}

/// Compare deux cles de regroupement de `chart`.
pub fn trier_series(l: &mut [String]) {
    l.sort_by(|a, b| comparer(a, b));
}

/// Separe `<agregats> by <champs>`.
pub fn aggs_by(args: &str) -> (Vec<String>, Vec<String>) {
    let m = mots(args);
    match m.iter().position(|x| x.eq_ignore_ascii_case("by")) {
        Some(i) => (m[..i].to_vec(), m[i + 1..].iter().map(|s| nu(s)).collect()),
        None => (m, Vec::new()),
    }
}

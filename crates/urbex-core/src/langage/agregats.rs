//! Fonctions d'agregation de `stats` et des commandes voisines.

use super::expr::{self, E};
use super::geo::Grille;
use super::graphes::Intervalle;
use super::temps::Pas;
use super::valeur::{arrondir, comparer, court, fixe, Ligne, Nb, Val};
use super::{mots, nu};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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

    /// Calcule sur les valeurs distinctes et leur nombre.
    fn compte_les_valeurs(&self) -> bool {
        matches!(self, F::Dc | F::Mode | F::Values)
    }

    fn est_un_centile(&self) -> bool {
        matches!(self, F::Median | F::Perc(_) | F::ExactPerc(_))
    }

    /// Depend de la date de chaque valeur.
    fn est_date(&self) -> bool {
        matches!(
            self,
            F::Earliest | F::Latest | F::EarliestTime | F::LatestTime | F::Rate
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
            // Des apostrophes font partie du nom, comme chez Splunk.
            Arg::Champ(nu(arg))
        };
        Ok(Agregat {
            f,
            // Splunk nomme la colonne sans les guillemets ni les espaces du bord.
            nom: match &arg {
                Arg::Champ(c) => format!("{nom}({c})"),
                _ => mot.to_string(),
            },
            arg,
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

    /// Agregats de `stats` : `values` et `values()` y valent `values(*)`.
    pub fn liste_stats(mots: &[String]) -> Result<Vec<Agregat>> {
        let entiers = mots.iter().enumerate().map(|(i, m)| {
            let nom = m.strip_suffix("()").unwrap_or(m);
            let apres_as = i > 0 && mots[i - 1].eq_ignore_ascii_case("as");
            match F::lire(nom) {
                Some(F::Sparkline) => m.clone(),
                Some(F::Count) if nom == m => m.clone(),
                Some(_) if !apres_as => format!("{nom}(*)"),
                _ => m.clone(),
            }
        });
        let l = Agregat::liste(&entiers.collect::<Vec<_>>())?;
        for a in l.iter().filter(|a| !a.par_defaut) {
            let jokers = |t: &str| t.matches('*').count();
            let de = match &a.arg {
                Arg::Champ(de) => Some(de.as_str()),
                Arg::Rien if a.f == F::Count => Some(""),
                _ => None,
            };
            if let Some(de) = de {
                if jokers(de) != jokers(&a.nom) {
                    bail!("The number of wildcards between field specifier '{de}' and rename specifier '{}' do not match. Note: empty field specifiers implies all fields, e.g. sum() == sum(*).", a.nom);
                }
            }
        }
        Ok(l)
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
                            // `sum(x*) as *` devant `x` : sans nom, rien.
                            if nom.is_empty() {
                                continue;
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

    /// L'accumulateur d'un calcul fait ailleurs.
    pub fn resume(&self, r: Resume) -> Accu {
        Accu::resume(self.f, r)
    }

    /// Ajoute une ligne a un accumulateur.
    pub fn pousser(&self, a: &mut Accu, l: &Ligne) {
        self.pousser_fois(a, l, 1);
    }

    /// Ajoute a un accumulateur une ligne qui vaut pour `fois` lignes egales.
    pub fn pousser_fois(&self, a: &mut Accu, l: &Ligne, fois: u64) {
        let t = || l.get("_time").and_then(Val::f64).unwrap_or(0.0);
        match &self.arg {
            Arg::Rien => {
                a.n += fois;
                if self.f == F::Sparkline {
                    let t = t();
                    a.temps.extend((0..fois).map(|_| t));
                }
            }
            Arg::Champ(c) => {
                if let Some(v) = l.get(c) {
                    a.pousser(v, t(), fois);
                }
            }
            Arg::Eval(e) => match e.calc(l) {
                Val::Bool(true) => a.n += fois,
                Val::Bool(false) => {}
                v => a.pousser(&v, t(), fois),
            },
        }
    }
}

/// Somme compensee (Neumaier) : elle ne depend pas, a l'affichage, de l'ordre
/// ni du decoupage des additions.
#[derive(Debug, Clone, Copy, Default)]
struct Somme {
    total: f64,
    reste: f64,
}

impl Somme {
    fn ajouter(&mut self, v: f64) {
        let t = self.total + v;
        self.reste += if self.total.abs() >= v.abs() {
            (self.total - t) + v
        } else {
            (v - t) + self.total
        };
        self.total = t;
    }

    fn valeur(&self) -> f64 {
        self.total + self.reste
    }
}

/// Nombre de valeurs que garde `list`.
const MAX_LISTE: usize = 100;

/// Etat d'une agregation en cours.
#[derive(Debug, Clone, Default)]
pub struct Accu {
    f: Option<F>,
    n: u64,
    nombres: u64,
    somme: Somme,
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
    /// Valeurs de `list`, dans l'ordre.
    liste: Vec<String>,
    comptes: HashMap<String, u64>,
    /// Nombre de valeurs distinctes, compte ailleurs.
    distinctes: Option<u64>,
    centiles: Vec<f64>,
    premier: Option<String>,
    dernier: Option<String>,
    tot: Option<(f64, String)>,
    tard: Option<(f64, String)>,
    temps: Vec<f64>,
}

/// Agregat calcule ailleurs, par une base de donnees.
#[derive(Default)]
pub struct Resume {
    pub n: u64,
    pub nombres: u64,
    pub somme: f64,
    /// Ce que l'arrondi de `somme` a laisse.
    pub restes: [f64; 2],
    pub carres: f64,
    pub decimales: i32,
    pub min: Option<String>,
    pub max: Option<String>,
    pub distinctes: Option<u64>,
}

impl Accu {
    pub fn resume(f: F, r: Resume) -> Accu {
        let nb = |t: &Option<String>| t.as_deref().and_then(Nb::lire);
        let numerique = r.nombres > 0;
        let mut somme = Somme {
            total: r.somme,
            reste: 0.0,
        };
        r.restes.into_iter().for_each(|v| somme.ajouter(v));
        Accu {
            f: Some(f),
            n: r.n,
            nombres: r.nombres,
            somme,
            carres: r.carres,
            moy: if numerique {
                somme.valeur() / r.nombres as f64
            } else {
                0.0
            },
            // Une base ne calcule ni `var` ni `stdev`.
            ecarts: 0.0,
            dec: r.decimales,
            min: nb(&r.min),
            max: nb(&r.max),
            min_t: r.min.filter(|_| !numerique),
            max_t: r.max.filter(|_| !numerique),
            distinctes: r.distinctes,
            ..Default::default()
        }
    }

    fn pousser(&mut self, v: &Val, t: f64, fois: u64) {
        match v {
            Val::Nul => {}
            Val::Mv(l) => l.iter().for_each(|s| self.un(s, Nb::lire(s), t, fois)),
            Val::Num(n) => self.un(&n.texte(), Some(n.clone()), t, fois),
            v => {
                let s = v.texte();
                self.un(&s, Nb::lire(&s), t, fois);
            }
        }
    }

    fn un(&mut self, s: &str, nb: Option<Nb>, t: f64, fois: u64) {
        self.n += fois;
        let Some(f) = self.f else { return };
        match f {
            F::Count => return,
            F::List => {
                let place = MAX_LISTE.saturating_sub(self.liste.len());
                let copies = std::iter::repeat_n(s.to_string(), place.min(fois as usize));
                self.liste.extend(copies);
                return;
            }
            F::First => {
                if self.premier.is_none() {
                    self.premier = Some(s.to_string());
                }
                return;
            }
            F::Last => {
                self.dernier = Some(s.to_string());
                return;
            }
            f if f.compte_les_valeurs() => {
                match self.comptes.get_mut(s) {
                    Some(n) => *n += fois,
                    None => drop(self.comptes.insert(s.to_string(), fois)),
                }
                return;
            }
            f if f.est_date() => {
                if self.tot.as_ref().is_none_or(|x| t < x.0) {
                    self.tot = Some((t, s.to_string()));
                }
                if self.tard.as_ref().is_none_or(|x| t > x.0) {
                    self.tard = Some((t, s.to_string()));
                }
                // `rate` a aussi besoin du maximum.
                if !matches!(f, F::Rate) {
                    return;
                }
            }
            _ => {}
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
        if f.est_un_centile() {
            self.centiles
                .extend(std::iter::repeat_n(nb.v, fois as usize));
        }
        // Un par un : les arrondis sont ceux d'autant de lignes.
        for _ in 0..fois {
            self.nombres += 1;
            self.somme.ajouter(nb.v);
            self.carres += nb.v * nb.v;
            let d = nb.v - self.moy;
            self.moy += d / self.nombres as f64;
            self.ecarts += d * (nb.v - self.moy);
        }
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

    /// Ajoute une valeur qu'un `dc` calcule ailleurs a vue. Les valeurs se
    /// reunissent comme ici, quand des groupes ou des series n'en font plus qu'un.
    pub fn voir(&mut self, valeur: String) {
        self.n += 1;
        *self.comptes.entry(valeur).or_default() += 1;
    }

    pub fn compte(&self) -> u64 {
        self.n
    }

    pub fn vide(&self) -> bool {
        self.n == 0
    }

    /// Ajoute les valeurs d'un accumulateur qui suit celui-ci.
    pub fn fusionner(&mut self, b: Accu) {
        if self.vide() {
            *self = b;
            return;
        }
        if b.vide() {
            return;
        }
        if b.nombres > 0 {
            let (na, nb) = (self.nombres as f64, b.nombres as f64);
            let d = b.moy - self.moy;
            self.ecarts += b.ecarts + d * d * na * nb / (na + nb);
            self.moy += d * nb / (na + nb);
        }
        self.n += b.n;
        self.nombres += b.nombres;
        self.somme.ajouter(b.somme.reste);
        self.somme.ajouter(b.somme.total);
        self.carres += b.carres;
        self.dec = self.dec.max(b.dec);
        self.exact |= b.exact;
        let prendre = |a: &mut Option<Nb>, b: Option<Nb>, mieux: fn(f64, f64) -> bool| {
            if let Some(y) = b {
                if a.as_ref().is_none_or(|x| mieux(y.v, x.v)) {
                    *a = Some(y);
                }
            }
        };
        prendre(&mut self.min, b.min, |y, x| y < x);
        prendre(&mut self.max, b.max, |y, x| y > x);
        self.min_t = [self.min_t.take(), b.min_t].into_iter().flatten().min();
        self.max_t = self.max_t.take().max(b.max_t);
        self.liste.extend(b.liste);
        self.liste.truncate(MAX_LISTE);
        for (v, n) in b.comptes {
            *self.comptes.entry(v).or_default() += n;
        }
        self.centiles.extend(b.centiles);
        self.premier = self.premier.take().or(b.premier);
        self.dernier = b.dernier.or(self.dernier.take());
        let dater = |a: &mut Option<(f64, String)>, b: Option<(f64, String)>, sens: f64| {
            if let Some(y) = b {
                if a.as_ref().is_none_or(|x| sens * y.0 > sens * x.0) {
                    *a = Some(y);
                }
            }
        };
        dater(&mut self.tot, b.tot, -1.0);
        dater(&mut self.tard, b.tard, 1.0);
        self.temps.extend(b.temps);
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
            let mut l = self.centiles.clone();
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
            F::Dc => Val::nb(self.distinctes.unwrap_or(self.comptes.len() as u64) as f64),
            F::Sum | F::Par(_) if self.nombres == 0 => Val::Nul,
            F::Sum => self.avec_dec(self.somme.valeur()),
            // Divise par la largeur du seau dans `timechart`.
            F::Par(u) => Val::nb(self.somme.valeur() * u),
            F::Avg => nombres(self.somme.valeur() / n),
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
                // A egalite, la premiere valeur dans l'ordre des textes.
                let mode = self
                    .comptes
                    .iter()
                    .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)));
                mode.map_or(Val::Nul, |(v, _)| Val::txt(v))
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
                let mut l: Vec<String> = self.comptes.keys().cloned().collect();
                l.sort();
                Val::liste(l)
            }
            F::List => Val::liste(self.liste.clone()),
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
                    (Some(x), Some(y)) => {
                        // Un compteur retombe : il est reparti de zero apres
                        // son maximum.
                        let max = self.max.as_ref().map_or(y.v, |m| m.v);
                        let perdu = if max > y.v { max } else { 0.0 };
                        Val::nb((y.v - x.v + perdu) / (b.0 - a.0))
                    }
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

/// Regroupement a calculer sur des lignes. Il se calcule par morceaux, dans
/// l'ordre des lignes, puis les morceaux se fusionnent.
pub struct Plan {
    pub cle: Cle,
    pub aggs: Vec<Agregat>,
    /// Champ dont on releve la plus petite et la plus grande valeur.
    pub etendue: Option<String>,
    /// Releve aussi les noms des champs.
    pub colonnes: bool,
}

pub enum Cle {
    Champs(Vec<String>),
    /// Case d'un tableau : son abscisse et sa serie.
    Case {
        x: Axe,
        serie: Serie,
    },
    /// Case de la carte a chaque niveau de zoom, puis champs.
    Carte(Grille, Vec<String>),
}

pub enum Axe {
    Aucun,
    Champ(String),
    Decoupe(String, Intervalle),
    /// Debut de l'intervalle qui contient `_time`.
    Temps(Pas),
}

/// Series d'un tableau : le champ, et le nom des lignes qui ne l'ont pas.
pub struct Serie {
    pub champ: Option<String>,
    pub sans_valeur: Option<String>,
}

/// Serie d'une ligne qui n'en a pas : son abscisse compte quand meme.
pub const SANS_SERIE: &str = "\0";

pub type Groupes = HashMap<Vec<String>, Vec<Accu>>;

/// Resultat d'un plan sur une partie des lignes.
#[derive(Default)]
pub struct Reduit {
    pub groupes: Groupes,
    pub etendue: Option<(f64, f64)>,
    pub colonnes: BTreeSet<String>,
    pub lignes: usize,
}

impl Cle {
    /// Les groupes ou entre une ligne.
    pub fn de(&self, l: &Ligne) -> Vec<Vec<String>> {
        match self {
            Cle::Champs(by) => cles(l, by),
            Cle::Carte(grille, by) => {
                let cles = cles(l, by);
                let cases = grille.cases(l).into_iter();
                cases
                    .flat_map(|c| {
                        cles.iter()
                            .map(move |k| [std::slice::from_ref(&c), k].concat())
                    })
                    .collect()
            }
            Cle::Case { x, serie } => {
                let xs = match x {
                    Axe::Aucun => vec![String::new()],
                    Axe::Champ(c) => l.get(c).map(Val::valeurs).unwrap_or_default(),
                    Axe::Decoupe(c, i) => {
                        l.get(c).map(|v| i.placer(v).valeurs()).unwrap_or_default()
                    }
                    Axe::Temps(pas) => {
                        let t = l.get("_time").and_then(Val::f64);
                        t.map(|t| court(pas.plancher(t))).into_iter().collect()
                    }
                };
                let series = match &serie.champ {
                    None => vec![String::new()],
                    Some(c) => match l.get(c).map(Val::valeurs).filter(|v| !v.is_empty()) {
                        Some(v) => v,
                        None => {
                            vec![serie.sans_valeur.clone().unwrap_or(SANS_SERIE.into())]
                        }
                    },
                };
                xs.iter()
                    .flat_map(|x| series.iter().map(move |s| vec![x.clone(), s.clone()]))
                    .collect()
            }
        }
    }
}

impl Plan {
    /// `stats <aggs> by <champs>`.
    pub fn par_champs(aggs: Vec<Agregat>, by: Vec<String>) -> Plan {
        Plan {
            etendue: aggs
                .iter()
                .any(|a| a.f == F::Sparkline)
                .then(|| "_time".into()),
            cle: Cle::Champs(by),
            aggs,
            colonnes: false,
        }
    }

    /// `geostats <aggs> by <champs>`.
    pub fn sur_une_carte(aggs: Vec<Agregat>, grille: Grille, by: Vec<String>) -> Plan {
        Plan {
            cle: Cle::Carte(grille, by),
            ..Plan::par_champs(aggs, Vec::new())
        }
    }

    /// Ne releve que l'etendue d'un champ, ou les noms des champs.
    pub fn releve(etendue: Option<String>) -> Plan {
        Plan {
            cle: Cle::Champs(Vec::new()),
            aggs: Vec::new(),
            colonnes: etendue.is_none(),
            etendue,
        }
    }

    /// Vrai si le resultat depend de l'ordre des lignes, et pas seulement de
    /// leurs dates.
    pub fn suit_l_ordre(&self) -> bool {
        let ordre = |a: &Agregat| matches!(a.f, F::First | F::Last | F::List);
        self.aggs.iter().any(ordre)
    }

    /// Vrai si le calcul lit `_time` sans le nommer.
    pub fn lit_l_heure(&self) -> bool {
        self.pas().is_some() || self.aggs.iter().any(|a| a.f.est_date())
    }

    /// Pas de l'axe du temps.
    pub fn pas(&self) -> Option<&Pas> {
        match &self.cle {
            Cle::Case {
                x: Axe::Temps(p), ..
            } => Some(p),
            Cle::Case {
                x: Axe::Decoupe(c, Intervalle::Temps(p)),
                ..
            } if c == "_time" => Some(p),
            _ => None,
        }
    }

    /// Vrai si chaque valeur de ce champ a son groupe.
    pub fn groupe_par(&self, champ: &str) -> bool {
        match &self.cle {
            Cle::Champs(by) | Cle::Carte(_, by) => by.iter().any(|c| c == champ),
            Cle::Case { x, serie } => {
                matches!(x, Axe::Champ(c) if c == champ) || serie.champ.as_deref() == Some(champ)
            }
        }
    }

    /// Ajoute a `lus` les champs lus. Faux s'il les lui faut tous.
    pub fn lus(&self, lus: &mut HashSet<String>) -> bool {
        match &self.cle {
            Cle::Champs(by) => lus.extend(by.iter().cloned()),
            Cle::Carte(grille, by) => {
                lus.extend(grille.champs().iter().map(|c| c.to_string()));
                lus.extend(by.iter().cloned());
            }
            Cle::Case { x, serie } => {
                if let Axe::Champ(c) | Axe::Decoupe(c, _) = x {
                    lus.insert(c.clone());
                }
                lus.extend(serie.champ.clone());
            }
        }
        lus.extend(self.etendue.clone());
        !self.colonnes
            && self.aggs.iter().all(|a| match &a.arg {
                Arg::Rien => true,
                Arg::Champ(c) => {
                    lus.insert(c.clone());
                    !c.contains('*')
                }
                Arg::Eval(e) => e.lus(lus),
            })
    }

    pub fn reduire(&self, lignes: &[Ligne]) -> Reduit {
        self.reduire_pesees(lignes.iter().map(|l| (l, 1)))
    }

    /// Le meme calcul, quand chaque ligne vaut pour plusieurs lignes egales.
    pub fn reduire_pesees<'a>(&self, lignes: impl Iterator<Item = (&'a Ligne, u64)>) -> Reduit {
        let mut r = Reduit::default();
        for (l, fois) in lignes {
            r.lignes += fois as usize;
            if let Some(v) = self.etendue.as_ref().and_then(|c| l.get(c)?.f64()) {
                r.elargir(v, v);
            }
            if self.colonnes {
                for c in l.keys() {
                    if !r.colonnes.contains(c) {
                        r.colonnes.insert(c.clone());
                    }
                }
            }
            if self.aggs.is_empty() {
                continue;
            }
            for k in self.cle.de(l) {
                let g = r
                    .groupes
                    .entry(k)
                    .or_insert_with(|| self.aggs.iter().map(Agregat::accu).collect());
                for (a, x) in self.aggs.iter().zip(g) {
                    a.pousser_fois(x, l, fois);
                }
            }
        }
        r
    }
}

/// Fusionne des accumulateurs avec ceux de la meme cle.
pub fn verser(groupes: &mut Groupes, k: Vec<String>, accus: Vec<Accu>) {
    match groupes.entry(k) {
        std::collections::hash_map::Entry::Vacant(e) => drop(e.insert(accus)),
        std::collections::hash_map::Entry::Occupied(mut e) => {
            for (a, b) in e.get_mut().iter_mut().zip(accus) {
                a.fusionner(b);
            }
        }
    }
}

impl Reduit {
    pub fn elargir(&mut self, min: f64, max: f64) {
        let (a, b) = self.etendue.unwrap_or((min, max));
        self.etendue = Some((a.min(min), b.max(max)));
    }

    /// Ajoute le resultat des lignes qui suivent.
    pub fn fusionner(&mut self, b: Reduit) {
        self.lignes += b.lignes;
        self.colonnes.extend(b.colonnes);
        if let Some((min, max)) = b.etendue {
            self.elargir(min, max);
        }
        for (k, accus) in b.groupes {
            verser(&mut self.groupes, k, accus);
        }
    }

    /// Groupes tries comme des textes.
    pub fn tries(self) -> BTreeMap<Vec<String>, Vec<Accu>> {
        self.groupes.into_iter().collect()
    }
}

/// Une ligne par groupe ; sans `by`, un groupe meme sans ligne.
pub fn stats(lignes: &[Ligne], aggs: &[Agregat], by: &[String]) -> Vec<(Vec<String>, Vec<Accu>)> {
    let plan = Plan::par_champs(aggs.to_vec(), by.to_vec());
    let mut g = plan.reduire(lignes).tries();
    if by.is_empty() {
        g.entry(Vec::new())
            .or_insert_with(|| aggs.iter().map(Agregat::accu).collect());
    }
    g.into_iter().collect()
}

/// Compare deux cles de regroupement de `chart`.
pub fn trier_series(l: &mut [String]) {
    // `200` et `200.0` sont egaux en nombres : le texte les departage, sinon leur
    // ordre changerait d'une recherche a l'autre.
    l.sort_by(|a, b| comparer(a, b).then_with(|| a.cmp(b)));
}

/// Separe `<agregats> by <champs>`.
pub fn aggs_by(args: &str) -> (Vec<String>, Vec<String>) {
    let m = mots(args);
    match m.iter().position(|x| x.eq_ignore_ascii_case("by")) {
        Some(i) => (m[..i].to_vec(), m[i + 1..].iter().map(|s| nu(s)).collect()),
        None => (m, Vec::new()),
    }
}

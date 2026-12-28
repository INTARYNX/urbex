//! Valeurs de champ, nombres et comparaisons a la maniere de Splunk.
//!
//! Un nombre garde ses decimales : `1.50+1` donne `2.50`, et une operation
//! entre nombres a virgule est arrondie aux chiffres significatifs de ses
//! operandes. Un champ qui contient un nombre est a la fois texte et nombre.

use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Une ligne de resultat.
pub type Ligne = BTreeMap<String, Val>;

#[derive(Debug, Clone, PartialEq)]
pub struct Nb {
    pub v: f64,
    /// Decimales significatives, negatives si meme les unites sont
    /// incertaines (`1.00*1111`) ; `None` pour un nombre exact (entier,
    /// moyenne, quotient d'entiers).
    pub dec: Option<i32>,
    /// Ecriture d'origine, quand le nombre vient d'un champ.
    pub txt: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Nul,
    Bool(bool),
    Txt(String),
    Num(Nb),
    Mv(Vec<String>),
}

/// Arrondi au plus proche, la moitie vers le haut.
pub fn arrondir(v: f64, dec: i32) -> f64 {
    let p = 10f64.powi(dec.abs());
    if dec >= 0 {
        (v * p + 0.5).floor() / p
    } else {
        (v / p + 0.5).floor() * p
    }
}

/// Ecriture la plus courte qui redonne le meme nombre, sans exposant.
pub fn court(v: f64) -> String {
    if v == 0.0 {
        "0".into()
    } else {
        format!("{v}")
    }
}

/// Ecriture a nombre fixe de decimales.
pub fn fixe(v: f64, dec: usize) -> String {
    let s = court(arrondir(v, dec as i32));
    let presentes = s.split_once('.').map_or(0, |(_, d)| d.len());
    match presentes.cmp(&dec) {
        Ordering::Equal => s,
        Ordering::Less if presentes == 0 => format!("{s}.{}", "0".repeat(dec)),
        Ordering::Less => format!("{s}{}", "0".repeat(dec - presentes)),
        Ordering::Greater => format!("{v:.dec$}"),
    }
}

impl Nb {
    pub fn exact(v: f64) -> Nb {
        Nb {
            v,
            dec: None,
            txt: None,
        }
    }

    pub fn avec(v: f64, dec: i32) -> Nb {
        Nb {
            v,
            dec: Some(dec.max(0)),
            txt: None,
        }
    }

    /// Lit un nombre ecrit en entier (`12`, `-1.50`, `1e3`), sans espace.
    pub fn lire(s: &str) -> Option<Nb> {
        let corps = s.strip_prefix(['-', '+']).unwrap_or(s);
        let (mantisse, exposant) = match corps.find(['e', 'E']) {
            Some(i) => (&corps[..i], corps[i + 1..].parse::<i32>().ok()?),
            None => (corps, 0),
        };
        let (ent, frac) = mantisse.split_once('.').unwrap_or((mantisse, ""));
        let chiffres = |t: &str| t.bytes().all(|c| c.is_ascii_digit());
        if (ent.is_empty() && frac.is_empty()) || !chiffres(ent) || !chiffres(frac) {
            return None;
        }
        let v: f64 = s.parse().ok()?;
        let virgule = mantisse.contains('.') || corps.len() != mantisse.len();
        let dec = virgule.then(|| (frac.len() as i32 - exposant).max(0));
        Some(Nb {
            v,
            dec,
            txt: Some(s.to_string()),
        })
    }

    /// Ecriture la plus courte de la valeur : la meme pour `200` et `200.0`.
    pub fn court(&self) -> String {
        court(self.v)
    }

    pub fn texte(&self) -> String {
        if let Some(t) = &self.txt {
            return t.clone();
        }
        match self.dec {
            Some(d) => fixe(self.v, d.max(0) as usize),
            None => court(self.v),
        }
    }

    /// Nombre de chiffres significatifs, si le nombre n'est pas exact.
    pub fn chiffres(&self) -> Option<i32> {
        self.dec.map(|d| (rang(self.v) + 1 + d).max(1))
    }

    /// Resultat `v` d'un calcul limite a `chiffres` chiffres significatifs.
    pub fn significatif(v: f64, chiffres: Option<i32>) -> Nb {
        match chiffres {
            Some(c) => Nb {
                v,
                dec: Some(c - 1 - rang(v)),
                txt: None,
            },
            None => Nb::exact(v),
        }
    }
}

/// Puissance de dix du premier chiffre.
fn rang(v: f64) -> i32 {
    if v == 0.0 {
        0
    } else {
        v.abs().log10().floor() as i32
    }
}

pub fn min_opt(a: Option<i32>, b: Option<i32>) -> Option<i32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

impl Val {
    pub fn txt(s: impl Into<String>) -> Val {
        Val::Txt(s.into())
    }

    pub fn nb(v: f64) -> Val {
        if v.is_finite() {
            Val::Num(Nb::exact(v))
        } else {
            Val::Nul
        }
    }

    /// Une liste d'un element est une valeur simple, une liste vide est nulle.
    pub fn liste(mut l: Vec<String>) -> Val {
        match l.len() {
            0 => Val::Nul,
            1 => Val::Txt(l.pop().unwrap()),
            _ => Val::Mv(l),
        }
    }

    pub fn est_nul(&self) -> bool {
        matches!(self, Val::Nul)
    }

    pub fn texte(&self) -> String {
        match self {
            Val::Nul => String::new(),
            Val::Bool(b) => if *b { "True" } else { "False" }.into(),
            Val::Txt(s) => s.clone(),
            Val::Num(n) => n.texte(),
            Val::Mv(l) => l.join(" "),
        }
    }

    pub fn valeurs(&self) -> Vec<String> {
        match self {
            Val::Nul => Vec::new(),
            Val::Mv(l) => l.clone(),
            v => vec![v.texte()],
        }
    }

    /// Nombre porte par la valeur, y compris ecrit dans un texte.
    pub fn nombre(&self) -> Option<Nb> {
        match self {
            Val::Num(n) => Some(n.clone()),
            Val::Txt(s) => Nb::lire(s),
            _ => None,
        }
    }

    pub fn f64(&self) -> Option<f64> {
        self.nombre().map(|n| n.v)
    }

    /// Valeur telle qu'une expression la voit en lisant un champ.
    pub fn du_champ(&self) -> Val {
        match self {
            Val::Txt(s) => Nb::lire(s).map(Val::Num).unwrap_or_else(|| self.clone()),
            v => v.clone(),
        }
    }

    pub fn json(&self) -> serde_json::Value {
        match self {
            Val::Nul => serde_json::Value::Null,
            Val::Mv(l) => l.clone().into(),
            v => v.texte().into(),
        }
    }
}

/// Ordre « auto » de `sort` : nombres d'abord, puis textes, octet par octet.
pub fn comparer(a: &str, b: &str) -> Ordering {
    match (Nb::lire(a), Nb::lire(b)) {
        (Some(x), Some(y)) => x.v.partial_cmp(&y.v).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        _ => a.cmp(b),
    }
}

/// Ordre des lignes d'un `chart` : un intervalle `20-40` compte pour 20.
pub fn comparer_axe(a: &str, b: &str) -> Ordering {
    let borne = |s: &str| {
        Nb::lire(s).map(|n| n.v).or_else(|| {
            let i = s.char_indices().skip(1).find(|(_, c)| *c == '-')?.0;
            Nb::lire(&s[i + 1..])?;
            Nb::lire(&s[..i]).map(|n| n.v)
        })
    };
    match (borne(a), borne(b)) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        _ => a.cmp(b),
    }
}

/// Motif a jokers `*` compare a tout le texte, sans tenir compte de la casse.
pub fn joker(motif: &str, texte: &str) -> bool {
    joker_exact(&motif.to_lowercase(), &texte.to_lowercase())
}

/// Le meme, ou la casse compte.
pub fn joker_exact(m: &str, t: &str) -> bool {
    if !m.contains('*') {
        return m == t;
    }
    let morceaux: Vec<&str> = m.split('*').collect();
    let (debut, fin) = (morceaux[0], morceaux[morceaux.len() - 1]);
    if t.len() < debut.len() + fin.len() || !t.starts_with(debut) || !t.ends_with(fin) {
        return false;
    }
    let mut reste = &t[debut.len()..t.len() - fin.len()];
    for morceau in &morceaux[1..morceaux.len() - 1] {
        match reste.find(morceau) {
            Some(i) => reste = &reste[i + morceau.len()..],
            None => return false,
        }
    }
    true
}

/// Partie du nom capturee par les jokers d'un motif sensible a la casse.
pub fn captures_joker(motif: &str, nom: &str) -> Option<Vec<String>> {
    let expr = format!("^{}$", regex::escape(motif).replace("\\*", "(.*)"));
    let re = regex::Regex::new(&expr).ok()?;
    let c = re.captures(nom)?;
    Some(
        c.iter()
            .skip(1)
            .flatten()
            .map(|m| m.as_str().to_string())
            .collect(),
    )
}

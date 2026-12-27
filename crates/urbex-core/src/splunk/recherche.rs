//! Langage de `search` : mots, phrases, `champ=valeur`, `IN`, AND, OR, NOT.
//! Un OR lie plus fort que le ET implicite entre deux termes.

use super::expr::{cidr, regex};
use super::temps;
use super::valeur::{joker, Ligne, Nb, Val};
use anyhow::{bail, Result};

#[derive(Debug, Clone)]
pub enum R {
    Tout,
    Et(Vec<R>),
    Ou(Vec<R>),
    Non(Box<R>),
    /// Mot ou phrase cherches dans le texte brut.
    Mot {
        motif: String,
        casse: bool,
    },
    Champ {
        nom: String,
        op: &'static str,
        val: String,
    },
}

/// Recherche analysee, avec ses bornes de temps eventuelles.
#[derive(Debug, Clone)]
pub struct Recherche {
    pub r: R,
    pub earliest: Option<f64>,
    pub latest: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
enum L {
    /// Texte, et vrai s'il etait entre guillemets.
    Mot(String, bool),
    Op(&'static str),
    Ouvre,
    Ferme,
    Virgule,
}

fn lexer(s: &str) -> Result<Vec<L>> {
    let mut out = Vec::new();
    let c: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            x if x.is_whitespace() => i += 1,
            '(' => {
                out.push(L::Ouvre);
                i += 1;
            }
            ')' => {
                out.push(L::Ferme);
                i += 1;
            }
            ',' => {
                out.push(L::Virgule);
                i += 1;
            }
            '=' | '<' | '>' | '!' if c[i] != '!' || c.get(i + 1) == Some(&'=') => {
                let double = c.get(i + 1) == Some(&'=');
                out.push(L::Op(match (c[i], double) {
                    ('=', _) => "=",
                    ('!', _) => "!=",
                    ('<', true) => "<=",
                    ('<', false) => "<",
                    ('>', true) => ">=",
                    _ => ">",
                }));
                i += 1 + usize::from(double);
            }
            _ => {
                let (mut mot, mut cite) = (String::new(), false);
                while i < c.len() {
                    if c[i] == '"' {
                        cite = true;
                        i += 1;
                        while i < c.len() && c[i] != '"' {
                            if c[i] == '\\' && matches!(c.get(i + 1), Some('"' | '\\')) {
                                i += 1;
                            }
                            mot.push(c[i]);
                            i += 1;
                        }
                        if i >= c.len() {
                            bail!("Unbalanced quotes.");
                        }
                        i += 1;
                        // Un mot entre guillemets s'arrete a son guillemet.
                        break;
                    }
                    if c[i].is_whitespace()
                        || "(),=<>".contains(c[i])
                        || (c[i] == '!' && c.get(i + 1) == Some(&'='))
                    {
                        break;
                    }
                    mot.push(c[i]);
                    i += 1;
                }
                out.push(L::Mot(mot, cite));
            }
        }
    }
    Ok(out)
}

struct A {
    l: Vec<L>,
    i: usize,
    earliest: Option<f64>,
    latest: Option<f64>,
}

impl A {
    fn mot_cle(&self, m: &str) -> bool {
        matches!(self.l.get(self.i), Some(L::Mot(x, false)) if x == m)
    }

    fn et(&mut self) -> Result<R> {
        let mut v = Vec::new();
        while !matches!(self.l.get(self.i), None | Some(L::Ferme)) {
            if self.mot_cle("AND") || self.l[self.i] == L::Virgule {
                self.i += 1;
                continue;
            }
            v.push(self.ou()?);
        }
        Ok(match v.len() {
            0 => R::Tout,
            1 => v.pop().unwrap(),
            _ => R::Et(v),
        })
    }

    fn ou(&mut self) -> Result<R> {
        let mut v = vec![self.non()?];
        while self.mot_cle("OR") {
            self.i += 1;
            v.push(self.non()?);
        }
        Ok(if v.len() == 1 {
            v.pop().unwrap()
        } else {
            R::Ou(v)
        })
    }

    fn non(&mut self) -> Result<R> {
        if self.mot_cle("NOT") {
            self.i += 1;
            return Ok(R::Non(Box::new(self.non()?)));
        }
        self.terme()
    }

    fn valeur(&mut self) -> Result<String> {
        match self.l.get(self.i) {
            Some(L::Mot(v, _)) => {
                self.i += 1;
                Ok(v.clone())
            }
            _ => bail!("Comparator '=' is missing a term on the right hand side."),
        }
    }

    fn liste(&mut self) -> Result<Vec<String>> {
        let mut v = Vec::new();
        self.i += 1;
        loop {
            match self.l.get(self.i) {
                Some(L::Mot(m, _)) => v.push(m.clone()),
                Some(L::Virgule) => {}
                Some(L::Ferme) => {
                    self.i += 1;
                    return Ok(v);
                }
                _ => bail!("Unbalanced parentheses."),
            }
            self.i += 1;
        }
    }

    fn terme(&mut self) -> Result<R> {
        let Some(l) = self.l.get(self.i).cloned() else {
            bail!("The search is incomplete.");
        };
        self.i += 1;
        let (mot, cite) = match l {
            L::Ouvre => {
                let r = self.et()?;
                if self.l.get(self.i) != Some(&L::Ferme) {
                    bail!("Unbalanced parentheses.");
                }
                self.i += 1;
                return Ok(r);
            }
            L::Mot(m, c) => (m, c),
            L::Op(o) => bail!("Comparator '{o}' is missing a term on the left hand side."),
            _ => bail!("Unexpected separator in the search."),
        };
        if let Some(L::Op(op)) = self.l.get(self.i).cloned() {
            self.i += 1;
            let val = self.valeur()?;
            if mot == "earliest" || mot == "latest" {
                let t = temps::borne(&val, temps::maintenant()).ok_or_else(|| {
                    anyhow::anyhow!("Invalid value \"{val}\" for time term '{mot}'")
                })?;
                *(if mot == "earliest" {
                    &mut self.earliest
                } else {
                    &mut self.latest
                }) = Some(t);
                return Ok(R::Tout);
            }
            return Ok(R::Champ { nom: mot, op, val });
        }
        if self.l.get(self.i) == Some(&L::Ouvre) && !cite {
            if mot == "TERM" || mot == "CASE" {
                let v = self.liste()?.join(" ");
                return Ok(R::Mot {
                    motif: v,
                    casse: mot == "CASE",
                });
            }
        } else if self.mot_cle("IN") && self.l.get(self.i + 1) == Some(&L::Ouvre) {
            self.i += 1;
            let v = self.liste()?;
            return Ok(R::Ou(
                v.into_iter()
                    .map(|val| R::Champ {
                        nom: mot.clone(),
                        op: "=",
                        val,
                    })
                    .collect(),
            ));
        }
        Ok(if mot == "*" {
            R::Tout
        } else {
            R::Mot {
                motif: mot,
                casse: false,
            }
        })
    }
}

pub fn analyser(s: &str) -> Result<Recherche> {
    let mut a = A {
        l: lexer(s)?,
        i: 0,
        earliest: None,
        latest: None,
    };
    let r = a.et()?;
    if a.i < a.l.len() {
        bail!("Unbalanced parentheses.");
    }
    Ok(Recherche {
        r,
        earliest: a.earliest,
        latest: a.latest,
    })
}

/// Regex qui trouve un mot ou une phrase, bornes par des separateurs.
fn motif_brut(motif: &str, casse: bool) -> String {
    let corps = regex::escape(motif).replace("\\*", r"[^\s]*");
    let borne = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    format!(
        "{}{}{corps}{}",
        if casse { "" } else { "(?i)" },
        if borne(motif.chars().next()) {
            r"(?<![^\W_])"
        } else {
            ""
        },
        if borne(motif.chars().last()) {
            r"(?![^\W_])"
        } else {
            ""
        },
    )
}

fn compare(op: &str, champ: &str, val: &str) -> bool {
    let egal = || {
        joker(val, champ)
            || matches!((Nb::lire(champ), Nb::lire(val)), (Some(a), Some(b)) if a.v == b.v)
            || (val.contains('/') && cidr(val, champ) == Some(true))
    };
    match op {
        "=" => egal(),
        "!=" => !egal(),
        _ => {
            let o = match (Nb::lire(champ), Nb::lire(val)) {
                (Some(a), Some(b)) => a.v.partial_cmp(&b.v),
                _ => Some(champ.to_lowercase().cmp(&val.to_lowercase())),
            };
            o.is_some_and(|o| match op {
                "<" => o.is_lt(),
                "<=" => o.is_le(),
                ">" => o.is_gt(),
                _ => o.is_ge(),
            })
        }
    }
}

impl R {
    pub fn accepte(&self, l: &Ligne) -> bool {
        match self {
            R::Tout => true,
            R::Et(v) => v.iter().all(|r| r.accepte(l)),
            R::Ou(v) => v.iter().any(|r| r.accepte(l)),
            R::Non(r) => !r.accepte(l),
            R::Mot { motif, casse } => l.get("_raw").is_some_and(|raw| {
                regex(&motif_brut(motif, *casse))
                    .is_ok_and(|re| re.is_match(&raw.texte()).unwrap_or(false))
            }),
            R::Champ { nom, op, val } => match l.get(nom) {
                None | Some(Val::Nul) => false,
                Some(v) if *op == "!=" => v.valeurs().iter().all(|x| compare(op, x, val)),
                Some(v) => v.valeurs().iter().any(|x| compare(op, x, val)),
            },
        }
    }

    /// Valeurs qu'un champ doit prendre, si la recherche l'impose.
    pub fn valeurs_imposees(&self, champ: &str) -> Option<Vec<String>> {
        match self {
            R::Champ { nom, op: "=", val } if nom == champ => Some(vec![val.clone()]),
            R::Et(v) => v.iter().find_map(|r| r.valeurs_imposees(champ)),
            R::Ou(v) => {
                let l: Option<Vec<_>> = v.iter().map(|r| r.valeurs_imposees(champ)).collect();
                l.map(|l| l.concat())
            }
            _ => None,
        }
    }

    /// Mots simples que le texte brut doit contenir.
    pub fn mots_imposes(&self, out: &mut Vec<String>) {
        match self {
            R::Et(v) => v.iter().for_each(|r| r.mots_imposes(out)),
            R::Mot { motif, .. }
                if !motif.is_empty() && motif.bytes().all(|c| c.is_ascii_alphanumeric()) =>
            {
                out.push(motif.clone());
            }
            _ => {}
        }
    }
}

impl Recherche {
    pub fn accepte(&self, l: &Ligne) -> bool {
        let t = l.get("_time").and_then(Val::f64);
        self.earliest.is_none_or(|e| t.is_none_or(|t| t >= e))
            && self.latest.is_none_or(|e| t.is_none_or(|t| t < e))
            && self.r.accepte(l)
    }
}

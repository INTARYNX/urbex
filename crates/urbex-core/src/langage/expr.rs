//! Expressions de `eval` et `where` : analyse, controle de types et calcul.

use super::json::J;
use super::recherche;
use super::temps;
use super::valeur::{arrondir, court, joker, min_opt, Ligne, Nb, Val};
use anyhow::{bail, Result};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

#[derive(Debug, Clone, PartialEq)]
pub enum E {
    Lit(Val),
    Champ(String),
    Non(Box<E>),
    Neg(Box<E>),
    Bin(&'static str, Box<E>, Box<E>),
    Dans(Box<E>, Vec<E>),
    Appel(String, Vec<E>),
}

#[derive(Debug, Clone, PartialEq)]
enum L {
    Nb(String),
    Txt(String),
    Nom(String),
    Cite(String),
    Op(&'static str),
}

const OPS: [&str; 17] = [
    "==", "!=", "<=", ">=", "=", "<", ">", "+", "-", "*", "/", "%", ".", "(", ")", ",", "~",
];

fn lexer(s: &str) -> Result<Vec<L>> {
    let mut out: Vec<L> = Vec::new();
    let c: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    let pos = |i: usize| c.get(i).map_or(s.len(), |p| p.0);
    while i < c.len() {
        let ch = c[i].1;
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '"' || ch == '\'' {
            let mut t = String::new();
            i += 1;
            loop {
                let Some(&(_, x)) = c.get(i) else {
                    bail!("Unbalanced quotes.");
                };
                i += 1;
                if x == ch {
                    break;
                }
                // Seuls le guillemet et la barre s'echappent : « \d » reste
                // tel quel pour les expressions regulieres.
                match c.get(i) {
                    Some(&(_, n)) if x == '\\' && (n == ch || n == '\\') => {
                        t.push(n);
                        i += 1;
                    }
                    _ => t.push(x),
                }
            }
            out.push(if ch == '"' { L::Txt(t) } else { L::Cite(t) });
        } else if ch.is_ascii_digit()
            || (ch == '.'
                && c.get(i + 1).is_some_and(|x| x.1.is_ascii_digit())
                && !matches!(
                    out.last(),
                    Some(L::Nb(_) | L::Txt(_) | L::Nom(_) | L::Cite(_) | L::Op(")"))
                ))
        {
            let d = i;
            let mut point = false;
            while let Some(&(_, x)) = c.get(i) {
                if x == '.' && !point {
                    point = true;
                } else if matches!(x, 'e' | 'E')
                    && c.get(i + 1).is_some_and(|n| {
                        n.1.is_ascii_digit()
                            || (matches!(n.1, '-' | '+')
                                && c.get(i + 2).is_some_and(|m| m.1.is_ascii_digit()))
                    })
                {
                    i += 1;
                } else if !x.is_ascii_digit() {
                    break;
                }
                i += 1;
            }
            out.push(L::Nb(s[pos(d)..pos(i)].to_string()));
        } else if ch.is_alphabetic() || ch == '_' || ch == '$' || ch == '@' {
            let d = i;
            while c.get(i).is_some_and(|x| {
                x.1.is_alphanumeric() || matches!(x.1, '_' | '$' | '@' | ':' | '{' | '}')
            }) {
                i += 1;
            }
            out.push(L::Nom(s[pos(d)..pos(i)].to_string()));
        } else if let Some(op) = OPS.iter().find(|o| s[c[i].0..].starts_with(**o)) {
            out.push(L::Op(if *op == "=" { "==" } else { op }));
            i += op.len();
        } else {
            bail!(
                "The expression is malformed. An unexpected character is reached at '{}'.",
                &s[c[i].0..]
            );
        }
    }
    Ok(out)
}

struct A {
    l: Vec<L>,
    i: usize,
}

impl A {
    fn op(&mut self, o: &str) -> bool {
        let ok = matches!(self.l.get(self.i), Some(L::Op(x)) if *x == o);
        self.i += usize::from(ok);
        ok
    }

    fn mot(&mut self, m: &str) -> bool {
        let ok = matches!(self.l.get(self.i), Some(L::Nom(x)) if x.eq_ignore_ascii_case(m));
        self.i += usize::from(ok);
        ok
    }

    fn suite(&mut self, mots: &[&'static str], fils: fn(&mut A) -> Result<E>) -> Result<E> {
        let mut g = fils(self)?;
        while let Some(m) = mots.iter().find(|m| self.mot(m)) {
            g = E::Bin(m, Box::new(g), Box::new(fils(self)?));
        }
        Ok(g)
    }

    fn ou(&mut self) -> Result<E> {
        self.suite(&["OR"], |a| {
            a.suite(&["XOR"], |a| a.suite(&["AND"], A::non))
        })
    }

    fn non(&mut self) -> Result<E> {
        if self.mot("NOT") {
            return Ok(E::Non(Box::new(self.non()?)));
        }
        let g = self.binaire(&["+", "-", "."])?;
        for o in ["==", "!=", "<=", ">=", "<", ">"] {
            if self.op(o) {
                return Ok(E::Bin(
                    o,
                    Box::new(g),
                    Box::new(self.binaire(&["+", "-", "."])?),
                ));
            }
        }
        if self.mot("LIKE") {
            return Ok(E::Appel(
                "like".into(),
                vec![g, self.binaire(&["+", "-", "."])?],
            ));
        }
        let nie = matches!((self.l.get(self.i), self.l.get(self.i + 1)),
            (Some(L::Nom(a)), Some(L::Nom(b))) if a.eq_ignore_ascii_case("NOT") && b.eq_ignore_ascii_case("IN"));
        self.i += usize::from(nie);
        if self.mot("IN") {
            if !self.op("(") {
                bail!("The expression is malformed. Expected (.");
            }
            let d = E::Dans(Box::new(g), self.args()?);
            return Ok(if nie { E::Non(Box::new(d)) } else { d });
        }
        Ok(g)
    }

    fn binaire(&mut self, ops: &[&'static str]) -> Result<E> {
        let sommes = ops[0] == "+";
        let fils = |a: &mut A| {
            if sommes {
                a.binaire(&["*", "/", "%"])
            } else {
                a.unaire()
            }
        };
        let mut g = fils(self)?;
        while let Some(o) = ops.iter().find(|o| self.op(o)) {
            g = E::Bin(o, Box::new(g), Box::new(fils(self)?));
        }
        Ok(g)
    }

    fn unaire(&mut self) -> Result<E> {
        if self.op("-") {
            return Ok(match self.unaire()? {
                E::Lit(Val::Num(n)) => E::Lit(Val::Num(Nb {
                    v: -n.v,
                    txt: None,
                    ..n
                })),
                e => E::Neg(Box::new(e)),
            });
        }
        if self.op("+") {
            return self.unaire();
        }
        let Some(l) = self.l.get(self.i).cloned() else {
            bail!("The expression is malformed.");
        };
        self.i += 1;
        Ok(match l {
            L::Nb(s) => {
                let mut n =
                    Nb::lire(&s).ok_or_else(|| anyhow::anyhow!("The number {s} is invalid."))?;
                n.txt = None;
                E::Lit(Val::Num(n))
            }
            L::Txt(s) => E::Lit(Val::Txt(s)),
            L::Cite(s) => E::Champ(s),
            L::Op("(") => {
                let e = self.ou()?;
                if !self.op(")") {
                    bail!("The expression is malformed. Expected ).");
                }
                e
            }
            L::Nom(n) => {
                if self.op("(") {
                    let nom = n.to_lowercase();
                    if !fonction_connue(&nom) {
                        bail!("The '{n}' function is unsupported or undefined.");
                    }
                    E::Appel(nom, self.args()?)
                } else {
                    match n.to_lowercase().as_str() {
                        "true" => E::Lit(Val::Bool(true)),
                        "false" => E::Lit(Val::Bool(false)),
                        "null" => E::Lit(Val::Nul),
                        _ => E::Champ(n),
                    }
                }
            }
            L::Op(_) => bail!("The expression is malformed."),
        })
    }

    fn args(&mut self) -> Result<Vec<E>> {
        let mut v = Vec::new();
        if self.op(")") {
            return Ok(v);
        }
        loop {
            v.push(self.ou()?);
            if self.op(")") {
                return Ok(v);
            }
            if !self.op(",") {
                bail!("The expression is malformed. Expected ).");
            }
        }
    }
}

/// Analyse une expression complete et controle ses types.
pub fn analyser(s: &str) -> Result<E> {
    let mut a = A { l: lexer(s)?, i: 0 };
    let e = a.ou()?;
    if a.i < a.l.len() {
        bail!("The expression is malformed.");
    }
    typer(&e)?;
    Ok(e)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum T {
    Nb,
    Txt,
    Bool,
    Nul,
    Tout,
}

/// Type connu a l'analyse ; les erreurs de type sont celles de Splunk.
pub fn typer(e: &E) -> Result<T> {
    Ok(match e {
        E::Lit(Val::Num(_)) => T::Nb,
        E::Lit(Val::Txt(_)) => T::Txt,
        E::Lit(Val::Bool(_)) => T::Bool,
        E::Lit(_) => T::Nul,
        E::Champ(_) => T::Tout,
        E::Non(x) => {
            if matches!(typer(x)?, T::Nb | T::Txt) {
                bail!("Type checking failed. 'NOT' only takes boolean arguments.");
            }
            T::Bool
        }
        E::Neg(x) => {
            if matches!(typer(x)?, T::Txt | T::Bool) {
                bail!("Type checking failed. '-' only takes numbers.");
            }
            T::Nb
        }
        E::Dans(x, l) => {
            typer(x)?;
            for v in l {
                typer(v)?;
            }
            T::Bool
        }
        E::Bin(o, a, b) => {
            let (ta, tb) = (typer(a)?, typer(b)?);
            let melange = matches!((ta, tb), (T::Nb, T::Txt) | (T::Txt, T::Nb));
            match *o {
                "AND" | "OR" | "XOR" => {
                    if [ta, tb].iter().any(|t| matches!(t, T::Nb | T::Txt)) {
                        bail!("Type checking failed. '{o}' only takes boolean arguments.");
                    }
                    T::Bool
                }
                "-" | "*" | "/" | "%" => {
                    if [ta, tb].iter().any(|t| matches!(t, T::Txt | T::Bool)) {
                        bail!("Type checking failed. '{o}' only takes numbers.");
                    }
                    T::Nb
                }
                "+" => {
                    if melange || ta == T::Bool || tb == T::Bool {
                        bail!("Type checking failed. '+' only takes two strings or two numbers.");
                    }
                    if ta == T::Tout {
                        tb
                    } else {
                        ta
                    }
                }
                "." => T::Txt,
                _ => {
                    if melange {
                        bail!("Type checking failed. The '{o}' operator received different types.");
                    }
                    T::Bool
                }
            }
        }
        E::Appel(f, args) => {
            let t = args.iter().map(typer).collect::<Result<Vec<_>>>()?;
            if !arguments_valides(f, args, &t) {
                bail!("The arguments to the '{f}' function are invalid.");
            }
            match f.as_str() {
                "isnull" | "isnotnull" | "isnum" | "isint" | "isstr" | "isbool" | "ismv"
                | "like" | "match" | "cidrmatch" | "searchmatch" | "in" | "json_valid" | "true"
                | "false" => T::Bool,
                "null" => T::Nul,
                "if" => {
                    if t[1] == t[2] {
                        t[1]
                    } else {
                        T::Tout
                    }
                }
                "len" | "abs" | "round" | "ceil" | "ceiling" | "floor" | "sqrt" | "pow" | "exp"
                | "ln" | "log" | "pi" | "exact" | "sigfig" | "now" | "time" | "random"
                | "mvcount" | "mvfind" | "tonumber" | "strptime" | "relative_time" | "sum"
                | "avg" => T::Nb,
                "lower" | "upper" | "substr" | "trim" | "ltrim" | "rtrim" | "replace"
                | "tostring" | "strftime" | "urldecode" | "md5" | "sha1" | "sha256" | "sha512"
                | "printf" | "typeof" => T::Txt,
                _ => T::Tout,
            }
        }
    })
}

fn arguments_valides(f: &str, args: &[E], t: &[T]) -> bool {
    let n = args.len();
    let nb = |i: usize| {
        t.get(i)
            .is_none_or(|t| matches!(t, T::Nb | T::Tout | T::Nul))
    };
    let tx = |i: usize| {
        t.get(i)
            .is_none_or(|t| matches!(t, T::Txt | T::Tout | T::Nul))
    };
    let bo = |i: usize| t.get(i).is_none_or(|t| matches!(t, T::Bool | T::Tout));
    match f {
        "if" => n == 3 && bo(0),
        "case" | "validate" => n >= 2 && n % 2 == 0 && (0..n).step_by(2).all(bo),
        "now" | "time" | "random" | "pi" | "null" | "true" | "false" => n == 0,
        "abs" | "ceil" | "ceiling" | "floor" | "sqrt" | "exp" | "ln" | "sin" | "cos" | "tan"
        | "asin" | "acos" | "atan" | "sinh" | "cosh" | "tanh" | "asinh" | "acosh" | "atanh"
        | "sigfig" | "bit_not" => n == 1 && nb(0),
        "round" | "log" => (1..=2).contains(&n) && nb(0) && nb(1),
        "pow" | "atan2" | "hypot" | "bit_shift_left" | "bit_shift_right" => {
            n == 2 && nb(0) && nb(1)
        }
        "sum" | "avg" => n >= 1 && (0..n).all(nb),
        "bit_and" | "bit_or" | "bit_xor" => n >= 2 && (0..n).all(nb),
        "lower" | "upper" | "urldecode" | "md5" | "sha1" | "sha256" | "sha512" => n == 1 && tx(0),
        "len" => n == 1 && tx(0),
        "substr" => (2..=3).contains(&n) && tx(0) && nb(1) && nb(2),
        "trim" | "ltrim" | "rtrim" => (1..=2).contains(&n) && tx(0) && tx(1),
        "replace" => n == 3 && tx(0) && tx(1) && tx(2),
        "split" | "match" | "like" | "cidrmatch" => n == 2 && tx(0) && tx(1),
        "strftime" => n == 2 && nb(0) || n == 2 && matches!(t[0], T::Txt),
        "strptime" => n == 2 && tx(1),
        "relative_time" => n == 2 && nb(0) && tx(1),
        "tonumber" => {
            // Un texte constant qui n'est pas un nombre est refuse d'emblee.
            (1..=2).contains(&n)
                && nb(1)
                && match (&args[0], args.get(1)) {
                    (E::Lit(Val::Txt(s)), None) => Nb::lire(s).is_some(),
                    _ => t[0] != T::Bool,
                }
        }
        "tostring" | "json_array_to_mv" | "mv_to_json_array" => (1..=2).contains(&n),
        "mvcount" => n == 1 && t[0] != T::Nul,
        "mvappend" => n >= 1 && !t.contains(&T::Nul),
        "mvindex" => (2..=3).contains(&n) && nb(1) && nb(2),
        "mvjoin" | "mvfind" => n == 2 && tx(1),
        "mvrange" => (2..=3).contains(&n) && nb(0) && nb(1),
        "mvzip" => (2..=3).contains(&n),
        "mvmap" => (2..=3).contains(&n),
        "nullif" => n == 2,
        "commands" => n == 1 && t[0] == T::Txt,
        "json_object" => n % 2 == 0,
        "json_set" | "json_append" | "json_extend" => n >= 3 && n % 2 == 1,
        "json_array" => true,
        "in" | "json_extract" | "json_extract_exact" | "printf" | "max" | "min" | "coalesce" => {
            n >= 1
        }
        "spath" => n == 2,
        _ => n == 1,
    }
}

/// `pi()` n'a que onze decimales chez Splunk.
#[allow(clippy::approx_constant)]
const PI_DE_SPLUNK: f64 = 3.14159265358;

const FONCTIONS: &str = " abs acos acosh asin asinh atan atan2 atanh avg bit_and bit_not bit_or bit_shift_left \
bit_shift_right bit_xor case ceil ceiling cidrmatch coalesce commands cos cosh exact exp false floor hypot if in \
isbool isint ismv isnotnull isnull isnum isstr json_append json_array json_array_to_mv json_extend json_extract \
json_extract_exact json_keys json_object json_set json_valid len like ln log lower ltrim match max md5 min \
mv_to_json_array mvappend mvcount mvdedup mvfilter mvfind mvindex mvjoin mvmap mvrange mvsort mvzip now null \
nullif pi pow printf random relative_time replace round rtrim searchmatch sha1 sha256 sha512 sigfig sin sinh \
spath split sqrt strftime strptime substr sum tan tanh time tonumber tostring trim true typeof upper urldecode \
validate ";

fn fonction_connue(f: &str) -> bool {
    FONCTIONS.contains(&format!(" {f} "))
}

/// Expression reguliere (syntaxe PCRE), compilee une seule fois.
pub fn regex(motif: &str) -> Result<Rc<fancy_regex::Regex>> {
    thread_local! {
        static CACHE: RefCell<HashMap<String, Rc<fancy_regex::Regex>>> = RefCell::new(HashMap::new());
    }
    CACHE.with(|c| {
        if let Some(r) = c.borrow().get(motif) {
            return Ok(r.clone());
        }
        let r = fancy_regex::Regex::new(motif)
            .map_err(|e| anyhow::anyhow!("The regex '{motif}' is invalid. {e}"))?;
        // Un clone d'expression perdrait sa memoire de travail.
        let r = Rc::new(r);
        c.borrow_mut().insert(motif.to_string(), r.clone());
        Ok(r)
    })
}

/// `\1` d'un remplacement devient `${1}`.
pub fn remplacement(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match (c, it.peek()) {
            ('\\', Some(d)) if d.is_ascii_digit() => {
                out += &format!("${{{d}}}");
                it.next();
            }
            ('$', _) => out += "$$",
            _ => out.push(c),
        }
    }
    out
}

impl E {
    /// Ajoute a `lus` les champs lus. Faux si l'expression peut tous les lire.
    pub fn lus(&self, lus: &mut HashSet<String>) -> bool {
        let mut tous = |l: &[E]| l.iter().all(|e| e.lus(lus));
        match self {
            E::Lit(_) => true,
            E::Champ(c) => {
                lus.insert(c.clone());
                true
            }
            E::Non(e) | E::Neg(e) => e.lus(lus),
            E::Bin(_, a, b) => a.lus(lus) && b.lus(lus),
            E::Dans(e, l) => tous(l) && e.lus(lus),
            E::Appel(f, l) => f != "searchmatch" && tous(l),
        }
    }

    /// Valeur de verite : une valeur nulle est fausse.
    pub fn vrai(&self, l: &Ligne) -> bool {
        matches!(self.calc(l), Val::Bool(true))
    }

    pub fn calc(&self, l: &Ligne) -> Val {
        match self {
            E::Lit(v) => v.clone(),
            E::Champ(n) => l.get(n).map_or(Val::Nul, Val::du_champ),
            E::Non(x) => Val::Bool(!x.vrai(l)),
            E::Neg(x) => match x.calc(l).nombre() {
                Some(n) => Val::Num(Nb {
                    v: -n.v,
                    txt: None,
                    ..n
                }),
                None => Val::Nul,
            },
            E::Dans(x, liste) => {
                let v = x.calc(l);
                Val::Bool(
                    liste
                        .iter()
                        .any(|y| cmp("==", &v, &y.calc(l)) == Some(true)),
                )
            }
            E::Bin("AND", a, b) => Val::Bool(a.vrai(l) && b.vrai(l)),
            E::Bin("OR", a, b) => Val::Bool(a.vrai(l) || b.vrai(l)),
            E::Bin("XOR", a, b) => Val::Bool(a.vrai(l) != b.vrai(l)),
            E::Bin(".", a, b) => match (a.calc(l), b.calc(l)) {
                (Val::Nul | Val::Mv(_), _) | (_, Val::Nul | Val::Mv(_)) => Val::Nul,
                (x, y) => Val::Txt(x.texte() + &y.texte()),
            },
            E::Bin(o @ ("+" | "-" | "*" | "/" | "%"), a, b) => arith(o, a.calc(l), b.calc(l)),
            E::Bin(o, a, b) => Val::Bool(cmp(o, &a.calc(l), &b.calc(l)).unwrap_or(false)),
            E::Appel(f, args) => appel(f, args, l),
        }
    }

    pub fn champs(&self, out: &mut Vec<String>) {
        match self {
            E::Champ(c) => out.push(c.clone()),
            E::Non(a) | E::Neg(a) => a.champs(out),
            E::Bin(_, a, b) => {
                a.champs(out);
                b.champs(out);
            }
            E::Dans(a, v) => {
                a.champs(out);
                v.iter().for_each(|e| e.champs(out));
            }
            E::Appel(_, v) => v.iter().for_each(|e| e.champs(out)),
            E::Lit(_) => {}
        }
    }
}

fn arith(o: &str, a: Val, b: Val) -> Val {
    let (x, y) = match (&a, &b) {
        // Un texte qui n'est pas un nombre se concatene avec « + ».
        (Val::Txt(x), Val::Txt(y)) if o == "+" => return Val::Txt(format!("{x}{y}")),
        (Val::Num(x), Val::Num(y)) => (x, y),
        _ => return Val::Nul,
    };
    let v = match o {
        "+" => x.v + y.v,
        "-" => x.v - y.v,
        "*" => x.v * y.v,
        "/" => x.v / y.v,
        _ if y.v < 0.0 => return Val::Nul,
        _ => x.v - y.v * (x.v / y.v).floor(),
    };
    if !v.is_finite() {
        return Val::Nul;
    }
    Val::Num(if matches!(o, "+" | "-") {
        match min_opt(x.dec, y.dec) {
            Some(d) => Nb::avec(v, d),
            None => Nb::exact(v),
        }
    } else {
        Nb::significatif(v, min_opt(x.chiffres(), y.chiffres()))
    })
}

/// Compare deux valeurs ; `None` si l'une est nulle ou d'un autre type.
fn cmp(o: &str, a: &Val, b: &Val) -> Option<bool> {
    if let Val::Mv(l) = a {
        let egal = l
            .iter()
            .any(|x| cmp("==", &Val::txt(x).du_champ(), b) == Some(true));
        return match o {
            "==" => Some(egal),
            "!=" => Some(!egal),
            _ => Some(
                l.iter()
                    .any(|x| cmp(o, &Val::txt(x).du_champ(), b) == Some(true)),
            ),
        };
    }
    if matches!(b, Val::Mv(_)) {
        let miroir = match o {
            "<" => ">",
            ">" => "<",
            "<=" => ">=",
            ">=" => "<=",
            o => o,
        };
        return cmp(miroir, b, a);
    }
    let ordre = match (a, b) {
        (Val::Nul, _) | (_, Val::Nul) => return None,
        (Val::Num(x), Val::Num(y)) => x.v.partial_cmp(&y.v)?,
        (Val::Bool(x), Val::Bool(y)) => x.cmp(y),
        (Val::Txt(x), Val::Txt(y)) => x.cmp(y),
        // Champ numerique contre texte : comparaison de textes. Champ
        // textuel contre nombre : sans reponse.
        (Val::Num(x), Val::Txt(y)) if x.txt.is_some() || Nb::lire(y).is_some() => x.texte().cmp(y),
        (Val::Txt(x), Val::Num(y)) if y.txt.is_some() || Nb::lire(x).is_some() => x.cmp(&y.texte()),
        _ => return None,
    };
    Some(match o {
        "==" => ordre.is_eq(),
        "!=" => ordre.is_ne(),
        "<" => ordre.is_lt(),
        "<=" => ordre.is_le(),
        ">" => ordre.is_gt(),
        _ => ordre.is_ge(),
    })
}

fn like(texte: &str, motif: &str) -> bool {
    let mut re = String::from("(?s)^");
    for c in motif.chars() {
        match c {
            '%' => re += ".*",
            '_' => re.push('.'),
            c => re += &regex::escape(&c.to_string()),
        }
    }
    regex(&(re + "$")).is_ok_and(|r| r.is_match(texte).unwrap_or(false))
}

pub fn cidr(bloc: &str, ip: &str) -> Option<bool> {
    let (reseau, bits) = bloc.split_once('/')?;
    let (r, i): (std::net::IpAddr, std::net::IpAddr) =
        (reseau.trim().parse().ok()?, ip.trim().parse().ok()?);
    let bits: u32 = bits.trim().parse().ok()?;
    let nombre = |a: std::net::IpAddr| match a {
        std::net::IpAddr::V4(a) => (u128::from(u32::from(a)) << 96, 32),
        std::net::IpAddr::V6(a) => (u128::from(a), 128),
    };
    let ((r, lr), (i, li)) = (nombre(r), nombre(i));
    if lr != li || bits > lr {
        return Some(false);
    }
    Some(bits == 0 || (r ^ i) >> (128 - bits) == 0)
}

fn milliers(v: f64) -> String {
    let s = court(arrondir(v.abs(), 2));
    let (ent, frac) = s.split_once('.').unwrap_or((s.as_str(), ""));
    let mut out = String::new();
    for (i, c) in ent.chars().enumerate() {
        if i > 0 && (ent.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if !frac.is_empty() {
        out += &format!(".{frac}");
    }
    if v < 0.0 {
        format!("-{out}")
    } else {
        out
    }
}

fn duree(v: f64) -> String {
    let s = v.abs().floor() as i64;
    let mut out = String::from(if v < 0.0 { "-" } else { "" });
    if s >= 86400 {
        out += &format!("{}+", s / 86400);
    }
    out += &format!("{:02}:{:02}:{:02}", s % 86400 / 3600, s % 3600 / 60, s % 60);
    let frac = court(arrondir(v.abs().fract(), 6));
    out + frac.strip_prefix('0').unwrap_or("")
}

fn json_de(v: &Val) -> J {
    match v {
        Val::Nul => J::Nul,
        Val::Bool(b) => J::Bool(*b),
        Val::Num(n) => J::Num(n.texte()),
        Val::Txt(s) => J::lire(s)
            .filter(|j| matches!(j, J::Obj(_) | J::Tab(_)))
            .unwrap_or_else(|| J::Txt(s.clone())),
        Val::Mv(l) => J::Tab(l.iter().map(|s| J::Txt(s.clone())).collect()),
    }
}

fn val_de(j: &J) -> Val {
    match j {
        J::Nul => Val::Nul,
        J::Bool(b) => Val::txt(if *b { "True" } else { "False" }),
        J::Num(n) => Nb::lire(n).map_or(Val::Nul, Val::Num),
        j => Val::Txt(j.texte()),
    }
}

/// `printf` du C, limite aux conversions de Splunk.
fn printf(format: &str, args: &[Val]) -> Option<String> {
    let mut out = String::new();
    let mut a = args.iter();
    let mut it = format.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        if it.peek() == Some(&'%') {
            it.next();
            out.push('%');
            continue;
        }
        let mut drapeaux = String::new();
        while let Some(c) = it.next_if(|c| "-+ 0#'".contains(*c)) {
            drapeaux.push(c);
        }
        let mut taille = |it: &mut std::iter::Peekable<std::str::Chars>| -> Option<usize> {
            if it.next_if_eq(&'*').is_some() {
                return a.next().and_then(Val::f64).map(|v| v as usize);
            }
            let mut n = String::new();
            while let Some(c) = it.next_if(char::is_ascii_digit) {
                n.push(c);
            }
            n.parse().ok()
        };
        let largeur = taille(&mut it).unwrap_or(0);
        let precision = if it.next_if_eq(&'.').is_some() {
            Some(taille(&mut it).unwrap_or(0))
        } else {
            None
        };
        while it.next_if(|c| "hlLqjzt".contains(*c)).is_some() {}
        let conv = it.next()?;
        let v = a.next().cloned().unwrap_or(Val::Nul);
        let n = v.f64();
        let corps = match conv {
            'd' | 'i' | 'u' => format!("{}", n? as i64),
            'f' | 'F' => format!("{:.*}", precision.unwrap_or(6), n?),
            'e' | 'E' => {
                let s = format!("{:.*e}", precision.unwrap_or(6), n?);
                let (m, x) = s.split_once('e')?;
                let x: i32 = x.parse().ok()?;
                let s = format!("{m}e{}{:02}", if x < 0 { '-' } else { '+' }, x.abs());
                if conv == 'E' {
                    s.to_uppercase()
                } else {
                    s
                }
            }
            'g' | 'G' => {
                let n = n?;
                let p = precision.unwrap_or(6).max(1) as i32;
                court(Nb::significatif(n, Some(p)).texte().parse().unwrap_or(n))
            }
            'x' => format!(
                "{}{:x}",
                if drapeaux.contains('#') { "0x" } else { "" },
                n? as i64
            ),
            'X' => format!(
                "{}{:X}",
                if drapeaux.contains('#') { "0X" } else { "" },
                n? as i64
            ),
            'o' => format!("{:o}", n? as i64),
            'c' => v.texte().chars().take(1).collect(),
            's' | 'z' => v
                .texte()
                .chars()
                .take(precision.unwrap_or(usize::MAX))
                .collect(),
            _ => return None,
        };
        let nombre = !"csz".contains(conv);
        let corps = match drapeaux.chars().find(|c| "+ ".contains(*c)) {
            Some(s) if nombre && !corps.starts_with('-') => format!("{s}{corps}"),
            _ => corps,
        };
        let manque = largeur.saturating_sub(corps.chars().count());
        out += &match () {
            _ if drapeaux.contains('-') => corps + &" ".repeat(manque),
            _ if drapeaux.contains('0') && nombre => {
                let (s, c) = corps.split_at(usize::from(corps.starts_with(['-', '+', ' '])));
                format!("{s}{}{c}", "0".repeat(manque))
            }
            _ => " ".repeat(manque) + &corps,
        };
    }
    Some(out)
}

fn hexa(octets: &[u8]) -> String {
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

/// Complete un message pour MD5 et SHA-1.
fn completer(m: &[u8], gros: bool) -> Vec<u8> {
    let mut v = m.to_vec();
    let bits = (m.len() as u64) * 8;
    v.push(0x80);
    while v.len() % 64 != 56 {
        v.push(0);
    }
    v.extend(if gros {
        bits.to_be_bytes()
    } else {
        bits.to_le_bytes()
    });
    v
}

fn md5(m: &[u8]) -> String {
    const R: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    let k: Vec<u32> = (0..64)
        .map(|i| ((f64::from(i) + 1.0).sin().abs() * 4294967296.0) as u32)
        .collect();
    let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for bloc in completer(m, false).chunks(64) {
        let w: Vec<u32> = bloc
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), 7 * i % 16),
            };
            let t = a.wrapping_add(f).wrapping_add(k[i]).wrapping_add(w[g]);
            (a, d, c) = (d, c, b);
            b = b.wrapping_add(t.rotate_left(R[i / 16 * 4 + i % 4]));
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }
    hexa(&h.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>())
}

fn sha1(m: &[u8]) -> String {
    let mut h = [
        0x67452301u32,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    ];
    for bloc in completer(m, true).chunks(64) {
        let mut w: Vec<u32> = bloc
            .chunks(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        for i in 16..80 {
            w.push((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1));
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, x) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A827999),
                1 => (b ^ c ^ d, 0x6ED9EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*x);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    hexa(&h.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>())
}

fn aleatoire() -> f64 {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    f64::from(u32::from_le_bytes(b) >> 1)
}

fn texte_ou_nul(v: Val, f: impl Fn(&str) -> String) -> Val {
    match v {
        Val::Nul => Val::Nul,
        Val::Mv(l) => Val::Mv(l.iter().map(|s| f(s)).collect()),
        v => Val::Txt(f(&v.texte())),
    }
}

fn appel(f: &str, args: &[E], l: &Ligne) -> Val {
    // Fonctions qui ne calculent pas tous leurs arguments.
    match f {
        "if" => return args[if args[0].vrai(l) { 1 } else { 2 }].calc(l),
        "case" => {
            return args
                .chunks(2)
                .find(|p| p[0].vrai(l))
                .map_or(Val::Nul, |p| p[1].calc(l));
        }
        "validate" => {
            return args
                .chunks(2)
                .find(|p| !p[0].vrai(l))
                .map_or(Val::Nul, |p| p[1].calc(l));
        }
        "coalesce" => {
            return args
                .iter()
                .map(|a| a.calc(l))
                .find(|v| !v.est_nul())
                .unwrap_or(Val::Nul)
        }
        "searchmatch" => {
            if !l.contains_key("_raw") {
                return Val::Bool(true);
            }
            let q = args[0].calc(l).texte();
            return Val::Bool(recherche::analyser(&q).is_ok_and(|r| r.accepte(l)));
        }
        "mvmap" | "mvfilter" => {
            let corps = &args[args.len() - 1];
            let mut noms = Vec::new();
            args[0].champs(&mut noms);
            let Some(nom) = noms.first() else {
                return if f == "mvmap" {
                    corps.calc(l)
                } else {
                    Val::Nul
                };
            };
            let source = if f == "mvmap" {
                args[0].calc(l)
            } else {
                l.get(nom).cloned().unwrap_or(Val::Nul)
            };
            let mut ligne = l.clone();
            let mut out = Vec::new();
            for v in source.valeurs() {
                ligne.insert(nom.clone(), Val::txt(&v));
                if f == "mvmap" {
                    out.extend(corps.calc(&ligne).valeurs());
                } else if corps.vrai(&ligne) {
                    out.push(v);
                }
            }
            return Val::liste(out);
        }
        _ => {}
    }
    let v: Vec<Val> = args.iter().map(|a| a.calc(l)).collect();
    let nul = Val::Nul;
    let a = v.first().unwrap_or(&nul);
    let n = |i: usize| v.get(i).and_then(Val::f64);
    // Fonction numerique dont le resultat garde les chiffres de l'argument.
    let sig = |g: &dyn Fn(f64) -> f64| match a.nombre() {
        Some(x) if g(x.v).is_finite() => Val::Num(Nb::significatif(g(x.v), x.chiffres())),
        _ => Val::Nul,
    };
    let entier = |g: &dyn Fn(f64) -> f64| n(0).map_or(Val::Nul, |x| Val::nb(g(x)));
    let bits = |g: &dyn Fn(u64, u64) -> u64| {
        let l: Option<Vec<u64>> = v.iter().map(|x| x.f64().map(|x| x as u64)).collect();
        l.and_then(|l| l.into_iter().reduce(g))
            .map_or(Val::Nul, |x| Val::nb((x & ((1 << 53) - 1)) as f64))
    };
    let hache = |g: &dyn Fn(&[u8]) -> String| {
        if a.est_nul() {
            Val::Nul
        } else {
            Val::Txt(g(a.texte().as_bytes()))
        }
    };
    let modif_json = |ajouter: bool, etendre: bool| {
        let Some(mut j) = J::lire(&a.texte()) else {
            return Val::Nul;
        };
        for p in v[1..].chunks(2) {
            match json_de(&p[1]) {
                J::Tab(l) if etendre => l
                    .into_iter()
                    .for_each(|x| j.affecter(&p[0].texte(), x, true)),
                x => j.affecter(&p[0].texte(), x, ajouter),
            }
        }
        Val::Txt(j.ecrire())
    };

    match f {
        "true" => Val::Bool(true),
        "false" => Val::Bool(false),
        "null" => Val::Nul,
        "now" => Val::nb(temps::maintenant()),
        "time" => Val::Num(Nb::avec(
            chrono::Utc::now().timestamp_micros() as f64 / 1e6,
            6,
        )),
        "random" => Val::nb(aleatoire()),
        "pi" => Val::Num(Nb::avec(PI_DE_SPLUNK, 11)),
        "isnull" => Val::Bool(a.est_nul()),
        "isnotnull" => Val::Bool(!a.est_nul()),
        "isnum" => Val::Bool(matches!(a, Val::Num(_))),
        "isint" => Val::Bool(matches!(a, Val::Num(x) if x.v.fract() == 0.0)),
        // Un champ numerique est aussi un texte.
        "isstr" => Val::Bool(match a {
            Val::Txt(_) => true,
            Val::Num(_) => matches!(args[0], E::Champ(_)),
            _ => false,
        }),
        "isbool" => Val::Bool(matches!(a, Val::Bool(_))),
        "ismv" => Val::Bool(matches!(a, Val::Mv(_))),
        "typeof" => Val::txt(match a {
            Val::Nul => "Invalid",
            Val::Bool(_) => "Bool",
            Val::Txt(_) => "String",
            Val::Num(_) => "Number",
            Val::Mv(_) => "Multivalue",
        }),
        "abs" => a.nombre().map_or(Val::Nul, |x| {
            Val::Num(Nb {
                v: x.v.abs(),
                txt: None,
                ..x
            })
        }),
        "ceil" | "ceiling" => entier(&f64::ceil),
        "floor" => entier(&f64::floor),
        "round" => match (a.nombre(), n(1).unwrap_or(0.0) as i32) {
            (Some(x), d) if d > 0 => Val::Num(Nb::avec(arrondir(x.v, d), d)),
            (Some(x), d) => Val::nb(arrondir(x.v, d)),
            _ => Val::Nul,
        },
        "exact" => match a {
            Val::Num(x) => Val::Num(Nb {
                dec: None,
                ..x.clone()
            }),
            _ => Val::Nul,
        },
        "sigfig" => a.nombre().map_or(Val::Nul, |x| {
            // Arrondi aux chiffres significatifs, zeros compris (1110).
            match x.dec {
                Some(d) if d < 0 => Val::nb(arrondir(x.v, d)),
                _ => Val::Num(x),
            }
        }),
        "sqrt" => sig(&f64::sqrt),
        "exp" => sig(&f64::exp),
        "ln" => sig(&f64::ln),
        "log" => {
            let base = if args.len() > 1 { n(1) } else { Some(10.0) };
            match base {
                Some(10.0) => sig(&f64::log10),
                Some(2.0) => sig(&f64::log2),
                Some(b) => sig(&|x| x.ln() / b.ln()),
                None => Val::Nul,
            }
        }
        "sin" => sig(&f64::sin),
        "cos" => sig(&f64::cos),
        "tan" => sig(&f64::tan),
        "asin" => sig(&f64::asin),
        "acos" => sig(&f64::acos),
        "atan" => sig(&f64::atan),
        "sinh" => sig(&f64::sinh),
        "cosh" => sig(&f64::cosh),
        "tanh" => sig(&f64::tanh),
        "asinh" => sig(&f64::asinh),
        "acosh" => sig(&f64::acosh),
        "atanh" => sig(&f64::atanh),
        "pow" | "atan2" | "hypot" => match (v[0].nombre(), v[1].nombre()) {
            (Some(x), Some(y)) => {
                let r = match f {
                    "pow" => x.v.powf(y.v),
                    "atan2" => x.v.atan2(y.v),
                    _ => x.v.hypot(y.v),
                };
                if r.is_finite() {
                    Val::Num(Nb::significatif(r, min_opt(x.chiffres(), y.chiffres())))
                } else {
                    Val::Nul
                }
            }
            _ => Val::Nul,
        },
        "bit_and" => bits(&|a, b| a & b),
        "bit_or" => bits(&|a, b| a | b),
        "bit_xor" => bits(&|a, b| a ^ b),
        "bit_shift_left" => bits(&|a, b| a.checked_shl(b as u32).unwrap_or(0)),
        "bit_shift_right" => bits(&|a, b| a.checked_shr(b as u32).unwrap_or(0)),
        "bit_not" => n(0).map_or(Val::Nul, |x| {
            Val::nb((!(x as u64) & ((1 << 53) - 1)) as f64)
        }),
        "max" | "min" => {
            let mut liste: Vec<Val> = Vec::new();
            for x in &v {
                match x {
                    Val::Nul => {}
                    Val::Mv(l) => liste.extend(l.iter().map(|s| Val::txt(s).du_champ())),
                    x => liste.push(x.clone()),
                }
            }
            // Un texte constant l'emporte sur tout nombre, meme "5".
            liste.sort_by(|x, y| match (x, y) {
                (Val::Num(a), Val::Num(b)) => a.v.total_cmp(&b.v),
                (Val::Num(_), _) => std::cmp::Ordering::Less,
                (_, Val::Num(_)) => std::cmp::Ordering::Greater,
                _ => x.texte().cmp(&y.texte()),
            });
            if f == "max" {
                liste.pop()
            } else {
                liste.into_iter().next()
            }
            .unwrap_or(Val::Nul)
        }
        "sum" | "avg" => {
            let l: Vec<f64> = v.iter().filter_map(Val::f64).collect();
            let s: f64 = l.iter().sum();
            if l.is_empty() {
                Val::Nul
            } else {
                Val::nb(if f == "sum" { s } else { s / l.len() as f64 })
            }
        }
        "len" => match a {
            Val::Nul | Val::Mv(_) => Val::Nul,
            a => Val::nb(a.texte().chars().count() as f64),
        },
        "lower" => texte_ou_nul(a.clone(), str::to_lowercase),
        "upper" => texte_ou_nul(a.clone(), str::to_uppercase),
        "urldecode" => texte_ou_nul(a.clone(), |s| {
            let b = s.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < b.len() {
                match (
                    b[i],
                    s.get(i + 1..i + 3)
                        .and_then(|h| u8::from_str_radix(h, 16).ok()),
                ) {
                    (b'%', Some(c)) => {
                        out.push(c);
                        i += 2;
                    }
                    (b'+', _) => out.push(b' '),
                    (c, _) => out.push(c),
                }
                i += 1;
            }
            String::from_utf8_lossy(&out).into_owned()
        }),
        "trim" | "ltrim" | "rtrim" => {
            let jeu: Vec<char> = v.get(1).map_or(" \t".into(), Val::texte).chars().collect();
            texte_ou_nul(a.clone(), |s| {
                let s = if f == "rtrim" {
                    s
                } else {
                    s.trim_start_matches(&jeu[..])
                };
                if f == "ltrim" {
                    s
                } else {
                    s.trim_end_matches(&jeu[..])
                }
                .to_string()
            })
        }
        "substr" => match (a, n(1)) {
            (Val::Nul | Val::Mv(_), _) | (_, None) => Val::Nul,
            (_, Some(_)) if n(2).is_some_and(|x| x.fract() != 0.0) => Val::Nul,
            (a, Some(d)) => {
                let c: Vec<char> = a.texte().chars().collect();
                let d = if d < 0.0 {
                    (c.len() as f64 + d).max(0.0)
                } else {
                    (d - 1.0).max(0.0)
                } as usize;
                let long = n(2).map_or(usize::MAX, |x| x.max(0.0) as usize);
                Val::Txt(c.into_iter().skip(d).take(long).collect())
            }
        },
        "replace" => match regex(&v[1].texte()) {
            Ok(re) if !v[1].est_nul() && !v[2].est_nul() => {
                let par = remplacement(&v[2].texte());
                texte_ou_nul(a.clone(), |s| re.replace_all(s, par.as_str()).into_owned())
            }
            _ => Val::Nul,
        },
        "match" => match regex(&v[1].texte()) {
            Ok(re) => Val::Bool(a.valeurs().iter().any(|s| re.is_match(s).unwrap_or(false))),
            Err(_) => Val::Bool(false),
        },
        "like" => Val::Bool(a.valeurs().iter().any(|s| like(s, &v[1].texte()))),
        "cidrmatch" => Val::Bool(
            v[1].valeurs()
                .iter()
                .any(|ip| cidr(&a.texte(), ip) == Some(true)),
        ),
        "in" => Val::Bool(v[1..].iter().any(|x| cmp("==", a, x) == Some(true))),
        "nullif" => {
            if cmp("==", a, &v[1]) == Some(true) {
                Val::Nul
            } else {
                a.clone()
            }
        }
        "tostring" => match (a, v.get(1).map(|x| x.texte())) {
            (Val::Nul, _) => Val::txt("Null"),
            (a, Some(m)) => match (a.f64(), m.as_str()) {
                (Some(x), "hex") => Val::Txt(format!("0x{:X}", x as i64)),
                (Some(x), "commas") => Val::Txt(milliers(x)),
                (Some(x), "duration") => Val::Txt(duree(x)),
                (None, _) => Val::Nul,
                _ => Val::Txt(a.texte()),
            },
            (a, None) => Val::Txt(a.texte()),
        },
        "tonumber" => match n(1).unwrap_or(10.0) as u32 {
            // `09` devient `9`, `1.50` garde ses decimales.
            10 => a.nombre().map_or(Val::Nul, |x| {
                Val::Num(if x.dec.is_none() { Nb::exact(x.v) } else { x })
            }),
            b @ 2..=36 => {
                let t = a.texte();
                let t = if b == 16 {
                    t.trim_start_matches("0x").trim_start_matches("0X")
                } else {
                    &t
                };
                i64::from_str_radix(t, b).map_or(Val::Nul, |x| Val::nb(x as f64))
            }
            _ => Val::Nul,
        },
        "strftime" => n(0)
            .and_then(|t| temps::strftime(t, &v[1].texte()))
            .map_or(Val::Nul, Val::Txt),
        "strptime" => temps::strptime(&a.texte(), &v[1].texte())
            .filter(|_| !a.est_nul())
            .map_or(Val::Nul, |t| Val::Num(Nb::avec(t, 6))),
        "relative_time" => n(0)
            .and_then(|t| temps::decaler(t, &v[1].texte()))
            .map_or(Val::Nul, |t| Val::Num(Nb::avec(t, 6))),
        "md5" => hache(&md5),
        "sha1" => hache(&sha1),
        "sha256" => hache(&|m| hexa(&<sha2::Sha256 as sha2::Digest>::digest(m))),
        "sha512" => hache(&|m| hexa(&<sha2::Sha512 as sha2::Digest>::digest(m))),
        "printf" => printf(&a.texte(), &v[1..]).map_or(Val::Nul, Val::Txt),
        "split" => {
            if a.est_nul() {
                return Val::Nul;
            }
            let (s, d) = (a.texte(), v[1].texte());
            Val::liste(if d.is_empty() {
                s.chars().map(String::from).collect()
            } else {
                s.split(&d).map(String::from).collect()
            })
        }
        "mvcount" => {
            if a.est_nul() {
                Val::Nul
            } else {
                Val::nb(a.valeurs().len() as f64)
            }
        }
        "mvappend" => Val::liste(v.iter().flat_map(Val::valeurs).collect()),
        "mvindex" => {
            let l = a.valeurs();
            let abs = |i: f64| if i < 0.0 { l.len() as f64 + i } else { i };
            let Some(d) = n(1).map(abs) else {
                return Val::Nul;
            };
            let fin = if args.len() > 2 {
                n(2).map(abs)
            } else {
                Some(d)
            };
            match fin {
                Some(e) if d >= 0.0 && e >= d => Val::liste(
                    l.iter()
                        .skip(d as usize)
                        .take((e - d) as usize + 1)
                        .cloned()
                        .collect(),
                ),
                _ => Val::Nul,
            }
        }
        "mvjoin" => {
            if a.est_nul() {
                Val::Nul
            } else {
                Val::Txt(a.valeurs().join(&v[1].texte()))
            }
        }
        "mvsort" => {
            let mut l = a.valeurs();
            l.sort();
            Val::liste(l)
        }
        "mvdedup" => {
            let mut vus = std::collections::HashSet::new();
            Val::liste(
                a.valeurs()
                    .into_iter()
                    .filter(|x| vus.insert(x.clone()))
                    .collect(),
            )
        }
        "mvfind" => regex(&v[1].texte())
            .ok()
            .and_then(|re| {
                a.valeurs()
                    .iter()
                    .position(|s| re.is_match(s).unwrap_or(false))
            })
            .map_or(Val::Nul, |i| Val::nb(i as f64)),
        "mvrange" => {
            let pas = match v.get(2) {
                None => 1.0,
                Some(p) => match p
                    .f64()
                    .or_else(|| temps::Pas::lire(&p.texte()).map(|p| p.secondes()))
                {
                    Some(p) if p != 0.0 => p,
                    _ => return Val::Nul,
                },
            };
            let (Some(mut x), Some(fin)) = (n(0), n(1)) else {
                return Val::Nul;
            };
            let mut l = Vec::new();
            while (pas > 0.0 && x < fin || pas < 0.0 && x > fin) && l.len() < 100_000 {
                l.push(court(x));
                x += pas;
            }
            Val::liste(l)
        }
        "mvzip" => {
            let d = v.get(2).map_or(",".into(), Val::texte);
            Val::liste(
                a.valeurs()
                    .iter()
                    .zip(v[1].valeurs())
                    .map(|(x, y)| format!("{x}{d}{y}"))
                    .collect(),
            )
        }
        "mv_to_json_array" => {
            let typer = v.get(1).is_some_and(|x| *x == Val::Bool(true));
            let textes = a.valeurs();
            let l = textes.iter().map(|s| match J::lire(s) {
                Some(j) if typer => j,
                _ => J::Txt(s.clone()),
            });
            Val::Txt(J::Tab(l.collect()).ecrire())
        }
        "json_array_to_mv" => match J::lire(&a.texte()) {
            Some(J::Tab(l)) => Val::liste(l.iter().map(J::texte).collect()),
            _ => Val::Nul,
        },
        "json_valid" => Val::Bool(J::lire(&a.texte()).is_some()),
        "json_keys" => match J::lire(&a.texte()) {
            Some(J::Obj(o)) => {
                Val::Txt(J::Tab(o.into_iter().map(|(k, _)| J::Txt(k)).collect()).ecrire())
            }
            _ => Val::Nul,
        },
        "json_object" => Val::Txt(
            J::Obj(
                v.chunks(2)
                    .map(|p| (p[0].texte(), json_de(&p[1])))
                    .collect(),
            )
            .ecrire(),
        ),
        "json_array" => Val::Txt(J::Tab(v.iter().map(json_de).collect()).ecrire()),
        "json_set" => modif_json(false, false),
        "json_append" => modif_json(true, false),
        "json_extend" => modif_json(true, true),
        "json_extract" | "json_extract_exact" => {
            let Some(j) = J::lire(&a.texte()) else {
                return Val::Nul;
            };
            if v.len() < 2 {
                return val_de(&j);
            }
            let mut trouves: Vec<J> = Vec::new();
            for c in &v[1..] {
                let c = c.texte();
                if f == "json_extract_exact" {
                    if let J::Obj(o) = &j {
                        trouves.extend(o.iter().filter(|(k, _)| *k == c).map(|(_, v)| v.clone()));
                    }
                } else {
                    trouves.extend(j.chemin(&c).into_iter().cloned());
                }
            }
            match trouves.len() {
                0 => Val::Nul,
                1 => val_de(&trouves[0]),
                _ => Val::Txt(J::Tab(trouves).ecrire()),
            }
        }
        "spath" => {
            let (doc, chemin) = (a.texte(), v[1].texte());
            Val::liste(match J::lire(&doc) {
                Some(j) => j.chemin(&chemin).iter().map(|j| j.texte()).collect(),
                None => super::json::xml(&doc)
                    .into_iter()
                    .filter(|(c, _)| *c == chemin)
                    .map(|p| p.1)
                    .collect(),
            })
        }
        "commands" => {
            let noms = super::decouper(&a.texte()).unwrap_or_default();
            Val::liste(noms.into_iter().map(|c| c.0).collect())
        }
        _ => {
            debug_assert!(joker("*", f), "fonction sans calcul : {f}");
            Val::Nul
        }
    }
}

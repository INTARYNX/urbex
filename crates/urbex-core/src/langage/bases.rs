//! `dbxquery` et `dbxlookup`, et la traduction en SQL des commandes qui suivent
//! `dbxquery`.
//!
//! Une condition ou un calcul n'est traduit que si la base repond exactement
//! comme urbex le ferait sur les lignes lues. Tout le reste, a partir de la
//! premiere commande non traduite, se calcule ici.

use super::agregats::{verser, Accu, Arg, Axe, Cle, Plan, Reduit, Resume, F, SANS_SERIE};
use super::commandes::sur_erreur;
use super::expr::{self, cidr, E};
use super::flux::{est_reductible, reduire_avec};
use super::recherche::{self, R};
use super::temps::Unite;
use super::valeur::{Ligne, Nb, Val};
use super::{crochets, mots, Moteur, Options, Tab};
use crate::bases::sql::{litteral, nom as entre, parametres, Source};
use crate::bases::{Base, Classe, Rangee};
use crate::kvstore::KvTable;
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeSet;

/// Lignes rendues sans `maxrows`, comme DB Connect.
const MAX_LIGNES: usize = 100_000;
const DELAI: usize = 600;

/// Texte d'une colonne, tel qu'urbex le lit ; une valeur vide y est absente.
fn texte(s: &Source, champ: &str) -> Option<String> {
    Some(match s.classe(champ) {
        None => "NULL::text".into(),
        Some(Classe::Texte) => format!("nullif({}::text, '')", entre(champ)),
        Some(Classe::Autre) => return None,
        Some(_) => format!("{}::text", entre(champ)),
    })
}

fn numerique(c: Classe) -> bool {
    matches!(
        c,
        Classe::Entier | Classe::Decimal | Classe::Double | Classe::Simple
    )
}

/// Le nombre tel que la base le compare a un nombre ecrit.
fn valeur(champ: &str, c: Classe) -> String {
    match c {
        // 0.1 sur 4 octets n'est pas 0.1 : urbex compare son ecriture.
        Classe::Simple => format!("{}::text::float8", entre(champ)),
        _ => entre(champ),
    }
}

/// Ecriture SQL d'un nombre. Un entier garde tous ses chiffres.
fn nombre(n: &Nb) -> String {
    let brut = n.txt.as_deref().unwrap_or_default();
    let corps = brut.strip_prefix('-').unwrap_or(brut);
    if !corps.is_empty() && corps.bytes().all(|c| c.is_ascii_digit()) {
        brut.to_string()
    } else {
        n.court()
    }
}

/// Vrai si la colonne porte un nombre fini.
fn fini(colonne: &str, c: Classe) -> String {
    if c == Classe::Decimal {
        // Sans convertir en texte : l'echelle de `NaN` et de l'infini est nulle.
        return format!("scale({colonne}) IS NOT NULL");
    }
    format!("{colonne}::text NOT IN ('NaN', 'Infinity', '-Infinity')")
}

fn operateur(op: &str) -> Option<&'static str> {
    Some(match op {
        "=" | "==" => "=",
        "!=" => "<>",
        "<" => "<",
        "<=" => "<=",
        ">" => ">",
        ">=" => ">=",
        _ => return None,
    })
}

/// Comparaison d'une date a un texte : celle des textes. `>=` et `<` a un jour
/// entier valent autant sur la date elle-meme, ou un index peut servir.
fn comparer_date(champ: &str, op: &str, v: &str) -> String {
    let jour = v.len() == 10 && chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").is_ok();
    if jour && matches!(op, ">=" | "<") {
        return format!("{} {op} {}", entre(champ), litteral(v));
    }
    format!("{}::text COLLATE \"C\" {op} {}", entre(champ), litteral(v))
}

/// `champ op valeur` dans la langue de `search`.
fn terme(s: &Source, champ: &str, op: &str, v: &str) -> Option<String> {
    if champ == "tag" || champ.starts_with("tag::") {
        return None;
    }
    let Some(c) = s.classe(champ) else {
        // Un champ absent ne verifie aucune comparaison, meme `!=`.
        return Some("FALSE".into());
    };
    if c == Classe::Autre {
        return None;
    }
    let present = || Some(format!("{} IS NOT NULL", texte(s, champ)?));
    if v == "*" && op == "=" {
        return present();
    }
    let o = operateur(op)?;
    if let Some(n) = Nb::lire(v) {
        return numerique(c).then(|| format!("{} {o} {}", valeur(champ, c), nombre(&n)));
    }
    // Hors ASCII, la base peut changer la casse autrement qu'urbex.
    if v.is_empty() || !v.is_ascii() || (v.contains('/') && cidr(v, "0.0.0.0").is_some()) {
        return None;
    }
    let bas = v.to_ascii_lowercase();
    if v.contains('*') {
        let motif = bas
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
            .replace('*', "%");
        let non = match op {
            "=" => "",
            "!=" => "NOT ",
            _ => return None,
        };
        return Some(format!(
            "lower({} COLLATE \"C\") {non}LIKE {}",
            texte(s, champ)?,
            litteral(&motif)
        ));
    }
    match (c, op) {
        (Classe::Date, _) => Some(comparer_date(champ, o, &bas)),
        (Classe::Texte | Classe::Booleen, "=" | "!=") => Some(format!(
            "lower({} COLLATE \"C\") {o} {}",
            texte(s, champ)?,
            litteral(&bas)
        )),
        _ => None,
    }
}

fn joindre(l: Vec<String>, par: &str) -> String {
    format!("({})", l.join(par))
}

/// Condition de `search`, si la base peut la verifier exactement.
fn condition(s: &Source, r: &R) -> Option<String> {
    let tous = |l: &[R]| {
        l.iter()
            .map(|r| condition(s, r))
            .collect::<Option<Vec<_>>>()
    };
    Some(match r {
        R::Tout => "TRUE".into(),
        R::Et(l) if l.is_empty() => "TRUE".into(),
        R::Ou(l) if l.is_empty() => "FALSE".into(),
        R::Et(l) => joindre(tous(l)?, " AND "),
        R::Ou(l) => joindre(tous(l)?, " OR "),
        // Une comparaison a une valeur absente est fausse, pas inconnue.
        R::Non(r) => format!("({}) IS NOT TRUE", condition(s, r)?),
        R::Mot { .. } => return None,
        R::Champ { nom, op, val } => terme(s, nom, op, val)?,
    })
}

/// Condition de `where`.
fn expression(s: &Source, e: &E) -> Option<String> {
    let comparer = |op: &str, champ: &str, v: &Val| -> Option<String> {
        let c = s.classe(champ)?;
        let o = operateur(op)?;
        match v {
            // Au-dela, un nombre de `where` a perdu des chiffres.
            Val::Num(n) if numerique(c) && n.v.abs() < 9e15 => {
                let t = format!("{} {o} {}", valeur(champ, c), nombre(n));
                // `NaN` et l'infini, des textes pour urbex, ne se comparent
                // pas a un nombre.
                Some(if c == Classe::Entier || o == "=" {
                    t
                } else {
                    format!("({t} AND {})", fini(&entre(champ), c))
                })
            }
            Val::Txt(v) if c == Classe::Date => Some(comparer_date(champ, o, v)),
            Val::Txt(v) if c == Classe::Texte && !v.is_empty() && op != "!=" => {
                // Sans fonction autour de la colonne, un index peut servir.
                let ordre = if o == "=" { "" } else { " COLLATE \"C\"" };
                let colonne = if o == "=" {
                    format!("{}::text", entre(champ))
                } else {
                    texte(s, champ)?
                };
                Some(format!("{colonne}{ordre} {o} {}", litteral(v)))
            }
            Val::Txt(v) if matches!(c, Classe::Texte | Classe::Booleen) => Some(format!(
                "{} COLLATE \"C\" {o} {}",
                texte(s, champ)?,
                litteral(v)
            )),
            _ => None,
        }
    };
    let constante = |e: &E| match e {
        E::Lit(v) => Some(v.clone()),
        E::Neg(x) => match &**x {
            E::Lit(Val::Num(n)) => Some(Val::Num(Nb::exact(-n.v))),
            _ => None,
        },
        _ => None,
    };
    Some(match e {
        E::Non(x) => format!("({}) IS NOT TRUE", expression(s, x)?),
        E::Bin("AND", a, b) => joindre(vec![expression(s, a)?, expression(s, b)?], " AND "),
        E::Bin("OR", a, b) => joindre(vec![expression(s, a)?, expression(s, b)?], " OR "),
        E::Bin(op, a, b) => match (&**a, &**b) {
            (E::Champ(c), v) => comparer(op, c, &constante(v)?)?,
            (v, E::Champ(c)) => {
                let miroir = match *op {
                    "<" => ">",
                    "<=" => ">=",
                    ">" => "<",
                    ">=" => "<=",
                    o => o,
                };
                comparer(miroir, c, &constante(v)?)?
            }
            _ => return None,
        },
        E::Dans(x, l) => {
            let E::Champ(c) = &**x else { return None };
            let l: Option<Vec<_>> = l
                .iter()
                .map(|v| comparer("==", c, &constante(v)?))
                .collect();
            joindre(l.filter(|l| !l.is_empty())?, " OR ")
        }
        E::Appel(f, args) => match (f.as_str(), args.as_slice()) {
            ("isnull" | "isnotnull", [E::Champ(c)]) => {
                let non = if f == "isnull" { "" } else { "NOT " };
                format!("{} IS {non}NULL", texte(s, c)?)
            }
            _ => return None,
        },
        _ => return None,
    })
}

/// Colonnes d'un `SELECT`, sans doublon.
#[derive(Default)]
struct Choix(Vec<String>);

impl Choix {
    fn rang(&mut self, e: String) -> usize {
        self.0.iter().position(|x| *x == e).unwrap_or_else(|| {
            self.0.push(e);
            self.0.len() - 1
        })
    }
}

/// Place, dans une ligne rendue, de ce qui refait un agregat.
#[derive(Default)]
struct Places {
    n: usize,
    distinctes: Option<usize>,
    nombres: Option<usize>,
    somme: Option<usize>,
    decimales: Option<usize>,
    variance: Option<usize>,
    carres: Option<usize>,
    bornes: Option<(usize, usize)>,
}

fn places(s: &Source, x: &mut Choix, f: F, arg: &Arg) -> Option<Places> {
    let champ = match arg {
        Arg::Rien if f == F::Count => {
            return Some(Places {
                n: x.rang("count(*)".into()),
                ..Default::default()
            })
        }
        Arg::Champ(c) => c,
        _ => return None,
    };
    let c = s.classe(champ);
    let brut = entre(champ);
    let present = match c {
        None | Some(Classe::Texte) => texte(s, champ)?,
        Some(_) => brut.clone(),
    };
    let mut p = Places {
        n: x.rang(format!("count({present})")),
        ..Default::default()
    };
    match f {
        F::Count => return Some(p),
        F::Dc => {
            let t = texte(s, champ)?;
            p.distinctes = Some(x.rang(format!("count(DISTINCT {t})")));
            return Some(p);
        }
        F::Sum
        | F::Avg
        | F::Min
        | F::Max
        | F::Range
        | F::Stdev
        | F::Stdevp
        | F::Var
        | F::Varp
        | F::Sumsq
        | F::Par(_) => {}
        _ => return None,
    }
    let c = match c {
        // Champ absent : aucun nombre.
        None => return Some(p),
        Some(Classe::Date) if matches!(f, F::Min | F::Max) => {
            let t = format!("{brut}::text COLLATE \"C\"");
            p.bornes = Some((x.rang(format!("min({t})")), x.rang(format!("max({t})"))));
            return Some(p);
        }
        Some(c) if numerique(c) => c,
        _ => return None,
    };
    // `NaN` et l'infini sont des textes pour urbex : ils ne comptent pas.
    let (v, filtre) = match c {
        Classe::Entier => (format!("{brut}::numeric"), String::new()),
        Classe::Decimal => (brut.clone(), format!(" FILTER (WHERE {})", fini(&brut, c))),
        _ => (
            format!("{brut}::text::numeric"),
            format!(" FILTER (WHERE {})", fini(&brut, c)),
        ),
    };
    p.nombres = Some(x.rang(format!("count({brut}){filtre}")));
    p.decimales = (c != Classe::Entier).then(|| x.rang(format!("max(scale({v})){filtre}")));
    match f {
        F::Min | F::Max | F::Range => {
            p.bornes = Some((
                x.rang(format!("(min({brut}){filtre})::text")),
                x.rang(format!("(max({brut}){filtre})::text")),
            ));
        }
        F::Sumsq => p.carres = Some(x.rang(format!("sum({v} * {v}){filtre}"))),
        F::Stdev | F::Stdevp | F::Var | F::Varp => {
            p.variance = Some(x.rang(format!("var_pop({v}){filtre}")));
            // Reunir deux groupes demande aussi leurs moyennes.
            p.somme = Some(x.rang(format!("sum({v}){filtre}")));
        }
        _ => p.somme = Some(x.rang(format!("sum({v}){filtre}"))),
    }
    Some(p)
}

/// Un plan traduit, et comment en relire les lignes.
struct Traduit {
    sql: String,
    /// Nombre de colonnes de la cle, en tete.
    cles: usize,
    agregats: Vec<Places>,
    lignes: usize,
}

/// Largeur des intervalles demandes a la base, en secondes : celle du pas s'il
/// est fixe, sinon la journee, que semaines et mois reunissent.
fn intervalle(u: Unite, n: f64) -> f64 {
    match u {
        Unite::Fixe(u) => u * n,
        _ => 86_400.0,
    }
}

fn traduire(s: &Source, plan: &Plan) -> Option<Traduit> {
    let mut x = Choix::default();
    let seul_releve = plan.aggs.is_empty();
    if plan.etendue.is_some() && !seul_releve {
        return None;
    }
    let mut par: Vec<String> = Vec::new();
    match &plan.cle {
        _ if seul_releve => {}
        Cle::Champs(by) => {
            for c in by {
                par.push(texte(s, c)?);
            }
        }
        Cle::Case { x: axe, serie } => {
            match axe {
                Axe::Aucun => {}
                Axe::Champ(c) => par.push(texte(s, c)?),
                Axe::Temps(pas) => {
                    let c = s.classe("_time").filter(|c| numerique(*c))?;
                    let p = intervalle(pas.unite, pas.n);
                    let t = valeur("_time", c);
                    par.push(format!("floor({t}::float8 / {p} + 1e-9) * {p}"));
                }
                Axe::Decoupe(..) => return None,
            }
            if let Some(c) = &serie.champ {
                par.push(texte(s, c)?);
            }
            // Les cases peuvent se reunir ensuite, pas leurs valeurs distinctes.
            if plan.aggs.iter().any(|a| a.f == F::Dc) {
                return None;
            }
        }
    }
    let mut agregats = Vec::new();
    for a in &plan.aggs {
        agregats.push(places(s, &mut x, a.f, &a.arg)?);
    }
    let lignes = x.rang("count(*)".into());
    if seul_releve {
        if let Some(c) = &plan.etendue {
            let p = places(s, &mut x, F::Min, &Arg::Champ(c.clone()))?;
            // Une date n'a pas d'etendue numerique.
            p.nombres.or_else(|| s.classe(c).is_none().then_some(0))?;
            agregats.push(p);
        }
        for c in s.colonnes.iter().filter(|_| plan.colonnes) {
            agregats.push(places(s, &mut x, F::Count, &Arg::Champ(c.nom.clone()))?);
        }
    }
    let suite = match par.len() {
        0 => String::new(),
        n => {
            let rangs: Vec<String> = (1..=n).map(|i| i.to_string()).collect();
            format!(" GROUP BY {}", rangs.join(", "))
        }
    };
    let cles = par.len();
    let choix = [par, x.0].concat().join(", ");
    Some(Traduit {
        sql: s.choisir(&choix, &suite),
        cles,
        agregats,
        lignes,
    })
}

impl Traduit {
    fn accu(&self, p: &Places, f: F, l: &Rangee) -> Accu {
        let lire = |i: Option<usize>| l.get(self.cles + i?)?.clone();
        let nb = |i: Option<usize>| lire(i).and_then(|t| t.parse::<f64>().ok()).unwrap_or(0.0);
        Accu::resume(
            f,
            Resume {
                n: nb(Some(p.n)) as u64,
                nombres: nb(p.nombres) as u64,
                somme: nb(p.somme),
                carres: nb(p.carres),
                variance: nb(p.variance),
                decimales: nb(p.decimales) as i32,
                min: lire(p.bornes.map(|b| b.0)),
                max: lire(p.bornes.map(|b| b.1)),
                distinctes: p.distinctes.map(|_| nb(p.distinctes) as u64),
            },
        )
    }

    fn reduit(&self, s: &Source, plan: &Plan, rangees: Vec<Rangee>) -> Reduit {
        let mut r = Reduit::default();
        for l in &rangees {
            let compte = |i: usize| l[self.cles + i].as_deref().and_then(|t| t.parse().ok());
            r.lignes += compte(self.lignes).unwrap_or(0usize);
            if plan.aggs.is_empty() {
                let mut places = self.agregats.iter();
                if plan.etendue.is_some() {
                    let bornes = places.next().and_then(|p| p.bornes);
                    let lire = |i: usize| l[self.cles + i].as_deref()?.parse::<f64>().ok();
                    r.etendue = bornes.and_then(|(a, b)| Some((lire(a)?, lire(b)?)));
                }
                for (p, c) in places.zip(&s.colonnes) {
                    if compte(p.n) != Some(0) {
                        r.colonnes.insert(c.nom.clone());
                    }
                }
                continue;
            }
            let Some(cle) = cle(plan, &l[..self.cles]) else {
                continue;
            };
            let accus = self.agregats.iter().zip(&plan.aggs);
            let accus = accus.map(|(p, a)| self.accu(p, a.f, l)).collect();
            verser(&mut r.groupes, cle, accus);
        }
        r
    }
}

/// Cle d'un groupe rendu ; `None` si ses lignes n'entrent dans aucun.
fn cle(plan: &Plan, l: &[Option<String>]) -> Option<Vec<String>> {
    let (x, serie) = match &plan.cle {
        Cle::Champs(_) => return l.iter().cloned().collect(),
        Cle::Case { x, serie } => (x, serie),
    };
    let mut l = l.iter();
    let abscisse = match x {
        Axe::Aucun => String::new(),
        Axe::Temps(pas) => {
            let t: f64 = l.next()?.as_deref()?.parse().ok()?;
            super::valeur::court(pas.plancher(t))
        }
        _ => l.next()?.clone()?,
    };
    let serie = match &serie.champ {
        None => String::new(),
        Some(_) => l
            .next()?
            .clone()
            .or(serie.sans_valeur.clone())
            .unwrap_or(SANS_SERIE.into()),
    };
    Some(vec![abscisse, serie])
}

/// Texte SQL d'un argument, eventuellement encode comme dans une adresse.
fn decoder(sql: &str) -> String {
    if sql.contains(char::is_whitespace) || !sql.contains("%20") {
        return sql.to_string();
    }
    let (b, mut out, mut i) = (sql.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        let code = (b[i] == b'%')
            .then(|| sql.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Valeurs de `params`, separees par des virgules ; `"a,b"` n'en fait qu'une.
fn valeurs(params: &str) -> Vec<String> {
    let (mut out, mut mot, mut cite) = (Vec::new(), String::new(), false);
    for c in params.chars() {
        match c {
            '"' => cite = !cite,
            ',' if !cite => out.push(std::mem::take(&mut mot)),
            c => mot.push(c),
        }
    }
    out.push(mot);
    out
}

/// La base d'un `dbxquery`, et ce qu'on lui demande.
struct Lecture {
    nom: String,
    base: Box<dyn Base>,
    source: Source,
    /// `maxrows` ecrit dans la commande.
    max: Option<usize>,
}

/// Ajoute une commande a la requete. Faux si elle reste a faire, meme si
/// une partie de sa condition a deja ete ajoutee.
fn traduire_commande(s: &mut Source, nom: &str, args: &str) -> Result<bool> {
    let args = match nom {
        "search" | "where" if !crochets(args).is_empty() => return Ok(false),
        "search" | "where" | "head" => args.trim(),
        _ => return Ok(false),
    };
    match nom {
        "head" => {
            let n = args.trim_start_matches("limit=");
            let n = if n.is_empty() {
                Some(10)
            } else {
                n.parse().ok()
            };
            n.inspect(|n| s.limiter(*n));
            Ok(n.is_some())
        }
        "where" if args.is_empty() => Ok(true),
        "where" => {
            let e = expr::analyser(args).map_err(sur_erreur(nom))?;
            let c = expression(s, &e);
            let faite = c.is_some();
            c.into_iter().for_each(|c| s.filtrer(c));
            Ok(faite)
        }
        _ => {
            let r = recherche::analyser(args).map_err(sur_erreur(nom))?;
            if r.earliest.is_some() || r.latest.is_some() {
                return Ok(false);
            }
            let l = match r.r {
                R::Et(l) => l,
                r => vec![r],
            };
            let mut faite = true;
            for r in l {
                match condition(s, &r) {
                    Some(c) => s.filtrer(c),
                    None => faite = false,
                }
            }
            Ok(faite)
        }
    }
}

impl Moteur<'_> {
    fn ouvrir_base(&self, args: &str) -> Result<Lecture> {
        const OPTIONS: &[&str] = &[
            "connection",
            "query",
            "procedure",
            "params",
            "maxrows",
            "timeout",
            "fetchsize",
            "shortnames",
            "wrap",
            "output",
        ];
        let o = Options::lire(args, OPTIONS);
        if let Some(m) = o.reste.first() {
            bail!("Invalid argument: '{m}'.");
        }
        let nom = o
            .texte("connection")
            .ok_or_else(|| anyhow!("The 'connection' argument is required."))?;
        if o.texte("procedure").is_some() {
            bail!("The 'procedure' argument is not supported by urbex: use query.");
        }
        if !o.bool("shortnames", true) {
            bail!("shortnames=false is not supported by urbex.");
        }
        let mut sql = decoder(
            o.texte("query")
                .filter(|q| !q.trim().is_empty())
                .ok_or_else(|| anyhow!("The 'query' argument is required."))?,
        );
        if let Some(p) = o.texte("params") {
            sql = parametres(&sql, &valeurs(p)).ok_or_else(|| {
                anyhow!("The number of 'params' does not match the '?' of the query.")
            })?;
        }
        let max = match o.texte("maxrows") {
            Some(_) => Some(o.nombre("maxrows", 0)?),
            None => None,
        };
        let mut base = self.backend.base(nom, o.nombre("timeout", DELAI)? as u64)?;
        let source = Source::new(&sql, Vec::new());
        let colonnes = base.decrire(&source.lignes())?;
        Ok(Lecture {
            nom: nom.to_string(),
            base,
            source: Source::new(&sql, colonnes),
            max,
        })
    }

    /// Lignes que rend une source, dans l'ordre de la base.
    fn lignes_de_la_base(&self, d: &mut Lecture) -> Result<Tab> {
        let max = d.max.unwrap_or(MAX_LIGNES).min(self.limite);
        let sql = d.source.lignes();
        self.dire_le_sql(&d.nom, &sql);
        let mut rangees = d.base.lire(&sql, max.saturating_add(1))?;
        if rangees.len() > max {
            rangees.truncate(max);
            // `maxrows` ecrit est une demande, pas une perte.
            if d.max.is_none_or(|m| m > max) {
                self.backend.avertir(format!(
                    "dbxquery: only the first {max} rows were read. Results may be incomplete: filter in the query or set maxrows."
                ));
            }
        }
        let noms: Vec<String> = d.source.colonnes.iter().map(|c| c.nom.clone()).collect();
        let ligne = |r: Rangee| -> Ligne {
            let mut l = Ligne::new();
            for (c, v) in noms.iter().zip(r) {
                if let Some(v) = v.filter(|v| !v.is_empty()) {
                    l.entry(c.clone()).or_insert(Val::Txt(v));
                }
            }
            l
        };
        let lignes = rangees.into_iter().map(ligne).collect();
        let mut vus = BTreeSet::new();
        let cols = noms.iter().filter(|n| vus.insert(*n)).cloned().collect();
        Ok(Tab::de(cols, lignes))
    }

    fn dire_le_sql(&self, connexion: &str, sql: &str) {
        self.backend
            .informer(format!("SQL sent to '{connexion}': {sql}"));
    }

    /// `dbxquery` et les commandes suivantes que la base sait faire. Rend le
    /// resultat et le nombre de commandes faites.
    pub(super) fn depuis_une_base(
        &mut self,
        commandes: &[(String, String)],
    ) -> Result<(Tab, usize)> {
        let erreur = sur_erreur("dbxquery");
        let args = self.substituer(&commandes[0].1)?;
        let mut d = self.ouvrir_base(&args).map_err(&erreur)?;
        let mut faites = 1;
        if d.base.traduit() && d.source.traduisible() {
            if let Some(n) = d.max.filter(|_| commandes.len() > 1) {
                d.source.limiter(n);
            }
            while let Some((nom, args)) = commandes.get(faites) {
                if !traduire_commande(&mut d.source, nom, args)? {
                    break;
                }
                faites += 1;
            }
            if let Some((nom, args)) = commandes.get(faites).filter(|c| est_reductible(&c.0)) {
                let mut lues: Option<Tab> = None;
                let tab = reduire_avec(
                    |connu| {
                        let p = self.preparer(nom, args, connu);
                        Ok((p.map_err(sur_erreur(nom))?, None))
                    },
                    |plan, _| {
                        if let Some(t) = traduire(&d.source, plan).filter(|_| lues.is_none()) {
                            self.dire_le_sql(&d.nom, &t.sql);
                            let mut l = d.base.lire(&t.sql, self.limite + 1).map_err(&erreur)?;
                            if l.len() > self.limite {
                                l.truncate(self.limite);
                                self.backend.avertir(format!(
                                    "dbxquery: only the first {} groups were read. Results may be incomplete.",
                                    self.limite
                                ));
                            }
                            return Ok(t.reduit(&d.source, plan, l));
                        }
                        if lues.is_none() {
                            lues = Some(self.lignes_de_la_base(&mut d).map_err(&erreur)?);
                        }
                        Ok(plan.reduire(lues.as_ref().map_or(&[], |t| &t.lignes)))
                    },
                )?;
                return Ok((tab, faites + 1));
            }
        }
        let tab = self.lignes_de_la_base(&mut d).map_err(erreur)?;
        Ok((tab, faites))
    }

    /// `dbxlookup` : complete les lignes par celles d'une requete, demandees
    /// par paquets de cles.
    pub(super) fn dbxlookup(&self, args: &str, tab: Tab) -> Result<Tab> {
        const OPTIONS: &[&str] = &["connection", "query", "chunksize", "lookup"];
        let (mut options, mut reste) = (Vec::new(), Vec::new());
        for m in mots(args) {
            let connue = m
                .split_once('=')
                .is_some_and(|(k, _)| OPTIONS.contains(&k.to_lowercase().as_str()));
            if connue {
                options.push(m);
            } else {
                reste.push(m);
            }
        }
        let o = Options::des_mots(options.clone(), OPTIONS);
        if o.texte("lookup").is_some() {
            bail!("The 'lookup' argument is not supported by urbex: use connection and query.");
        }
        let paquet = o.nombre("chunksize", 1_000)?.max(1);
        let sans_paquet = options
            .into_iter()
            .filter(|m| !m.to_lowercase().starts_with("chunksize="));
        let mut d = self.ouvrir_base(&sans_paquet.collect::<Vec<_>>().join(" "))?;
        if !d.source.traduisible() {
            bail!("Every column of the query must have a distinct name.");
        }
        let fin = reste
            .iter()
            .position(|m| m.eq_ignore_ascii_case("output"))
            .unwrap_or(reste.len());
        let cles = super::commandes::alias(&reste[..fin]);
        if cles.is_empty() {
            bail!("Must specify one or more lookup fields.");
        }
        let mut colonnes: Vec<String> = Vec::new();
        for (c, _) in &cles {
            colonnes.push(c.clone());
        }
        match reste.get(fin + 1..).filter(|l| !l.is_empty()) {
            Some(l) => colonnes.extend(super::commandes::alias(l).into_iter().map(|a| a.0)),
            None => colonnes.extend(d.source.colonnes.iter().map(|c| c.nom.clone())),
        }
        let mut vues = BTreeSet::new();
        colonnes.retain(|c| vues.insert(c.clone()));
        if let Some(c) = colonnes.iter().find(|c| d.source.classe(c).is_none()) {
            bail!("The query does not return the column '{c}'.");
        }
        // Une premiere cle suffit a restreindre la requete ; les autres se
        // comparent ici.
        let (premiere, champ) = &cles[0];
        let champ = champ.as_ref().unwrap_or(premiere);
        let cherchees: BTreeSet<String> = tab
            .lignes
            .iter()
            .filter_map(|l| l.get(champ))
            .flat_map(Val::valeurs)
            .collect();
        let entiers = d.source.classe(premiere) == Some(Classe::Entier);
        let cherchees: Vec<String> = cherchees
            .into_iter()
            .filter_map(|v| match entiers {
                // Une cle entiere se compare sans conversion : l'index sert.
                true => v.parse::<i64>().ok().map(|n| n.to_string()),
                false => Some(litteral(&v)),
            })
            .collect();
        let gauche = match entiers {
            true => entre(premiere),
            false => format!("{}::text", entre(premiere)),
        };
        let choix: Vec<String> = colonnes.iter().map(|c| entre(c)).collect();
        let mut table = KvTable::new("dbxlookup");
        colonnes.iter().for_each(|c| table.add_column(c.clone()));
        for l in cherchees.chunks(paquet) {
            let mut s = d.source.clone();
            s.filtrer(format!("{gauche} IN ({})", l.join(", ")));
            let sql = s.choisir(&choix.join(", "), "");
            for r in d.base.lire(&sql, self.limite)? {
                table.add_row(r.into_iter().map(Option::unwrap_or_default).collect())?;
            }
        }
        self.completer_par(&table, &reste, tab)
    }
}

#[cfg(test)]
mod tests;

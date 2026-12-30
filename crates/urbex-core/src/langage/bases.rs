//! `dbxquery`, `dbxlookup` et `dbxoutput`, et la traduction en SQL des commandes qui suivent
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
use crate::bases::dialecte::{Cle as Groupe, Mesure};
use crate::bases::objets;
use crate::bases::sql::{parametres, Source};
use crate::bases::{Base, Classe, Colonne, Rangee};
use crate::kvstore::KvTable;
use crate::time::fuseau_courant;
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeSet;

/// Lignes rendues sans `maxrows`, comme DB Connect.
const MAX_LIGNES: usize = 100_000;
const DELAI: usize = 600;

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

/// `champ op valeur` dans la langue de `search`.
fn terme(s: &Source, champ: &str, op: &str, v: &str) -> Option<String> {
    if champ == "tag" || champ.starts_with("tag::") {
        return None;
    }
    let d = s.dialecte;
    let Some(c) = s.colonne(champ) else {
        // Un champ absent ne verifie aucune comparaison, meme `!=`.
        return Some(d.faux().into());
    };
    if matches!(c.classe, Classe::Autre | Classe::Convertie) {
        return None;
    }
    if v == "*" && op == "=" {
        return d.presente(c);
    }
    let o = operateur(op)?;
    if let Some(n) = Nb::lire(v) {
        return d.nombre(c, o, &n, false).filter(|_| c.classe.numerique());
    }
    // Hors ASCII, la base peut changer la casse autrement qu'urbex.
    if v.is_empty() || !v.is_ascii() || (v.contains('/') && cidr(v, "0.0.0.0").is_some()) {
        return None;
    }
    let bas = v.to_ascii_lowercase();
    match (v.contains('*'), op) {
        (true, "=" | "!=") => d.motif(c, op == "=", &bas),
        (true, _) => None,
        _ => d.sans_casse(c, o, &bas),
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
        R::Tout => s.dialecte.vrai().into(),
        R::Et(l) if l.is_empty() => s.dialecte.vrai().into(),
        R::Ou(l) if l.is_empty() => s.dialecte.faux().into(),
        R::Et(l) => joindre(tous(l)?, " AND "),
        R::Ou(l) => joindre(tous(l)?, " OR "),
        // Une comparaison a une valeur absente est fausse, pas inconnue.
        R::Non(r) => s.dialecte.non(&condition(s, r)?),
        R::Mot { .. } | R::Exact { .. } => return None,
        R::Champ { nom, op, val } => terme(s, nom, op, val)?,
    })
}

/// Condition de `where`.
fn expression(s: &Source, e: &E) -> Option<String> {
    let comparer = |op: &str, champ: &str, v: &Val| -> Option<String> {
        let c = s.colonne(champ)?;
        let o = operateur(op)?;
        match v {
            // Au-dela, un nombre de `where` a perdu des chiffres.
            Val::Num(n) if c.classe.numerique() && n.v.abs() < 9e15 => {
                s.dialecte.nombre(c, o, n, true)
            }
            Val::Txt(v) if !c.classe.numerique() => s.dialecte.exacte(c, o, v),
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
        E::Non(x) => s.dialecte.non(&expression(s, x)?),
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
                let la = s.dialecte.presente(s.colonne(c)?)?;
                if f == "isnull" {
                    s.dialecte.non(&la)
                } else {
                    la
                }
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
    let Some(c) = s.colonne(champ) else {
        // Champ absent : ni valeur ni nombre.
        return connue(f).then(|| Places {
            n: x.rang("0".into()),
            ..Default::default()
        });
    };
    let mut rang = |m| Some(x.rang(s.dialecte.mesure(m, c)?));
    let mut p = Places {
        n: rang(Mesure::Compte)?,
        ..Default::default()
    };
    if f == F::Count {
        return Some(p);
    }
    if f == F::Dc {
        p.distinctes = Some(rang(Mesure::Distinctes)?);
        return Some(p);
    }
    let bornes = matches!(f, F::Min | F::Max | F::Range);
    if matches!(c.classe, Classe::Date | Classe::Instant) && matches!(f, F::Min | F::Max) {
        p.bornes = Some((rang(Mesure::Min)?, rang(Mesure::Max)?));
        return Some(p);
    }
    if !connue(f) || !c.classe.numerique() {
        return None;
    }
    p.nombres = Some(rang(Mesure::Nombres)?);
    if bornes || f == F::Sum {
        // Ces resultats prennent les decimales de leurs valeurs.
        p.decimales = Some(rang(Mesure::Decimales)?);
    }
    if bornes {
        p.bornes = Some((rang(Mesure::Min)?, rang(Mesure::Max)?));
        return Some(p);
    }
    if f == F::Sumsq {
        p.carres = Some(rang(Mesure::Carres)?);
        return Some(p);
    }
    p.somme = Some(rang(Mesure::Somme)?);
    Some(p)
}

/// Premiere et derniere valeur d'un champ, pour l'etendue d'un tableau dans le
/// temps. Sans les decimales d'un `min`, que SQL Server ne sait pas toujours
/// donner.
fn etendue_de(s: &Source, x: &mut Choix, champ: &str) -> Option<Places> {
    let Some(c) = s.colonne(champ) else {
        return Some(Places {
            n: x.rang("0".into()),
            ..Default::default()
        });
    };
    // Une date n'a pas d'etendue numerique.
    if !c.classe.numerique() {
        return None;
    }
    let mut rang = |m| Some(x.rang(s.dialecte.mesure(m, c)?));
    Some(Places {
        n: rang(Mesure::Compte)?,
        nombres: Some(rang(Mesure::Nombres)?),
        bornes: Some((rang(Mesure::Min)?, rang(Mesure::Max)?)),
        ..Default::default()
    })
}

/// Agregats qu'une base peut calculer. `var` et `stdev` n'en sont pas : reunir
/// les resultats de plusieurs groupes en change le dernier chiffre.
fn connue(f: F) -> bool {
    matches!(
        f,
        F::Count | F::Dc | F::Sum | F::Avg | F::Min | F::Max | F::Range | F::Sumsq | F::Par(_)
    )
}

/// Un plan traduit, et comment en relire les lignes.
struct Traduit {
    sql: String,
    /// Nombre de colonnes de la cle, en tete.
    cles: usize,
    agregats: Vec<Places>,
    lignes: usize,
    /// Bornes du champ dont `timechart` veut l'etendue, avec ses agregats.
    etendue: Option<Places>,
}

/// Largeur des intervalles demandes a la base, en secondes : celle du pas s'il
/// est fixe, sinon une tranche que journees, semaines et mois reunissent.
fn intervalle(u: Unite, n: f64) -> f64 {
    match u {
        Unite::Fixe(u) => u * n,
        _ => fuseau_courant().grain() as f64 / 1000.0,
    }
}

/// Cle de regroupement par un champ.
fn groupe(s: &Source, champ: &str) -> Option<Groupe> {
    let c = s.colonne(champ);
    Some(Groupe {
        sql: match c {
            Some(c) => s.dialecte.cle(c)?,
            None => s.dialecte.cle_absente().into(),
        },
        constante: c.is_none(),
    })
}

fn traduire(s: &Source, plan: &Plan) -> Option<Traduit> {
    let mut x = Choix::default();
    let seul_releve = plan.aggs.is_empty();
    let mut par: Vec<Groupe> = Vec::new();
    let groupe = |champ: &str| groupe(s, champ);
    match &plan.cle {
        _ if seul_releve => {}
        Cle::Champs(by) => {
            for c in by {
                par.push(groupe(c)?);
            }
        }
        Cle::Carte(..) => return None,
        Cle::Case { x: axe, serie } => {
            match axe {
                Axe::Aucun => {}
                Axe::Champ(c) => par.push(groupe(c)?),
                Axe::Temps(pas) => {
                    let c = s.colonne("_time").filter(|c| c.classe.numerique())?;
                    let p = intervalle(pas.unite, pas.n);
                    par.push(Groupe {
                        sql: s.dialecte.intervalle(c, p)?,
                        constante: false,
                    });
                }
                Axe::Decoupe(..) => return None,
            }
            if let Some(c) = &serie.champ {
                par.push(groupe(c)?);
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
    let etendue = match &plan.etendue {
        Some(c) if !seul_releve => Some(etendue_de(s, &mut x, c)?),
        _ => None,
    };
    if seul_releve {
        if let Some(c) = &plan.etendue {
            agregats.push(etendue_de(s, &mut x, c)?);
        }
        for c in s.colonnes.iter().filter(|_| plan.colonnes) {
            agregats.push(places(s, &mut x, F::Count, &Arg::Champ(c.nom.clone()))?);
        }
    }
    let suite = s.dialecte.regrouper(&par);
    let cles = par.len();
    let par = par.into_iter().map(|g| g.sql).collect();
    let choix = [par, x.0].concat().join(", ");
    Some(Traduit {
        sql: s.choisir(&choix, &suite),
        cles,
        agregats,
        lignes,
        etendue,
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
                restes: [0.0; 2],
                carres: nb(p.carres),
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
            if let Some((a, b)) = self.etendue.as_ref().and_then(|p| p.bornes) {
                let lire = |i: usize| l[self.cles + i].as_deref()?.parse::<f64>().ok();
                if let (Some(a), Some(b)) = (lire(a), lire(b)) {
                    let (debut, fin) = r.etendue.unwrap_or((a, b));
                    r.etendue = Some((debut.min(a), fin.max(b)));
                }
            }
            let relire = |champ: &str, v: String| match s.colonne(champ) {
                Some(c) => s.dialecte.relire(c, v),
                None => v,
            };
            let Some(cle) = cle(plan, &l[..self.cles], relire) else {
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
fn cle(
    plan: &Plan,
    l: &[Option<String>],
    relire: impl Fn(&str, String) -> String,
) -> Option<Vec<String>> {
    let mut l = l.iter().cloned();
    let mut lire = |champ: &str| Some(relire(champ, l.next().flatten()?));
    let (x, serie) = match &plan.cle {
        Cle::Champs(by) => return by.iter().map(|c| lire(c)).collect(),
        Cle::Carte(..) => return None,
        Cle::Case { x, serie } => (x, serie),
    };
    let abscisse = match x {
        Axe::Aucun => String::new(),
        Axe::Temps(pas) => {
            let t: f64 = lire("_time")?.parse().ok()?;
            super::valeur::court(pas.plancher(t))
        }
        Axe::Champ(c) | Axe::Decoupe(c, _) => lire(c)?,
    };
    let serie = match &serie.champ {
        None => String::new(),
        Some(c) => lire(c)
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

impl Lecture {
    fn new(nom: &str, mut base: Box<dyn Base>, sql: &str, max: Option<usize>) -> Result<Lecture> {
        Ok(Lecture {
            nom: nom.to_string(),
            source: Source::new(sql, &mut *base)?,
            base,
            max,
        })
    }
}

/// Nombre de lignes que garde `head`.
fn debut(args: &str) -> Option<usize> {
    match args.trim().trim_start_matches("limit=") {
        "" => Some(10),
        n => n.parse().ok(),
    }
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
        "head" => Ok(debut(args).is_some_and(|n| s.limiter(n))),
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
        let sql = decoder(
            o.texte("query")
                .filter(|q| !q.trim().is_empty())
                .ok_or_else(|| anyhow!("The 'query' argument is required."))?,
        );
        let max = match o.texte("maxrows") {
            Some(_) => Some(o.nombre("maxrows", 0)?),
            None => None,
        };
        let base = self.backend.base(nom, o.nombre("timeout", DELAI)? as u64)?;
        let sql = match o.texte("params") {
            Some(p) => parametres(&sql, &valeurs(p), base.dialecte()).ok_or_else(|| {
                anyhow!("The number of 'params' does not match the '?' of the query.")
            })?,
            None => sql,
        };
        Lecture::new(nom, base, &sql, max)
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
        if commandes.len() > 1 && d.base.traduit() {
            if let Some(r) = self.avancer(&mut d, commandes)? {
                return Ok(r);
            }
        }
        let tab = self.lignes_de_la_base(&mut d).map_err(erreur)?;
        Ok((tab, 1))
    }

    /// Traduit ce qui peut l'etre des commandes qui suivent `dbxquery`.
    /// `None` : rien ne s'y prete, et la source reste intacte.
    fn avancer(
        &self,
        d: &mut Lecture,
        commandes: &[(String, String)],
    ) -> Result<Option<(Tab, usize)>> {
        let erreur = sur_erreur("dbxquery");
        let mut s = d.source.clone();
        let mut faites = 1;
        // Borner d'abord : une requete triee ne peut l'etre qu'en la completant.
        if let Some(n) = d.max {
            if !s.limiter(n) {
                return Ok(None);
            }
        } else if let Some((_, args)) = commandes.get(1).filter(|c| c.0 == "head" && s.triee) {
            if debut(args).is_some_and(|n| s.limiter(n)) {
                faites = 2;
            }
        }
        let triee = s.triee;
        let bornee = s.clone();
        let deja = faites;
        if !s.entourer(&mut *d.base) {
            return Ok(None);
        }
        while let Some((nom, args)) = commandes.get(faites) {
            if !traduire_commande(&mut s, nom, args)? {
                break;
            }
            faites += 1;
        }
        // Lues a travers une autre requete, des lignes triees ne le seraient
        // plus : seuls les calculs peuvent alors partir.
        let intacte = |d: &mut Lecture| {
            d.source = bornee;
            let tab = self.lignes_de_la_base(d).map_err(&erreur)?;
            Ok(Some((tab, deja)))
        };
        let Some((nom, args)) = commandes.get(faites).filter(|c| est_reductible(&c.0)) else {
            if triee {
                return intacte(d);
            }
            d.source = s;
            let tab = self.lignes_de_la_base(d).map_err(&erreur)?;
            return Ok(Some((tab, faites)));
        };
        let mut lues: Option<Tab> = None;
        let mut abandon = false;
        let tab = reduire_avec(
            |connu| {
                let p = self.preparer(nom, args, connu);
                Ok((p.map_err(sur_erreur(nom))?, None))
            },
            |plan, _| {
                if let Some(t) = traduire(&s, plan).filter(|_| lues.is_none()) {
                    self.dire_le_sql(&d.nom, &t.sql);
                    let mut l = d.base.lire(&t.sql, self.limite + 1).map_err(&erreur)?;
                    if l.len() > self.limite {
                        l.truncate(self.limite);
                        self.backend.avertir(format!(
                            "dbxquery: only the first {} groups were read. Results may be incomplete.",
                            self.limite
                        ));
                    }
                    return Ok(t.reduit(&s, plan, l));
                }
                if triee {
                    abandon = true;
                    bail!("lignes triees");
                }
                if lues.is_none() {
                    d.source = s.clone();
                    lues = Some(self.lignes_de_la_base(d).map_err(&erreur)?);
                }
                Ok(plan.reduire(lues.as_ref().map_or(&[], |t| &t.lignes)))
            },
        );
        if abandon {
            return intacte(d);
        }
        Ok(Some((tab?, faites + 1)))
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
        let paquet = o.nombre("chunksize", 1_000)?.max(1);
        let sans_paquet = options
            .into_iter()
            .filter(|m| !m.to_lowercase().starts_with("chunksize="));
        let mut d = match o.texte("lookup") {
            Some(nom) => {
                if !reste.is_empty() || o.texte("connection").or(o.texte("query")).is_some() {
                    bail!("With 'lookup', only the 'chunksize' argument is allowed.");
                }
                let c = self.backend.consultation(nom)?;
                // Dits comme les ecrirait la commande.
                let dire = |l: Vec<(String, String)>| {
                    l.into_iter()
                        .flat_map(|(col, champ)| [col, "AS".into(), champ])
                };
                reste.extend(dire(c.cles));
                if !c.sorties.is_empty() {
                    reste.push("OUTPUT".into());
                    reste.extend(dire(c.sorties));
                }
                let base = self.backend.base(&c.connexion, DELAI as u64)?;
                Lecture::new(&c.connexion, base, &c.sql, None)?
            }
            None => self.ouvrir_base(&sans_paquet.collect::<Vec<_>>().join(" "))?,
        };
        if !d.source.entourer(&mut *d.base) {
            bail!("The query cannot be used by dbxlookup: every column needs a distinct name.");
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
        if let Some(c) = colonnes.iter().find(|c| d.source.colonne(c).is_none()) {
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
        let entiers = d
            .source
            .colonne(premiere)
            .is_some_and(|c| c.classe == Classe::Entier);
        let langue = d.source.dialecte;
        let cherchees: Vec<String> = cherchees
            .into_iter()
            .filter_map(|v| match entiers {
                // Une cle entiere se compare sans conversion : l'index sert.
                true => v.parse::<i64>().ok().map(|n| n.to_string()),
                false => Some(langue.litteral(&v)),
            })
            .collect();
        let gauche = match entiers {
            true => langue.nom(premiere),
            false => {
                let c = d.source.colonne(premiere);
                c.and_then(|c| langue.en_texte(c)).ok_or_else(|| {
                    anyhow!("The column '{premiere}' cannot be used as a lookup key.")
                })?
            }
        };
        let choix: Vec<String> = colonnes.iter().map(|c| langue.nom(c)).collect();
        let mut table = KvTable::new("dbxlookup");
        colonnes.iter().for_each(|c| table.add_column(c.clone()));
        for l in cherchees.chunks(paquet) {
            let mut s = d.source.clone();
            // Oracle refuse une liste de plus de 1 000 valeurs.
            let listes = l.chunks(1_000);
            let listes = listes.map(|l| format!("{gauche} IN ({})", l.join(", ")));
            s.filtrer(format!("({})", listes.collect::<Vec<_>>().join(" OR ")));
            let sql = s.choisir(&choix.join(", "), "");
            for r in d.base.lire(&sql, self.limite)? {
                table.add_row(r.into_iter().map(Option::unwrap_or_default).collect())?;
            }
        }
        self.completer_par(&table, &reste, tab)
    }

    /// `dbxoutput` : ecrit les lignes dans la table d'une sortie ; elles
    /// continuent ensuite leur chemin.
    pub(super) fn dbxoutput(&self, args: &str, tab: &Tab) -> Result<()> {
        let o = Options::lire(args, &["output"]);
        if let Some(m) = o.reste.first() {
            bail!("Invalid argument: '{m}'.");
        }
        let nom = o
            .texte("output")
            .ok_or_else(|| anyhow!("The 'output' argument is required."))?;
        let (s, mut base) = self.backend.sortie_de_base(nom)?;
        let colonnes = s.decrire(&mut *base)?;
        let valeur = |l: &Ligne, champ: &str, c: &Colonne| -> Option<String> {
            let v = l.get(champ)?.valeurs().join("\n");
            // Les dates d'urbex sont des secondes, pas celles d'une base.
            let date =
                matches!(champ, "_time" | "_indextime").then(|| objets::date(&v, c, s.fuseau));
            Some(date.flatten().unwrap_or(v)).filter(|v| !v.is_empty())
        };
        let lignes = tab.lignes.iter().map(|l| -> Rangee {
            let l = s
                .colonnes
                .iter()
                .zip(&colonnes)
                .map(|(x, c)| valeur(l, &x.0, c));
            l.collect()
        });
        let toutes = tab.lignes.len();
        // Une ligne sans aucun des champs n'a rien a ecrire.
        let lignes: Vec<Rangee> = lignes.filter(|l| l.iter().any(Option::is_some)).collect();
        let mut ecrites = 0;
        for l in lignes.chunks(if s.lot == 0 { usize::MAX } else { s.lot }) {
            base.inscrire(&s, &colonnes, l).map_err(|e| match ecrites {
                0 => anyhow!("Nothing was written to {}: {e:#}", s.table),
                n => anyhow!("Only the first {n} rows were written to {}: {e:#}", s.table),
            })?;
            ecrites += l.len();
        }
        self.backend.informer(format!(
            "dbxoutput: {ecrites} rows written to {} through '{}'.",
            s.table, s.connexion
        ));
        if ecrites < toutes {
            self.backend.avertir(format!(
                "dbxoutput: {} rows have none of the fields of the output '{nom}' and were not written.",
                toutes - ecrites
            ));
        }
        Ok(())
    }
}

mod ailleurs;
mod collections;
mod documents;
#[cfg(test)]
mod essais_collections;
#[cfg(test)]
mod essais_documents;
mod federe;
#[cfg(test)]
mod tests;
pub(super) use federe::{est_federee, faire_foi, Distante, Lieu};

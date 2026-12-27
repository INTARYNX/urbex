//! `xpath` : XPath 1.0 sur un champ XML, ecrit d'apres la recommandation du W3C.

use super::commandes::poser;
use super::valeur::{Ligne, Val};
use super::Tab;
use anyhow::{bail, Result};
use regex::Regex;
use roxmltree::{Document, Node};
use std::collections::BTreeMap;

/// Profondeur maximale d'un document, racine ajoutee comprise.
const PROFONDEUR: usize = 256;

pub(super) fn commande(args: &str, mut tab: Tab) -> Result<Tab> {
    // Splunk prend pour une option tout argument qui contient un mot suivi de
    // `=` ou de `::`, meme entre guillemets.
    let option = Regex::new(r"(?s)(?:^|\s)(\w+)\s*(?:=|::)\s*(.*)$")?;
    let (mut o, mut chemins) = (BTreeMap::new(), Vec::new());
    for m in decouper(args) {
        let nu = m.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        let nu = nu.unwrap_or(&m);
        match option.captures(nu) {
            Some(c) => drop(o.insert(c[1].to_string(), c[2].to_string())),
            None => chemins.push(nu.to_string()),
        }
    }
    let [chemin] = &chemins[..] else {
        bail!("Requires exactly one path argument.");
    };
    // Le texte est place dans un element `data` : un chemin absolu en part.
    let chemin = match chemin.strip_prefix('/') {
        Some(r) if !r.is_empty() && !r.starts_with('/') => format!("/data{chemin}"),
        _ => chemin.to_string(),
    };
    let champ = o.get("field").map_or("_raw", String::as_str);
    let sortie = o.get("outfield").map_or("xpath", String::as_str);
    let defaut = o.get("default").map(Val::txt);
    let expr = analyser(&chemin);
    if expr.as_ref().is_some_and(E::espaces) {
        bail!("The namespace axis is not supported by urbex.");
    }

    let present = tab.colonnes().iter().any(|c| c == champ);
    let evaluer = |l: &Ligne| {
        let xml = l.get(champ).map(|v| v.valeurs().join("\n"));
        valeurs(expr.as_ref()?, &xml.unwrap_or_default())
    };
    let trouves: Vec<Option<Val>> = tab
        .lignes
        .iter()
        .map(|l| evaluer(l).filter(|_| present).map(Val::liste))
        .map(|v| v.or_else(|| defaut.clone()))
        .collect();
    tab.par_script();
    if trouves.iter().any(Option::is_some) && !tab.cols.iter().any(|c| c == sortie) {
        tab.cols.push(sortie.to_string());
    }
    for (l, v) in tab.lignes.iter_mut().zip(trouves) {
        if let Some(v) = v {
            poser(l, sortie.to_string(), v);
        }
    }
    Ok(tab)
}

/// Arguments separes par des blancs ou des virgules, guillemets compris.
fn decouper(args: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let (mut cite, mut echap) = (false, false);
    for c in args.chars() {
        if !cite && (c.is_whitespace() || c == ',') {
            out.push(String::new());
            continue;
        }
        cite ^= c == '"' && !echap;
        echap = c == '\\' && !echap;
        out.last_mut().unwrap().push(c);
    }
    out.retain(|m| !m.is_empty());
    out
}

/// Ce que designe l'expression ; `None` si le texte n'est pas du XML ou si
/// l'expression ne rend ni noeuds ni texte.
fn valeurs(e: &E, xml: &str) -> Option<Vec<String>> {
    let xml = format!("<data>{xml}</data>");
    if trop_profond(&xml) {
        return None;
    }
    let doc = Document::parse(&xml).ok()?;
    let ctx = Ctx {
        n: N::de(doc.root_element()),
        pos: 1,
        taille: 1,
    };
    match e.calc(&ctx)? {
        V::Noeuds(l) => Some(l.iter().filter_map(rendu).collect()),
        // Splunk parcourt un texte comme une liste de caracteres.
        V::Texte(s) => Some(s.chars().map(String::from).collect()),
        _ => None,
    }
}

/// Compte les balises ouvertes avant l'analyse, qui est recursive.
fn trop_profond(xml: &str) -> bool {
    let (mut n, mut r) = (0usize, xml);
    while let Some(i) = r.find('<') {
        r = &r[i + 1..];
        let fin = |s: &str| r.find(s).map_or(r.len(), |i| i + s.len());
        if r.starts_with("!--") {
            r = &r[fin("-->")..];
        } else if r.starts_with("![CDATA[") {
            r = &r[fin("]]>")..];
        } else if r.starts_with('?') {
            r = &r[fin("?>")..];
        } else if r.starts_with('/') {
            n = n.saturating_sub(1);
        } else {
            // Un `>` peut figurer dans la valeur d'un attribut.
            let (mut cite, mut fin) = (None, r.len());
            for (i, c) in r.char_indices() {
                match (cite, c) {
                    (Some(q), c) if q == c => cite = None,
                    (None, '"' | '\'') => cite = Some(c),
                    (None, '>') => {
                        fin = i;
                        break;
                    }
                    _ => {}
                }
            }
            if !r[..fin].ends_with('/') {
                n += 1;
            }
            if n > PROFONDEUR {
                return true;
            }
            r = &r[fin..];
        }
    }
    false
}

/// Texte d'un noeud trouve : un element sans enfant autre que du texte donne
/// ce texte, un autre son XML et le texte qui le suit.
fn rendu(n: &N) -> Option<String> {
    if n.attr.is_some() || !n.e.is_element() {
        return (!n.e.is_root()).then(|| n.valeur());
    }
    if n.e.children().all(|c| c.is_text()) {
        let s = n.valeur();
        return Some(if s.is_empty() { "Null".into() } else { s });
    }
    let mut out = String::new();
    ecrire(n.e, true, &mut out);
    if let Some(t) = n.e.next_sibling().filter(Node::is_text) {
        proteger(t.text().unwrap_or(""), false, &mut out);
    }
    Some(out)
}

fn proteger(s: &str, attribut: bool, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => *out += "&amp;",
            '<' => *out += "&lt;",
            '>' => *out += "&gt;",
            '\r' => *out += "&#13;",
            '"' if attribut => *out += "&quot;",
            '\n' if attribut => *out += "&#10;",
            '\t' if attribut => *out += "&#9;",
            c => out.push(c),
        }
    }
}

/// Espaces de noms declares par l'element lui-meme : (prefixe, adresse).
fn declares<'a>(n: Node<'a, 'a>) -> Vec<(&'a str, &'a str)> {
    let herites: Vec<_> = n.parent().map_or(Vec::new(), |p| p.namespaces().collect());
    n.namespaces()
        .filter(|e| !herites.contains(e))
        .map(|e| (e.name().unwrap_or(""), e.uri()))
        .collect()
}

/// Nom avec son prefixe, tel que le document l'ecrit.
fn nom_complet(n: Node, debut: usize) -> String {
    let s = &n.document().input_text()[debut..];
    let fin = s.find(|c: char| c.is_whitespace() || "=/>".contains(c));
    s[..fin.unwrap_or(s.len())].to_string()
}

fn prefixe(nom: &str) -> &str {
    nom.split_once(':').map_or("", |p| p.0)
}

fn ecrire<'a>(n: Node<'a, 'a>, tete: bool, out: &mut String) {
    if n.is_text() {
        return proteger(n.text().unwrap_or(""), false, out);
    }
    if n.is_comment() {
        *out += &format!("<!--{}-->", n.text().unwrap_or(""));
        return;
    }
    if let Some(p) = n.pi() {
        let v = p.value.map_or(String::new(), |v| format!(" {v}"));
        *out += &format!("<?{}{v}?>", p.target);
        return;
    }
    let nom = N::de(n).nom();
    *out += &format!("<{nom}");
    let attributs = n.attributes().map(|a| nom_complet(n, a.range().start));
    let noms: Vec<String> = std::iter::once(nom.clone()).chain(attributs).collect();
    let mut espaces = declares(n);
    if tete {
        // L'extrait porte les espaces de noms herites : ceux de l'element et
        // de ses attributs, puis ceux de chaque ancetre.
        for nom in &noms {
            let p = prefixe(nom);
            let uri = n.lookup_namespace_uri((!p.is_empty()).then_some(p));
            if let Some(uri) = uri.filter(|_| p != "xml") {
                if !espaces.iter().any(|e| e.0 == p) {
                    espaces.push((p, uri));
                }
            }
        }
        for e in n.ancestors().skip(1).flat_map(declares) {
            if !espaces.iter().any(|x| x.0 == e.0) {
                espaces.push(e);
            }
        }
    }
    espaces.iter().for_each(|(p, uri)| declarer(p, uri, out));
    for (a, nom) in n.attributes().zip(&noms[1..]) {
        *out += &format!(" {nom}=\"");
        proteger(a.value(), true, out);
        out.push('"');
    }
    if !n.has_children() {
        *out += "/>";
        return;
    }
    out.push('>');
    n.children().for_each(|c| ecrire(c, false, out));
    *out += &format!("</{nom}>");
}

fn declarer(prefixe: &str, uri: &str, out: &mut String) {
    let deux_points = if prefixe.is_empty() { "" } else { ":" };
    *out += &format!(" xmlns{deux_points}{prefixe}=\"");
    proteger(uri, true, out);
    out.push('"');
}

/// Un noeud, ou l'un des attributs d'un element.
#[derive(Clone, Copy, PartialEq)]
struct N<'a> {
    e: Node<'a, 'a>,
    attr: Option<usize>,
}

impl<'a> N<'a> {
    fn de(e: Node<'a, 'a>) -> N<'a> {
        N { e, attr: None }
    }

    /// Rang dans le document.
    fn rang(&self) -> (usize, usize) {
        (self.e.id().get_usize(), self.attr.map_or(0, |i| i + 1))
    }

    fn attribut(&self) -> Option<roxmltree::Attribute<'a, 'a>> {
        self.e.attributes().nth(self.attr?)
    }

    fn valeur(&self) -> String {
        if let Some(a) = self.attribut() {
            return a.value().to_string();
        }
        if let Some(p) = self.e.pi() {
            return p.value.unwrap_or("").to_string();
        }
        if self.e.is_element() || self.e.is_root() {
            let textes = self.e.descendants().filter(Node::is_text);
            return textes.filter_map(|t| t.text()).collect();
        }
        self.e.text().unwrap_or("").to_string()
    }

    fn nom(&self) -> String {
        if let Some(a) = self.attribut() {
            return nom_complet(self.e, a.range().start);
        }
        if let Some(p) = self.e.pi() {
            return p.target.to_string();
        }
        if self.e.is_element() {
            return nom_complet(self.e, self.e.range().start + 1);
        }
        String::new()
    }

    /// Nom sans prefixe et adresse de l'espace de noms.
    fn nom_etendu(&self) -> (&'a str, &'a str) {
        if let Some(a) = self.attribut() {
            return (a.name(), a.namespace().unwrap_or(""));
        }
        if let Some(p) = self.e.pi() {
            return (p.target, "");
        }
        let t = self.e.tag_name();
        (t.name(), t.namespace().unwrap_or(""))
    }

    fn parent(&self) -> Option<N<'a>> {
        match self.attr {
            Some(_) => Some(N::de(self.e)),
            None => self.e.parent().map(N::de),
        }
    }
}

enum V<'a> {
    Noeuds(Vec<N<'a>>),
    Nombre(f64),
    Texte(String),
    Bool(bool),
}

fn nombre(s: &str) -> f64 {
    let t = s.trim_matches([' ', '\t', '\r', '\n']);
    let corps = t.strip_prefix('-').unwrap_or(t);
    let chiffres = |c: char| c.is_ascii_digit() || c == '.';
    if corps.is_empty() || !corps.chars().all(chiffres) {
        return f64::NAN;
    }
    t.parse().unwrap_or(f64::NAN)
}

/// Un entier s'ecrit sans virgule, un autre nombre avec 15 chiffres au plus,
/// et avec un exposant hors de 1e-5..1e9.
fn ecrire_nombre(v: f64) -> String {
    let elague = |s: &str| match s.contains('.') {
        true => s.trim_end_matches('0').trim_end_matches('.').to_string(),
        false => s.to_string(),
    };
    if v.is_nan() {
        "NaN".into()
    } else if v.is_infinite() {
        if v > 0.0 { "Infinity" } else { "-Infinity" }.into()
    } else if v == v.trunc() && v.abs() < f64::from(i32::MAX) {
        format!("{}", v as i64)
    } else if (1e-5..=1e9).contains(&v.abs()) {
        let entiers = v.abs().log10().floor() as i32 + 1;
        elague(&format!("{v:.*}", (15 - entiers).max(0) as usize))
    } else {
        let s = format!("{v:.14e}");
        let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
        let (signe, e) = e.strip_prefix('-').map_or(('+', e), |e| ('-', e));
        format!("{}e{signe}{e:0>2}", elague(m))
    }
}

impl V<'_> {
    fn texte(&self) -> String {
        match self {
            V::Noeuds(l) => l.first().map(N::valeur).unwrap_or_default(),
            V::Nombre(v) => ecrire_nombre(*v),
            V::Texte(s) => s.clone(),
            V::Bool(b) => b.to_string(),
        }
    }

    fn nombre(&self) -> f64 {
        match self {
            V::Nombre(v) => *v,
            V::Bool(b) => f64::from(u8::from(*b)),
            v => nombre(&v.texte()),
        }
    }

    fn vrai(&self) -> bool {
        match self {
            V::Noeuds(l) => !l.is_empty(),
            V::Nombre(v) => *v != 0.0 && !v.is_nan(),
            V::Texte(s) => !s.is_empty(),
            V::Bool(b) => *b,
        }
    }
}

fn comparer(op: &str, a: &V, b: &V) -> bool {
    let nombres = |x: f64, y: f64| match op {
        "=" => x == y,
        "!=" => x != y,
        "<" => x < y,
        "<=" => x <= y,
        ">" => x > y,
        _ => x >= y,
    };
    let egalite = matches!(op, "=" | "!=");
    match (a, b) {
        (V::Bool(_), _) | (_, V::Bool(_)) if egalite => (a.vrai() == b.vrai()) == (op == "="),
        (V::Noeuds(_), V::Bool(_)) | (V::Bool(_), V::Noeuds(_)) => {
            let x = |v: &V| f64::from(u8::from(v.vrai()));
            nombres(x(a), x(b))
        }
        (V::Noeuds(l), _) => l.iter().any(|n| comparer(op, &V::Texte(n.valeur()), b)),
        (_, V::Noeuds(l)) => l.iter().any(|n| comparer(op, a, &V::Texte(n.valeur()))),
        (V::Texte(x), V::Texte(y)) if egalite => (x == y) == (op == "="),
        _ => nombres(a.nombre(), b.nombre()),
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Test {
    /// Prefixe et nom ; `*` vaut pour tous.
    Nom(Option<String>, String),
    Noeud,
    Texte,
    Commentaire,
    Instruction(Option<String>),
}

#[derive(Debug)]
struct Pas {
    axe: String,
    test: Test,
    filtres: Vec<E>,
}

#[derive(Debug)]
enum E {
    Nombre(f64),
    Texte(String),
    Variable,
    Appel(String, Vec<E>),
    Oppose(Box<E>),
    Op(String, Box<E>, Box<E>),
    Filtre(Box<E>, Vec<E>),
    /// Depart (`None` : le noeud courant), puis les pas.
    Chemin(Option<Box<E>>, Vec<Pas>),
    Racine,
}

struct Ctx<'a> {
    n: N<'a>,
    pos: usize,
    taille: usize,
}

fn unir<'a>(mut l: Vec<N<'a>>) -> Vec<N<'a>> {
    l.sort_by_key(N::rang);
    l.dedup();
    l
}

/// Garde les noeuds que le filtre accepte, comptes dans l'ordre de l'axe.
fn filtrer<'a>(mut l: Vec<N<'a>>, filtres: &[E]) -> Option<Vec<N<'a>>> {
    for f in filtres {
        let taille = l.len();
        let mut out = Vec::new();
        for (i, n) in l.into_iter().enumerate() {
            let pos = i + 1;
            let garde = match f.calc(&Ctx { n, pos, taille })? {
                V::Nombre(v) => v == pos as f64,
                v => v.vrai(),
            };
            if garde {
                out.push(n);
            }
        }
        l = out;
    }
    Some(l)
}

const AXES: &[&str] = &[
    "ancestor",
    "ancestor-or-self",
    "attribute",
    "child",
    "descendant",
    "descendant-or-self",
    "following",
    "following-sibling",
    "namespace",
    "parent",
    "preceding",
    "preceding-sibling",
    "self",
];

impl Pas {
    /// Noeuds de l'axe, du plus proche au plus lointain.
    fn axe<'a>(&self, n: N<'a>) -> Vec<N<'a>> {
        let ancetres = || std::iter::successors(n.parent(), N::parent);
        let e = n.e;
        let enfants = n.attr.is_none();
        match self.axe.as_str() {
            "self" => vec![n],
            "parent" => n.parent().into_iter().collect(),
            "ancestor" => ancetres().collect(),
            "ancestor-or-self" => std::iter::once(n).chain(ancetres()).collect(),
            "attribute" if enfants => (0..e.attributes().len())
                .map(|i| N { e, attr: Some(i) })
                .collect(),
            "child" if enfants => e.children().map(N::de).collect(),
            "descendant" if enfants => e.descendants().skip(1).map(N::de).collect(),
            "descendant-or-self" if enfants => e.descendants().map(N::de).collect(),
            "descendant-or-self" => vec![n],
            "following-sibling" if enfants => e.next_siblings().skip(1).map(N::de).collect(),
            "preceding-sibling" if enfants => e.prev_siblings().skip(1).map(N::de).collect(),
            "following" => {
                let mut out: Vec<N> = match n.attr {
                    Some(_) => e.descendants().skip(1).map(N::de).collect(),
                    None => Vec::new(),
                };
                for a in e.ancestors() {
                    let suite = a.next_siblings().skip(1);
                    out.extend(suite.flat_map(|s| s.descendants()).map(N::de));
                }
                out
            }
            "preceding" => {
                let mut out = Vec::new();
                for a in e.ancestors() {
                    for s in a.prev_siblings().skip(1) {
                        let mut l: Vec<N> = s.descendants().map(N::de).collect();
                        l.reverse();
                        out.extend(l);
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }

    fn accepte(&self, n: &N) -> bool {
        match &self.test {
            Test::Noeud => true,
            Test::Texte => n.attr.is_none() && n.e.is_text(),
            Test::Commentaire => n.attr.is_none() && n.e.is_comment(),
            Test::Instruction(nom) => {
                let pi = n.e.pi().filter(|_| n.attr.is_none());
                pi.is_some_and(|p| nom.as_ref().is_none_or(|x| x == p.target))
            }
            Test::Nom(prefixe, nom) => {
                if n.attr.is_some() != (self.axe == "attribute")
                    || (n.attr.is_none() && !n.e.is_element())
                {
                    return false;
                }
                let (local, uri) = n.nom_etendu();
                match prefixe {
                    Some(_) if uri != roxmltree::NS_XML_URI => false,
                    None if nom != "*" && !uri.is_empty() => false,
                    _ => nom == "*" || nom == local,
                }
            }
        }
    }
}

impl E {
    /// Vrai si l'expression parcourt l'axe des espaces de noms.
    fn espaces(&self) -> bool {
        let tous = |l: &[E]| l.iter().any(E::espaces);
        match self {
            E::Nombre(_) | E::Texte(_) | E::Variable | E::Racine => false,
            E::Appel(_, l) => tous(l),
            E::Oppose(e) => e.espaces(),
            E::Op(_, a, b) => a.espaces() || b.espaces(),
            E::Filtre(e, l) => e.espaces() || tous(l),
            E::Chemin(e, l) => {
                e.as_ref().is_some_and(|e| e.espaces())
                    || l.iter().any(|p| p.axe == "namespace" || tous(&p.filtres))
            }
        }
    }

    fn noeuds<'a>(&self, c: &Ctx<'a>) -> Option<Vec<N<'a>>> {
        match self.calc(c)? {
            V::Noeuds(l) => Some(l),
            _ => None,
        }
    }

    /// `None` : l'evaluation echoue.
    fn calc<'a>(&self, c: &Ctx<'a>) -> Option<V<'a>> {
        Some(match self {
            E::Nombre(v) => V::Nombre(*v),
            E::Texte(s) => V::Texte(s.clone()),
            E::Variable => return None,
            E::Racine => V::Noeuds(vec![N::de(c.n.e.document().root())]),
            E::Oppose(e) => V::Nombre(-e.calc(c)?.nombre()),
            E::Filtre(e, f) => V::Noeuds(filtrer(e.noeuds(c)?, f)?),
            E::Op(op, a, b) => match op.as_str() {
                "or" => V::Bool(a.calc(c)?.vrai() || b.calc(c)?.vrai()),
                "and" => V::Bool(a.calc(c)?.vrai() && b.calc(c)?.vrai()),
                "|" => {
                    let mut l = a.noeuds(c)?;
                    l.extend(b.noeuds(c)?);
                    V::Noeuds(unir(l))
                }
                "+" | "-" | "*" | "div" | "mod" => {
                    let (x, y) = (a.calc(c)?.nombre(), b.calc(c)?.nombre());
                    V::Nombre(match op.as_str() {
                        "+" => x + y,
                        "-" => x - y,
                        "*" => x * y,
                        "div" => x / y,
                        _ => x % y,
                    })
                }
                op => V::Bool(comparer(op, &a.calc(c)?, &b.calc(c)?)),
            },
            E::Chemin(depart, pas) => {
                let mut l = match depart {
                    Some(e) => e.noeuds(c)?,
                    None => vec![c.n],
                };
                for p in pas {
                    // Un prefixe inconnu est une erreur, meme sans noeud a tester.
                    if matches!(&p.test, Test::Nom(Some(x), _) if x != "xml") {
                        return None;
                    }
                    let mut out = Vec::new();
                    for n in l {
                        let mut trouves = p.axe(n);
                        trouves.retain(|n| p.accepte(n));
                        out.extend(filtrer(trouves, &p.filtres)?);
                    }
                    l = unir(out);
                }
                V::Noeuds(l)
            }
            E::Appel(nom, args) => return appeler(nom, args, c),
        })
    }
}

fn appeler<'a>(nom: &str, args: &[E], c: &Ctx<'a>) -> Option<V<'a>> {
    let v: Vec<V<'a>> = args.iter().map(|a| a.calc(c)).collect::<Option<_>>()?;
    let bornes = match nom {
        "last" | "position" | "true" | "false" => (0, 0),
        "count" | "id" | "sum" | "boolean" | "not" | "lang" | "floor" | "ceiling" | "round" => {
            (1, 1)
        }
        "local-name" | "namespace-uri" | "name" | "string" | "number" | "string-length"
        | "normalize-space" => (0, 1),
        "starts-with" | "contains" | "substring-before" | "substring-after" => (2, 2),
        "substring" => (2, 3),
        "translate" => (3, 3),
        "concat" => (2, usize::MAX),
        _ => return None,
    };
    if !(bornes.0..=bornes.1).contains(&v.len()) {
        return None;
    }
    // Sans argument, la fonction porte sur le noeud courant.
    let t = |i: usize| v.get(i).map_or_else(|| c.n.valeur(), V::texte);
    let x = |i: usize| v.get(i).map_or_else(|| nombre(&c.n.valeur()), V::nombre);
    let noeud = || match v.first() {
        None => Some(Some(c.n)),
        Some(V::Noeuds(l)) => Some(l.first().copied()),
        _ => None,
    };
    let arrondi = |v: f64| (v + 0.5).floor();
    Some(match nom {
        "last" => V::Nombre(c.taille as f64),
        "position" => V::Nombre(c.pos as f64),
        "true" => V::Bool(true),
        "false" => V::Bool(false),
        "count" | "sum" => {
            let V::Noeuds(l) = &v[0] else { return None };
            V::Nombre(match nom {
                "count" => l.len() as f64,
                _ => l.iter().map(|n| nombre(&n.valeur())).sum(),
            })
        }
        "id" => {
            let voulus: Vec<String> = match &v[0] {
                V::Noeuds(l) => l.iter().map(N::valeur).collect(),
                v => vec![v.texte()],
            };
            let voulu = |id: &str| voulus.iter().any(|s| s.split_whitespace().any(|m| m == id));
            let id = |n: &Node| {
                n.attribute((roxmltree::NS_XML_URI, "id"))
                    .is_some_and(voulu)
            };
            let tous = c.n.e.document().descendants();
            V::Noeuds(tous.filter(id).map(N::de).collect())
        }
        "boolean" => V::Bool(v[0].vrai()),
        "not" => V::Bool(!v[0].vrai()),
        "lang" => {
            let voulu = t(0).to_lowercase();
            let langue = c.n.e.ancestors();
            let langue = langue
                .filter_map(|e| e.attribute((roxmltree::NS_XML_URI, "lang")))
                .next()
                .unwrap_or("")
                .to_lowercase();
            V::Bool(langue == voulu || langue.starts_with(&format!("{voulu}-")))
        }
        "floor" => V::Nombre(x(0).floor()),
        "ceiling" => V::Nombre(x(0).ceil()),
        "round" => V::Nombre(arrondi(x(0))),
        "local-name" | "namespace-uri" | "name" => V::Texte(match (noeud()?, nom) {
            (None, _) => String::new(),
            (Some(n), "name") => n.nom(),
            (Some(n), "local-name") => n.nom_etendu().0.to_string(),
            (Some(n), _) => n.nom_etendu().1.to_string(),
        }),
        "string" => V::Texte(t(0)),
        "number" => V::Nombre(x(0)),
        "string-length" => V::Nombre(t(0).chars().count() as f64),
        "normalize-space" => {
            let s = t(0);
            let l: Vec<&str> = s
                .split([' ', '\t', '\r', '\n'])
                .filter(|m| !m.is_empty())
                .collect();
            V::Texte(l.join(" "))
        }
        "starts-with" => V::Bool(t(0).starts_with(&t(1))),
        "contains" => V::Bool(t(0).contains(&t(1))),
        "substring-before" => V::Texte(
            t(0).split_once(&t(1))
                .map_or(String::new(), |p| p.0.to_string()),
        ),
        "substring-after" => V::Texte(
            t(0).split_once(&t(1))
                .map_or(String::new(), |p| p.1.to_string()),
        ),
        "substring" => {
            let debut = arrondi(x(1));
            let fin = if v.len() == 3 {
                debut + arrondi(x(2))
            } else {
                f64::INFINITY
            };
            let dans = |i: usize| (i + 1) as f64 >= debut && ((i + 1) as f64) < fin;
            let s = t(0);
            let garde = s.chars().enumerate().filter(|(i, _)| dans(*i));
            V::Texte(garde.map(|p| p.1).collect())
        }
        "translate" => {
            let (de, a): (Vec<char>, Vec<char>) = (t(1).chars().collect(), t(2).chars().collect());
            let change = |c: char| match de.iter().position(|x| *x == c) {
                Some(i) => a.get(i).copied(),
                None => Some(c),
            };
            V::Texte(t(0).chars().filter_map(change).collect())
        }
        _ => V::Texte(v.iter().map(V::texte).collect()),
    })
}

#[derive(Debug, Clone, PartialEq)]
enum Jeton {
    Nombre(f64),
    Texte(String),
    /// Nom, avec son prefixe eventuel ; `*` compris.
    Nom(String),
    /// Operateur ou ponctuation.
    Signe(String),
}

fn jetons(s: &str) -> Option<Vec<Jeton>> {
    let mut out: Vec<Jeton> = Vec::new();
    let mut r = s;
    let lettre = |c: char| c.is_alphabetic() || c == '_';
    let suite = |c: char| c.is_alphanumeric() || "_-.\u{b7}".contains(c);
    loop {
        r = r.trim_start_matches([' ', '\t', '\r', '\n']);
        let Some(c) = r.chars().next() else {
            return Some(out);
        };
        // Apres un operande, `*` et `and`, `or`, `div`, `mod` sont des operateurs.
        let apres_operande = match out.last() {
            None => false,
            Some(Jeton::Signe(s)) => matches!(s.as_str(), ")" | "]" | "." | ".."),
            Some(_) => true,
        };
        if c == '"' || c == '\'' {
            let fin = r[1..].find(c)?;
            out.push(Jeton::Texte(r[1..=fin].to_string()));
            r = &r[fin + 2..];
        } else if c.is_ascii_digit()
            || (c == '.' && r[1..].starts_with(|c: char| c.is_ascii_digit()))
        {
            let mut fin = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
            if r[fin..].starts_with('.') {
                let d = &r[fin + 1..];
                fin += 1 + d.find(|c: char| !c.is_ascii_digit()).unwrap_or(d.len());
            }
            // libxml2 accepte un exposant, que la recommandation ignore.
            let expo = r[fin..].strip_prefix(['e', 'E']).map(|e| {
                let e2 = e.strip_prefix(['+', '-']).unwrap_or(e);
                let n = e2.find(|c: char| !c.is_ascii_digit()).unwrap_or(e2.len());
                (1 + e.len() - e2.len() + n, n)
            });
            fin += expo.filter(|e| e.1 > 0).map_or(0, |e| e.0);
            out.push(Jeton::Nombre(r[..fin].parse().ok()?));
            r = &r[fin..];
        } else if lettre(c) {
            let mut fin = r.find(|c| !suite(c)).unwrap_or(r.len());
            let mot = &r[..fin];
            if apres_operande && matches!(mot, "and" | "or" | "div" | "mod") {
                out.push(Jeton::Signe(mot.into()));
            } else {
                if let Some(l) = r[fin..].strip_prefix(':') {
                    if l.starts_with('*') {
                        fin += 2;
                    } else if l.starts_with(lettre) {
                        fin += 1 + l.find(|c| !suite(c)).unwrap_or(l.len());
                    }
                }
                out.push(Jeton::Nom(r[..fin].into()));
            }
            r = &r[fin..];
        } else if c == '*' {
            out.push(match apres_operande {
                true => Jeton::Signe("*".into()),
                false => Jeton::Nom("*".into()),
            });
            r = &r[1..];
        } else {
            const SIGNES: &[&str] = &[
                "::", "//", "..", "!=", "<=", ">=", "/", "|", "+", "-", "=", "<", ">", "(", ")",
                "[", "]", "@", ",", ".", "$",
            ];
            let s = SIGNES.iter().find(|x| r.starts_with(**x))?;
            out.push(Jeton::Signe(s.to_string()));
            r = &r[s.len()..];
        }
    }
}

struct Lecteur {
    j: Vec<Jeton>,
    i: usize,
    niveau: usize,
}

/// `None` si l'expression n'est pas valide.
fn analyser(s: &str) -> Option<E> {
    let mut l = Lecteur {
        j: jetons(s)?,
        i: 0,
        niveau: 0,
    };
    let e = l.binaire(0)?;
    (l.i == l.j.len()).then_some(e)
}

/// Operateurs, du moins au plus prioritaire.
const NIVEAUX: &[&[&str]] = &[
    &["or"],
    &["and"],
    &["=", "!="],
    &["<", "<=", ">", ">="],
    &["+", "-"],
    &["*", "div", "mod"],
];

impl Lecteur {
    fn signe(&self, k: usize) -> Option<&str> {
        match self.j.get(self.i + k) {
            Some(Jeton::Signe(s)) => Some(s),
            _ => None,
        }
    }

    fn prend(&mut self, s: &str) -> bool {
        let oui = self.signe(0) == Some(s);
        self.i += usize::from(oui);
        oui
    }

    fn binaire(&mut self, n: usize) -> Option<E> {
        let Some(ops) = NIVEAUX.get(n) else {
            return self.unaire();
        };
        let mut a = self.binaire(n + 1)?;
        while let Some(op) = self.signe(0).filter(|s| ops.contains(s)) {
            let op = op.to_string();
            self.i += 1;
            let b = self.binaire(n + 1)?;
            a = E::Op(op, Box::new(a), Box::new(b));
        }
        Some(a)
    }

    fn unaire(&mut self) -> Option<E> {
        let mut oppose = false;
        let mut signe = false;
        while self.prend("-") {
            oppose = !oppose;
            signe = true;
        }
        let mut a = self.chemin()?;
        while self.prend("|") {
            let b = self.chemin()?;
            a = E::Op("|".into(), Box::new(a), Box::new(b));
        }
        Some(match (signe, oppose) {
            (false, _) => a,
            (_, true) => E::Oppose(Box::new(a)),
            _ => E::Oppose(Box::new(E::Oppose(Box::new(a)))),
        })
    }

    fn filtres(&mut self) -> Option<Vec<E>> {
        let mut out = Vec::new();
        while self.prend("[") {
            out.push(self.dedans()?);
            if !self.prend("]") {
                return None;
            }
        }
        Some(out)
    }

    /// Expression entre parentheses ou crochets.
    fn dedans(&mut self) -> Option<E> {
        self.niveau += 1;
        if self.niveau > 100 {
            return None;
        }
        let e = self.binaire(0)?;
        self.niveau -= 1;
        Some(e)
    }

    /// Vrai si un nom suivi d'une parenthese est un type de noeud.
    fn type_de_noeud(nom: &str) -> bool {
        matches!(nom, "node" | "text" | "comment" | "processing-instruction")
    }

    fn chemin(&mut self) -> Option<E> {
        let suivi = match self.j.get(self.i + 1) {
            Some(Jeton::Signe(s)) => s.as_str(),
            _ => "",
        };
        let primaire = match self.j.get(self.i)? {
            Jeton::Nombre(_) | Jeton::Texte(_) => true,
            Jeton::Nom(n) => suivi == "(" && !Self::type_de_noeud(n),
            Jeton::Signe(s) => s == "(" || s == "$",
        };
        let mut pas = Vec::new();
        let depart = if primaire {
            let e = self.primaire()?;
            let f = self.filtres()?;
            let e = match f.is_empty() {
                true => e,
                false => E::Filtre(Box::new(e), f),
            };
            if !matches!(self.signe(0), Some("/" | "//")) {
                return Some(e);
            }
            Some(Box::new(e))
        } else if matches!(self.signe(0), Some("/" | "//")) {
            if self.signe(0) == Some("/") {
                let un_pas = match self.j.get(self.i + 1) {
                    Some(Jeton::Nom(_)) => true,
                    Some(Jeton::Signe(s)) => matches!(s.as_str(), "." | ".." | "@"),
                    _ => false,
                };
                if !un_pas {
                    self.i += 1;
                    return Some(E::Racine);
                }
            }
            Some(Box::new(E::Racine))
        } else {
            pas.push(self.pas()?);
            None
        };
        loop {
            if self.prend("//") {
                pas.push(Pas {
                    axe: "descendant-or-self".into(),
                    test: Test::Noeud,
                    filtres: Vec::new(),
                });
            } else if !self.prend("/") {
                break;
            }
            pas.push(self.pas()?);
        }
        Some(E::Chemin(depart, pas))
    }

    fn primaire(&mut self) -> Option<E> {
        let j = self.j.get(self.i)?.clone();
        self.i += 1;
        Some(match j {
            Jeton::Nombre(v) => E::Nombre(v),
            Jeton::Texte(s) => E::Texte(s),
            Jeton::Signe(s) if s == "$" => {
                self.i += 1;
                matches!(self.j.get(self.i - 1)?, Jeton::Nom(_)).then_some(E::Variable)?
            }
            Jeton::Signe(_) => {
                let e = self.dedans()?;
                self.prend(")").then_some(e)?
            }
            Jeton::Nom(nom) => {
                self.i += 1;
                let mut args = Vec::new();
                while !self.prend(")") {
                    if !args.is_empty() && !self.prend(",") {
                        return None;
                    }
                    args.push(self.dedans()?);
                }
                E::Appel(nom, args)
            }
        })
    }

    fn pas(&mut self) -> Option<Pas> {
        for (s, axe) in [(".", "self"), ("..", "parent")] {
            if self.prend(s) {
                return Some(Pas {
                    axe: axe.into(),
                    test: Test::Noeud,
                    filtres: Vec::new(),
                });
            }
        }
        let mut axe = "child".to_string();
        if self.prend("@") {
            axe = "attribute".into();
        } else if self.signe(1) == Some("::") {
            let Jeton::Nom(n) = self.j.get(self.i)? else {
                return None;
            };
            axe = AXES.contains(&n.as_str()).then(|| n.clone())?;
            self.i += 2;
        }
        let Jeton::Nom(nom) = self.j.get(self.i)?.clone() else {
            return None;
        };
        self.i += 1;
        let test = if self.signe(0) == Some("(") {
            self.i += 1;
            let test = match nom.as_str() {
                "node" => Test::Noeud,
                "text" => Test::Texte,
                "comment" => Test::Commentaire,
                "processing-instruction" => Test::Instruction(match self.j.get(self.i)? {
                    Jeton::Texte(s) => {
                        let s = s.clone();
                        self.i += 1;
                        Some(s)
                    }
                    _ => None,
                }),
                _ => return None,
            };
            self.prend(")").then_some(test)?
        } else {
            match nom.split_once(':') {
                Some((p, n)) => Test::Nom(Some(p.into()), n.into()),
                None => Test::Nom(None, nom),
            }
        };
        let filtres = self.filtres()?;
        Some(Pas { axe, test, filtres })
    }
}

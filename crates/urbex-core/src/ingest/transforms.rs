//! `TRANSFORMS-` et `RULESET-` : routage, masquage et champs indexes, par
//! expression reguliere ou par `INGEST_EVAL`.

use super::regles::{debut, expression, trouve};
use crate::config::{booleen, ConfFile};
use crate::event::{Event, FieldValue};
use crate::langage::{analyser, ligne_de_base, virgules, Val, E};
use fancy_regex::{Captures, Regex};

/// Un evenement pendant les transformations.
#[derive(Debug, Clone)]
pub(super) struct EnCours {
    pub e: Event,
    /// `nullQueue` ; une transformation suivante peut le rappeler.
    pub ecarte: bool,
}

#[derive(Debug, Clone)]
pub(super) struct Transform {
    action: Action,
    /// `STOP_PROCESSING_IF`
    arret: Option<E>,
}

#[derive(Debug, Clone)]
enum Action {
    Aucune,
    /// `INGEST_EVAL` : champ, remplacement de sa valeur (`:=`), expression.
    Eval(Vec<(String, bool, E)>),
    Regex(Box<Motif>),
}

#[derive(Debug, Clone)]
struct Motif {
    regex: Regex,
    source: String,
    cible: Cible,
    format: String,
    defaut: Option<String>,
    repete: bool,
    lookahead: usize,
    /// `CLONE_SOURCETYPE`
    clone: Option<String>,
}

/// Destination d'une transformation.
#[derive(Debug, Clone, PartialEq)]
enum Cible {
    File,
    Index,
    Host,
    Source,
    Sourcetype,
    Brut,
    Heure,
    /// `_meta` ; vrai si les champs s'ajoutent (`WRITE_META`).
    Champs(bool),
}

impl Cible {
    fn lire(cle: &str) -> Option<Cible> {
        Some(match cle {
            "queue" => Cible::File,
            "_MetaData:Index" | "index" => Cible::Index,
            "MetaData:Host" | "host" => Cible::Host,
            "MetaData:Source" | "source" => Cible::Source,
            "MetaData:Sourcetype" | "sourcetype" => Cible::Sourcetype,
            "_raw" => Cible::Brut,
            "_time" => Cible::Heure,
            "_meta" => Cible::Champs(false),
            _ => return None,
        })
    }

    fn valeur(&self, x: &EnCours) -> String {
        let e = &x.e;
        match self {
            Cible::File => if x.ecarte { "nullQueue" } else { "indexQueue" }.to_string(),
            Cible::Index => e.index.clone(),
            Cible::Host => format!("host::{}", e.host),
            Cible::Source => format!("source::{}", e.source),
            Cible::Sourcetype => format!("sourcetype::{}", e.sourcetype),
            Cible::Brut => e.raw.clone(),
            Cible::Heure => (e.time.div_euclid(1000)).to_string(),
            Cible::Champs(_) => {
                let champs = e.fields.iter().flat_map(|(k, v)| {
                    let l = v.as_list().into_iter();
                    l.map(move |v| format!("{k}::{}", v.to_text()))
                });
                champs.collect::<Vec<_>>().join(" ")
            }
        }
    }

    /// Ecrit une valeur ; `host::` et les prefixes semblables sont retires.
    fn ecrire(&self, x: &mut EnCours, v: String) {
        let sans = |p: &str| v.strip_prefix(p).unwrap_or(&v).to_string();
        match self {
            Cible::File => x.ecarte = v == "nullQueue",
            Cible::Index => x.e.index = v,
            Cible::Host => x.e.host = sans("host::"),
            Cible::Source => x.e.source = sans("source::"),
            Cible::Sourcetype => x.e.sourcetype = sans("sourcetype::"),
            Cible::Brut => x.e.raw = v,
            Cible::Heure => {
                if let Ok(t) = v.trim().parse::<f64>() {
                    x.e.time = (t * 1000.0).round() as i64;
                }
            }
            Cible::Champs(_) => {}
        }
    }
}

/// Ajoute une valeur a un champ indexe.
pub(super) fn ajouter(e: &mut Event, nom: String, v: String) {
    let v = FieldValue::Str(v);
    match e.fields.get_mut(&nom) {
        Some(FieldValue::Multi(l)) => l.push(v),
        Some(ancien) => *ancien = FieldValue::Multi(vec![ancien.clone(), v]),
        None => {
            e.fields.insert(nom, v);
        }
    }
}

/// Remplace `$1` par le groupe 1, et `$0` par `avant`.
fn rendre(format: &str, c: &Captures<'_, str>, avant: &str) -> String {
    let mut out = String::new();
    let mut r = format;
    while let Some(i) = r.find('$') {
        out += &r[..i];
        r = &r[i + 1..];
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        match r[..n].parse::<usize>() {
            Ok(0) => out += avant,
            Ok(g) => out += c.get(g).map_or("", |m| m.as_str()),
            Err(_) => out.push('$'),
        }
        r = &r[n..];
    }
    out + r
}

/// Paires `nom::valeur` d'un FORMAT ; les guillemets protegent les blancs.
fn paires(format: &str) -> Vec<(String, String)> {
    let mut mots = vec![String::new()];
    let mut dedans = false;
    for c in format.chars() {
        match c {
            '"' => dedans = !dedans,
            c if c.is_whitespace() && !dedans => mots.push(String::new()),
            c => mots.last_mut().unwrap().push(c),
        }
    }
    mots.iter()
        .filter_map(|m| m.split_once("::"))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// `$pd:cle$`, `$field:nom$` et `$mv:nom$` deviennent des noms cites.
fn sans_dollars(s: &str) -> String {
    let mut out = String::new();
    let mut r = s;
    while let Some((avant, suite)) = r.split_once('$') {
        out += avant;
        let nom = suite.split_once('$').filter(|(n, _)| {
            ["pd:", "field:", "mv:"].iter().any(|p| n.starts_with(p)) && !n.contains('"')
        });
        match nom {
            Some((n, reste)) => {
                let n = n.strip_prefix("pd:").unwrap_or(n);
                let n = n.strip_prefix("field:").unwrap_or(n);
                out += &format!("'{n}'");
                r = reste;
            }
            None => {
                out.push('$');
                r = suite;
            }
        }
    }
    out + r
}

/// Champs d'un evenement pour une expression.
fn ligne(x: &EnCours) -> crate::langage::Ligne {
    let mut l = ligne_de_base(&x.e, |_| true);
    // Un champ repete vaut sa premiere valeur, et toutes sous `mv:`.
    for (k, v) in &x.e.fields {
        if let FieldValue::Multi(m) = v {
            if let (Some(tout), Some(un)) = (l.remove(k), m.first()) {
                l.insert(format!("mv:{k}"), tout);
                l.insert(k.clone(), Val::Txt(un.to_text()));
            }
        }
    }
    l.insert("queue".into(), Val::Txt(Cible::File.valeur(x)));
    for c in [
        "MetaData:Host",
        "MetaData:Source",
        "MetaData:Sourcetype",
        "_MetaData:Index",
        "_meta",
    ] {
        if let Some(cible) = Cible::lire(c) {
            l.insert(c.into(), Val::Txt(cible.valeur(x)));
        }
    }
    l
}

fn valeurs(v: Val) -> Vec<String> {
    match v {
        Val::Nul => Vec::new(),
        Val::Mv(l) => l,
        v => vec![v.texte()],
    }
}

impl Transform {
    /// Les transformations d'une classe, separees par des virgules.
    pub(super) fn classe(conf: &ConfFile, noms: &str) -> Vec<Transform> {
        noms.split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .filter_map(|n| Transform::lire(conf, n))
            .collect()
    }

    fn lire(conf: &ConfFile, nom: &str) -> Option<Transform> {
        if !conf.stanzas.contains_key(nom) {
            tracing::warn!("transforms.conf : [{nom}] n'existe pas");
            return None;
        }
        let v = |c: &str| conf.valeur(nom, c).map(str::trim).filter(|v| !v.is_empty());
        let expr = |s: &str| {
            analyser(&sans_dollars(s))
                .map_err(|e| tracing::warn!("transforms.conf [{nom}] : {s} ({e})"))
                .ok()
        };
        let arret = v("STOP_PROCESSING_IF").and_then(expr);
        let action = match v("INGEST_EVAL") {
            Some(liste) => {
                let mut l = Vec::new();
                for a in virgules(liste) {
                    let (gauche, droite) = a.split_once('=')?;
                    let gauche = sans_dollars(gauche.trim());
                    let (champ, remplace) = match gauche.strip_suffix(':') {
                        Some(g) => (g.trim(), true),
                        None => (gauche.as_str(), false),
                    };
                    // Un type entre crochets, `n[int]`, ne change que le stockage.
                    let champ = champ.split('[').next()?.trim_matches(['\'', '"']).trim();
                    l.push((champ.to_string(), remplace, expr(droite)?));
                }
                Action::Eval(l)
            }
            None if v("REGEX").is_none() && arret.is_some() => Action::Aucune,
            None => {
                let cible = match v("DEST_KEY") {
                    None if v("WRITE_META").is_some_and(booleen) => Cible::Champs(true),
                    None => {
                        tracing::warn!("transforms.conf [{nom}] : ni DEST_KEY ni WRITE_META");
                        return None;
                    }
                    Some(c) => match Cible::lire(c) {
                        Some(c) => c,
                        None => {
                            tracing::warn!(
                                "transforms.conf [{nom}] : DEST_KEY {c} n'est pas pris en charge"
                            );
                            return None;
                        }
                    },
                };
                Action::Regex(Box::new(Motif {
                    regex: expression(v("REGEX"))?,
                    source: v("SOURCE_KEY").unwrap_or("_raw").to_string(),
                    repete: v("REPEAT_MATCH").is_some_and(booleen)
                        && matches!(cible, Cible::Champs(_)),
                    cible,
                    format: match v("FORMAT") {
                        Some(f) => f.to_string(),
                        None => format!("{nom}::$1"),
                    },
                    defaut: v("DEFAULT_VALUE").map(str::to_string),
                    lookahead: v("LOOKAHEAD").and_then(|n| n.parse().ok()).unwrap_or(4096),
                    clone: v("CLONE_SOURCETYPE").map(str::to_string),
                }))
            }
        };
        Some(Transform { action, arret })
    }

    /// Applique la transformation ; vrai si la suite de sa classe est sautee.
    /// Une copie demandee par `CLONE_SOURCETYPE` va dans `copies`.
    pub(super) fn appliquer(&self, x: &mut EnCours, copies: &mut Vec<EnCours>) -> bool {
        match &self.action {
            Action::Aucune => {}
            Action::Eval(l) => l.iter().for_each(|(champ, remplace, e)| {
                let v = e.calc(&ligne(x));
                if let Some(c) = Cible::lire(champ) {
                    if v != Val::Nul {
                        c.ecrire(x, v.texte());
                    }
                    return;
                }
                if *remplace {
                    x.e.fields.remove(champ);
                }
                for v in valeurs(v) {
                    ajouter(&mut x.e, champ.clone(), v);
                }
            }),
            Action::Regex(m) => {
                let clone = m.clone.as_ref().filter(|s| **s != x.e.sourcetype);
                match clone {
                    None => m.appliquer(x),
                    Some(s) => {
                        if trouve(&m.regex, debut(&m.texte(x), m.lookahead)) {
                            let mut copie = x.clone();
                            m.appliquer(&mut copie);
                            copie.e.sourcetype = s.clone();
                            copies.push(copie);
                        }
                    }
                }
            }
        }
        self.arret
            .as_ref()
            .is_some_and(|e| match e.calc(&ligne(x)) {
                Val::Nul => false,
                Val::Bool(b) => b,
                v => v.texte() != "0",
            })
    }
}

impl Motif {
    /// Texte auquel l'expression s'applique.
    fn texte(&self, x: &EnCours) -> String {
        let champ = |n: &str| x.e.fields.get(n).map(FieldValue::to_text);
        if let Some(noms) = self.source.strip_prefix("fields:") {
            let l: Vec<_> = noms.split(',').filter_map(|n| champ(n.trim())).collect();
            return l.join(" ");
        }
        if let Some(n) = self.source.strip_prefix("field:") {
            return champ(n.trim()).unwrap_or_default();
        }
        match Cible::lire(&self.source) {
            Some(c) => c.valeur(x),
            None => champ(&self.source).unwrap_or_default(),
        }
    }

    fn appliquer(&self, x: &mut EnCours) {
        let texte = self.texte(x);
        let texte = debut(&texte, self.lookahead);
        let n = if self.repete { usize::MAX } else { 1 };
        let trouves: Vec<_> = self.regex.captures_iter(texte).flatten().take(n).collect();
        if !matches!(self.cible, Cible::Champs(_)) {
            let avant = self.cible.valeur(x);
            let v = match trouves.first() {
                Some(c) => Some(rendre(&self.format, c, &avant)),
                None => self.defaut.clone(),
            };
            if let Some(v) = v {
                self.cible.ecrire(x, v);
            }
            return;
        }
        // Avec `DEST_KEY = _meta`, `$0` garde les champs deja la.
        if self.cible == Cible::Champs(false) && !trouves.is_empty() && !self.format.contains("$0")
        {
            x.e.fields.clear();
        }
        for c in &trouves {
            for (k, v) in paires(&self.format) {
                let (k, v) = (rendre(&k, c, ""), rendre(&v, c, ""));
                if !k.is_empty() && !v.is_empty() {
                    ajouter(&mut x.e, k, v);
                }
            }
        }
        if trouves.is_empty() {
            for (k, v) in paires(self.defaut.as_deref().unwrap_or_default()) {
                ajouter(&mut x.e, k, v);
            }
        }
    }
}

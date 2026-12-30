//! Calculs confies a MongoDB. Il ne juge que ce qui est sur : il regroupe les
//! autres valeurs telles quelles, et urbex les lit, les juge et les compte avec
//! ses regles, chacune valant pour tous les documents qui la portent.

use super::{motif, Datation, Rangement};
use crate::bases::mongodb::{document_en_json, en_json};
use crate::langage::agregats::{Arg, Axe, Cle, Plan, Reduit, Resume, F};
use crate::langage::bases::documents::{aplatir, texte_brut, Calcul};
use crate::langage::bases::{federe::ORIGINES, intervalle, MAX_LIGNES};
use crate::langage::expr::cidr;
use crate::langage::graphes::Intervalle;
use crate::langage::recherche::R;
use crate::langage::temps::Pas;
use crate::langage::valeur::{Ligne, Nb, Val};
use anyhow::Result;
use mongodb::bson::{doc, Bson, Document};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Au-dela, un entier ne tient plus dans un flottant.
const GRAND: f64 = 9e15;
/// Decimales qu'un nombre peut avoir pour etre additionne par la source.
const DECIMALES: i32 = 20;
const TROP_DE_DECIMALES: i32 = 99;
/// Partage la partie decimale en deux, dont les sommes restent exactes.
const COUPE: f64 = 67_108_864.0;

/// D'ou une ligne tient un champ.
#[derive(Clone)]
enum Origine {
    Constante(String),
    /// Un champ des documents.
    Lue(String),
    /// Sa premiere valeur, ou celle-ci s'il n'en a pas.
    Premiere(String, String),
    /// Le champ de `_raw` : sans lui, le texte est le document entier.
    Texte(String),
}

/// Des champs lus tels quels, dans l'ordre de leurs cles.
type Champs = Vec<(String, Origine)>;

/// Un champ dont la source fait les comptes, ou aussi les sommes.
#[derive(Clone, PartialEq)]
struct Mesure {
    chemin: String,
    nombres: bool,
}

/// Comment un agregat se nourrit d'un groupe.
enum Emploi {
    /// De sa ligne, qui en vaut plusieurs.
    Ligne,
    Mesure(usize),
}

/// Ce qu'une requete calcule : des agregats du plan, par leur rang.
#[derive(Default)]
struct Partie {
    champs: Champs,
    mesures: Vec<Mesure>,
    aggs: Vec<(usize, Emploi)>,
}

fn chemin(c: &str) -> String {
    format!("${c}")
}

fn genre_parmi(x: &str, genres: &[&str]) -> Document {
    doc! { "$in": [{ "$type": x }, genres.to_vec()] }
}

/// Un nombre que la source compare et ecrit comme urbex. `NaN` est plus petit
/// que tous les autres.
fn nombre_sur(x: &str) -> Document {
    doc! { "$and": [
        genre_parmi(x, &["int", "long", "double"]), { "$gt": [x, -GRAND] }, { "$lt": [x, GRAND] },
    ] }
}

/// Une valeur seule, et presente.
fn valeur_seule(x: &str) -> Document {
    const SANS: [&str; 8] = [
        "missing",
        "null",
        "undefined",
        "array",
        "object",
        "minKey",
        "maxKey",
        "dbPointer",
    ];
    doc! { "$and": [{ "$not": [genre_parmi(x, &SANS)] }, { "$ne": [x, ""] }] }
}

/// Un texte qui remplit une condition.
fn texte_et(x: &str, condition: Document) -> Bson {
    let present = doc! { "$and": [{ "$ne": [x, ""] }, condition] };
    doc! { "$cond": [genre_parmi(x, &["string"]), present, false] }.into()
}

fn suit(x: &str, expression: String, options: &str) -> Document {
    doc! { "$regexMatch": {
        "input": x, "regex": { "$literal": expression }, "options": options
    } }
}

/// Une valeur telle quelle. Deux valeurs que la source dit egales et qui
/// s'ecrivent autrement, `200` et le decimal `200.0`, restent separees.
fn brute(x: &str) -> Document {
    let seule = |x: &str, tableau: Document, rien: Bson| {
        doc! { "$switch": {
            "branches": [
                { "case": genre_parmi(x, &["array"]), "then": tableau },
                { "case": genre_parmi(x, &["object"]), "then": rien },
                { "case": genre_parmi(x, &["decimal"]), "then": { "v": x, "t": { "$toString": x } } },
                {
                    "case": { "$and": [
                        genre_parmi(x, &["double"]),
                        { "$or": [{ "$lte": [x, -GRAND] }, { "$gte": [x, GRAND] }] },
                    ] },
                    "then": { "v": x, "t": "double" }
                },
            ],
            "default": x
        } }
    };
    let element = seule("$$e", doc! { "doute": true }, Bson::Null);
    let tableau = doc! { "l": { "$map": { "input": x, "as": "e", "in": element } } };
    seule(x, tableau, "$$REMOVE".into())
}

/// Nombre de decimales de `x`, celles de son ecriture la plus courte.
fn decimales(x: &str) -> Bson {
    fn entre(x: &str, bas: i32, haut: i32) -> Bson {
        if bas == haut {
            return bas.into();
        }
        let milieu = (bas + haut) / 2;
        doc! { "$cond": [
            { "$eq": [{ "$round": [x, milieu] }, x] },
            entre(x, bas, milieu),
            entre(x, milieu + 1, haut),
        ] }
        .into()
    }
    doc! { "$switch": {
        "branches": [
            { "case": { "$lte": [x, Bson::Null] }, "then": "$$REMOVE" },
            { "case": { "$eq": [{ "$trunc": x }, x] }, "then": 0 },
            { "case": { "$ne": [{ "$round": [x, DECIMALES] }, x] }, "then": TROP_DE_DECIMALES },
        ],
        "default": entre(x, 1, DECIMALES)
    } }
    .into()
}

/// Les textes d'une valeur rendue par [`brute`] ; faux si elle est douteuse.
fn relire(v: &Bson, out: &mut Vec<String>) -> bool {
    match v {
        Bson::Document(d) if d.contains_key("doute") => false,
        Bson::Document(d) => match (d.get("l"), d.get("v")) {
            (Some(Bson::Array(l)), _) => l.iter().all(|v| relire(v, out)),
            (_, Some(v)) => relire(v, out),
            _ => true,
        },
        v => {
            let mut champs = BTreeMap::new();
            aplatir(&en_json(v.clone()), "", &mut champs);
            out.extend(champs.into_values().flatten());
            true
        }
    }
}

/// Vrai si ce groupe porte un document entier.
fn entier(g: &Document) -> bool {
    let porte = |v: &Bson| {
        let mut lus = v.as_document().into_iter().flat_map(Document::values);
        lus.any(|v| v.as_document().is_some_and(|d| d.contains_key("doc")))
    };
    g.get_document("_id").is_ok_and(|id| id.values().any(porte))
}

fn f64_de(d: &Document, cle: &str) -> f64 {
    match d.get(cle) {
        Some(Bson::Int32(n)) => f64::from(*n),
        Some(Bson::Int64(n)) => *n as f64,
        Some(Bson::Double(f)) => *f,
        _ => 0.0,
    }
}

/// Motif d'un texte entier, sans la casse, que la source juge comme urbex.
fn exact(texte: &str, casse: bool, joker: &str) -> Option<String> {
    let mut out = String::new();
    for c in texte.chars() {
        match c {
            '*' => out += joker,
            c if !c.is_ascii() || c.is_ascii_control() => return None,
            c if c.is_ascii_alphabetic() && !casse => {
                out += &format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase());
            }
            c if c.is_ascii_alphanumeric() => out.push(c),
            c => {
                out.push('\\');
                out.push(c);
            }
        }
    }
    Some(out)
}

/// Des expressions vraies des seuls documents qui remplissent surement une
/// condition, et de ceux qui ne la remplissent surement pas.
#[derive(Default)]
struct Verdict {
    oui: Option<Bson>,
    non: Option<Bson>,
}

impl Verdict {
    fn inverse(self) -> Verdict {
        Verdict {
            oui: self.non,
            non: self.oui,
        }
    }
}

fn tous(l: Vec<Option<Bson>>) -> Option<Bson> {
    let l = l.into_iter().collect::<Option<Vec<_>>>()?;
    Some(doc! { "$and": l }.into())
}

fn un_seul(l: Vec<Option<Bson>>) -> Option<Bson> {
    let l: Vec<Bson> = l.into_iter().flatten().collect();
    (!l.is_empty()).then(|| doc! { "$or": l }.into())
}

fn verdict_de_champ(x: &str, op: &str, val: &str) -> Verdict {
    if let Some(n) = Nb::lire(val) {
        let op = match op {
            "=" => "$eq",
            "!=" => "$ne",
            "<" => "$lt",
            "<=" => "$lte",
            ">" => "$gt",
            _ => "$gte",
        };
        if !n.v.is_finite() || n.v.abs() >= GRAND {
            return Verdict::default();
        }
        let vrai = doc! { op: [x, n.v] };
        return Verdict {
            oui: Some(doc! { "$and": [nombre_sur(x), vrai.clone()] }.into()),
            non: Some(doc! { "$and": [nombre_sur(x), { "$not": [vrai] }] }.into()),
        };
    }
    let reseau = val.contains('/') && cidr(val, "0.0.0.0").is_some();
    if !matches!(op, "=" | "!=") || val.is_empty() || reseau {
        return Verdict::default();
    }
    let egal = if val.chars().all(|c| c == '*') {
        Verdict {
            oui: Some(valeur_seule(x).into()),
            non: None,
        }
    } else {
        let large = suit(x, format!(r"\A{}\z", motif(val)), "is");
        let juste = exact(val, false, ".*").map(|m| suit(x, format!(r"\A{m}\z"), "s"));
        Verdict {
            oui: juste.map(|j| texte_et(x, j)),
            non: Some(texte_et(x, doc! { "$not": [large] })),
        }
    };
    match op {
        "=" => egal,
        _ => egal.inverse(),
    }
}

impl Rangement {
    /// D'ou vient ce champ ; `None` si seul l'evenement le dit.
    fn origine(&self, nom: &str) -> Option<Origine> {
        let lisible = |c: &str| !self.detournes.contains(c) && !c.split('.').any(str::is_empty);
        if nom == "index" {
            return Some(Origine::Constante(self.index.clone()));
        }
        if ORIGINES.contains(&nom) {
            if !self.origines.contains(nom) {
                return None;
            }
            let (designe, sinon) = match nom {
                "source" => return Some(Origine::Constante(self.source.nom())),
                "host" => (&self.source.hote_champ, self.source.fournisseur.as_str()),
                _ => (&self.source.sourcetype, "mongodb"),
            };
            let (porteur, sinon) = super::porteur(designe, nom, sinon);
            return (lisible(porteur) && !porteur.contains('$'))
                .then(|| Origine::Premiere(porteur.to_string(), sinon.to_string()));
        }
        (self.colonnes.contains(nom) && lisible(nom)).then(|| Origine::Lue(nom.to_string()))
    }

    fn champs(&self, noms: BTreeSet<String>) -> Option<Champs> {
        let lire = |nom: String| {
            let texte = &self.source.texte;
            let origine = match nom.as_str() {
                "_raw" if texte.is_empty() || texte.contains('$') => return None,
                "_raw" if self.detournes.contains(texte) => return None,
                "_raw" => Origine::Texte(texte.clone()),
                n => self.origine(n)?,
            };
            Some((nom, origine))
        };
        noms.into_iter().map(lire).collect()
    }

    fn verdict(&self, r: &R) -> Verdict {
        let chacun = |l: &[R]| -> (Vec<_>, Vec<_>) {
            l.iter()
                .map(|r| self.verdict(r))
                .map(|v| (v.oui, v.non))
                .unzip()
        };
        match r {
            R::Tout => Verdict {
                oui: Some(true.into()),
                non: Some(false.into()),
            },
            R::Et(l) => {
                let (oui, non) = chacun(l);
                Verdict {
                    oui: tous(oui),
                    non: un_seul(non),
                }
            }
            R::Ou(l) => {
                let (oui, non) = chacun(l);
                Verdict {
                    oui: un_seul(oui),
                    non: tous(non),
                }
            }
            R::Non(r) => self.verdict(r).inverse(),
            R::Champ { nom, op, val } => match self.origine(nom) {
                Some(Origine::Lue(c)) => verdict_de_champ(&chemin(&c), op, val),
                _ => Verdict::default(),
            },
            R::Exact { nom, motif } => match self.origine(nom) {
                Some(Origine::Lue(c)) => {
                    let x = chemin(&c);
                    let Some(m) = exact(motif, true, ".*") else {
                        return Verdict::default();
                    };
                    let vrai = suit(&x, format!(r"\A{m}\z"), "s");
                    Verdict {
                        oui: Some(texte_et(&x, vrai.clone())),
                        non: Some(texte_et(&x, doc! { "$not": [vrai] })),
                    }
                }
                _ => Verdict::default(),
            },
            R::Mot { motif: mot, casse } => {
                if self.source.texte.is_empty() {
                    return Verdict::default();
                }
                let x = chemin(&self.source.texte);
                // Une lettre accentuee prolonge un mot : la source l'ignore.
                let voisin = r"[0-9A-Za-z]|[^\x00-\x7f]";
                let bord = |c: Option<char>, sens: &str| match c {
                    Some(c) if c.is_alphanumeric() => format!("(?{sens}{voisin})"),
                    _ => String::new(),
                };
                let juste = exact(mot, *casse, "[!-~]*").map(|m| {
                    let avant = bord(mot.chars().next(), "<!");
                    let apres = bord(mot.chars().last(), "!");
                    suit(&x, format!("{avant}{m}{apres}"), "s")
                });
                let large = suit(&x, motif(mot), "is");
                Verdict {
                    oui: juste.map(|j| texte_et(&x, j)),
                    non: Some(texte_et(&x, doc! { "$not": [large] })),
                }
            }
        }
    }

    /// Les requetes d'un plan ; `None` s'il demande plus que des groupes.
    fn parties(&self, plan: &Plan) -> Option<(Vec<Partie>, Option<i64>)> {
        let mut par = BTreeSet::new();
        let mut pas: Option<&Pas> = None;
        match &plan.cle {
            Cle::Champs(by) => par.extend(by.iter().cloned()),
            Cle::Carte(..) => return None,
            Cle::Case { x, serie } => {
                match x {
                    Axe::Aucun => {}
                    Axe::Temps(p) => pas = Some(p),
                    Axe::Decoupe(c, Intervalle::Temps(p)) if c == "_time" => pas = Some(p),
                    Axe::Champ(c) | Axe::Decoupe(c, _) => drop(par.insert(c.clone())),
                }
                par.extend(serie.champ.clone());
            }
        }
        let largeur = match pas {
            None => None,
            Some(p) => {
                self.datation?;
                let ms = intervalle(p.unite, p.n) * 1000.0;
                Some((ms >= 1.0 && ms.fract() == 0.0).then_some(ms as i64)?)
            }
        };
        let cles = self.champs(par.clone())?;
        let mut parties = vec![Partie {
            champs: cles,
            ..Default::default()
        }];
        // Les champs qu'une requete lit en plus des cles : chaque ensemble a la
        // sienne, sinon leurs valeurs se combineraient.
        let mut ajoutes = vec![BTreeSet::new()];
        for (i, a) in plan.aggs.iter().enumerate() {
            let mut lus = HashSet::new();
            match (&a.arg, a.f) {
                (Arg::Rien, F::Count) => {}
                (
                    Arg::Champ(c),
                    F::Count | F::Sum | F::Avg | F::Min | F::Max | F::Range | F::Par(_),
                ) => {
                    let Origine::Lue(chemin) = self.origine(c)? else {
                        return None;
                    };
                    let m = Mesure {
                        chemin,
                        nombres: a.f != F::Count,
                    };
                    let l = &mut parties[0].mesures;
                    let place = l.iter().position(|x| *x == m).unwrap_or_else(|| {
                        l.push(m);
                        l.len() - 1
                    });
                    parties[0].aggs.push((i, Emploi::Mesure(place)));
                    continue;
                }
                (
                    Arg::Champ(c),
                    F::Dc | F::Values | F::Mode | F::Median | F::Perc(_) | F::ExactPerc(_),
                ) => drop(lus.insert(c.clone())),
                (
                    Arg::Eval(e),
                    F::Count
                    | F::Dc
                    | F::Values
                    | F::Mode
                    | F::Median
                    | F::Perc(_)
                    | F::ExactPerc(_)
                    | F::Min
                    | F::Max,
                ) => {
                    if !e.lus(&mut lus) {
                        return None;
                    }
                }
                _ => return None,
            }
            let lus: BTreeSet<String> = lus
                .difference(&par.iter().cloned().collect())
                .cloned()
                .collect();
            let place = match ajoutes.iter().position(|l| *l == lus) {
                Some(p) => p,
                None => {
                    parties.push(Partie {
                        champs: self.champs(par.union(&lus).cloned().collect())?,
                        ..Default::default()
                    });
                    ajoutes.push(lus);
                    parties.len() - 1
                }
            };
            parties[place].aggs.push((i, Emploi::Ligne));
        }
        // La premiere compte les lignes : elle ne part pour rien d'autre que si
        // aucune autre ne peut le faire.
        if parties.len() > 1 && parties[0].aggs.is_empty() {
            parties.remove(0);
        }
        Some((parties, largeur))
    }

    /// L'instant d'un document, en millisecondes.
    fn instant(&self, d: Datation) -> Document {
        let x = chemin(&self.source.date);
        match d {
            Datation::Date => doc! { "$toLong": x },
            Datation::Nombre => {
                let ms = doc! { "$multiply": [&x, 1000.0] };
                let demi = doc! { "$cond": [{ "$gte": [&x, 0] }, 0.5, -0.5] };
                doc! { "$convert": {
                    "input": { "$trunc": { "$add": [ms, demi] } },
                    "to": "long", "onError": Bson::Null, "onNull": Bson::Null
                } }
            }
        }
    }

    /// Les etapes de la requete d'une partie.
    fn etapes(
        &self,
        partie: &Partie,
        conditions: &[(Champs, Verdict)],
        (largeur, etendue): (Option<i64>, bool),
        periode: (Option<i64>, Option<i64>),
        max: usize,
    ) -> Vec<Document> {
        let lire = |o: &Origine| match o {
            Origine::Constante(_) => None,
            Origine::Lue(c) | Origine::Premiere(c, _) => Some(Bson::from(brute(&chemin(c)))),
            Origine::Texte(c) => {
                let x = chemin(c);
                // Son texte est alors le document entier.
                let entier = doc! { "doc": "$$ROOT" };
                Some(doc! { "$cond": [valeur_seule(&x), brute(&x), entier] }.into())
            }
        };
        let mut etapes = vec![doc! { "$match": self.requete(periode.0, periode.1) }];
        let mut exclus: Vec<Bson> = conditions.iter().filter_map(|c| c.1.non.clone()).collect();
        if let Some(d) = self.datation {
            let x = chemin(&self.source.date);
            // Un tableau de dates n'en est pas une.
            let datee = match d {
                Datation::Date => genre_parmi(&x, &["date"]),
                Datation::Nombre => doc! { "$and": [
                    genre_parmi(&x, &["int", "long", "double"]),
                    { "$gt": [&x, f64::NEG_INFINITY] }, { "$lt": [&x, f64::INFINITY] },
                ] },
            };
            exclus.push(doc! { "$not": [datee] }.into());
        }
        if !exclus.is_empty() {
            etapes.push(doc! { "$match": { "$expr": { "$not": [{ "$or": exclus }] } } });
        }

        let mut projet = doc! { "_id": 0 };
        let mut cles = Document::new();
        for (i, (_, o)) in partie.champs.iter().enumerate() {
            if let Some(v) = lire(o) {
                projet.insert(format!("k{i}"), v);
                cles.insert(format!("k{i}"), format!("$k{i}"));
            }
        }
        for (i, (champs, v)) in conditions.iter().enumerate() {
            let mut lus = Document::new();
            for (j, (_, o)) in champs.iter().enumerate() {
                if let Some(v) = lire(o) {
                    lus.insert(format!("f{j}"), v);
                }
            }
            // `ici` : le document reste a juger, meme sans aucun de ces champs.
            lus.insert("ici", true);
            let lus = match &v.oui {
                Some(oui) => doc! { "$cond": [oui.clone(), "$$REMOVE", lus] },
                None => lus,
            };
            projet.insert(format!("c{i}"), lus);
            cles.insert(format!("c{i}"), format!("$c{i}"));
        }
        let mut mesures = doc! { "n": { "$sum": 1 } };
        if let Some(d) = self.datation {
            if etendue || largeur.is_some() || d == Datation::Nombre {
                projet.insert("t", self.instant(d));
            }
            if etendue {
                mesures.insert("debut", doc! { "$min": "$t" });
                mesures.insert("fin", doc! { "$max": "$t" });
            }
        }
        let mut comptees = Document::new();
        let mut triees = Document::new();
        for (i, m) in partie.mesures.iter().enumerate() {
            let brut = chemin(&m.chemin);
            let (x, r, d) = (format!("x{i}"), format!("r{i}"), format!("d{i}"));
            let v = chemin(&x);
            cles.insert(&r, chemin(&r));
            if !m.nombres {
                projet.insert(x, doc! { "$cond": [valeur_seule(&brut), 1, 0] });
                let tableau = genre_parmi(&brut, &["array"]);
                projet.insert(r, doc! { "$cond": [tableau, brute(&brut), "$$REMOVE"] });
                mesures.insert(format!("n{i}"), doc! { "$sum": v });
                continue;
            }
            let sur = nombre_sur(&brut);
            projet.insert(&x, doc! { "$cond": [sur.clone(), &brut, "$$REMOVE"] });
            projet.insert(&r, doc! { "$cond": [sur, "$$REMOVE", brute(&brut)] });
            comptees.insert(&d, decimales(&v));
            let trop = doc! { "$eq": [chemin(&d), TROP_DE_DECIMALES] };
            triees.insert(&x, doc! { "$cond": [trop.clone(), "$$REMOVE", &v] });
            triees.insert(&d, doc! { "$cond": [trop.clone(), "$$REMOVE", chemin(&d)] });
            triees.insert(&r, doc! { "$cond": [trop, &v, chemin(&r)] });
            let reste = doc! { "$subtract": [&v, { "$trunc": &v }] };
            let haut = doc! { "$divide": [
                { "$trunc": { "$multiply": [reste.clone(), COUPE] } }, COUPE
            ] };
            let present = doc! { "$cond": [{ "$gt": [&v, Bson::Null] }, 1, 0] };
            mesures.insert(format!("n{i}"), doc! { "$sum": present });
            mesures.insert(format!("s{i}"), doc! { "$sum": { "$trunc": &v } });
            mesures.insert(format!("h{i}"), doc! { "$sum": haut.clone() });
            mesures.insert(
                format!("b{i}"),
                doc! { "$sum": { "$subtract": [reste, haut] } },
            );
            mesures.insert(format!("min{i}"), doc! { "$min": &v });
            mesures.insert(format!("max{i}"), doc! { "$max": &v });
            mesures.insert(&d, doc! { "$max": chemin(&d) });
        }
        if let Some(ms) = largeur {
            // Avant 1970, le reste est negatif.
            let reste = doc! { "$mod": [{ "$add": [{ "$mod": ["$t", ms] }, ms] }, ms] };
            cles.insert("t", doc! { "$subtract": ["$t", reste] });
        }
        etapes.push(doc! { "$project": projet });
        if self.datation == Some(Datation::Nombre) {
            // La periode se juge a la milliseconde, comme dans urbex.
            let mut bornes = doc! { "$ne": Bson::Null };
            for (op, ms) in [("$gte", periode.0), ("$lte", periode.1)] {
                if let Some(ms) = ms {
                    bornes.insert(op, ms);
                }
            }
            etapes.push(doc! { "$match": { "t": bornes } });
        }
        if !comptees.is_empty() {
            etapes.push(doc! { "$set": comptees });
            etapes.push(doc! { "$set": triees });
        }
        let id = match cles.is_empty() {
            true => Bson::Null,
            false => cles.into(),
        };
        let mut groupe = doc! { "_id": id };
        groupe.extend(mesures);
        etapes.push(doc! { "$group": groupe });
        etapes.push(doc! { "$limit": max as i64 + 1 });
        etapes
    }

    /// Verse un groupe dans `total` ; `None` si urbex doit lire les documents.
    fn verser(
        &self,
        plan: &Plan,
        partie: &Partie,
        conditions: &[(&R, &Champs)],
        premiere: bool,
        g: &Document,
        total: &mut Reduit,
    ) -> Option<()> {
        let vide = Document::new();
        let id = g.get_document("_id").unwrap_or(&vide);
        let remplir = |champs: &Champs, de: &Document, cle: &str| -> Option<Ligne> {
            let mut l = Ligne::new();
            for (i, (nom, o)) in champs.iter().enumerate() {
                let mut v = Vec::new();
                let brut = de.get(format!("{cle}{i}"));
                if let (Origine::Texte(c), Some(Bson::Document(d))) = (o, brut) {
                    if let Ok(d) = d.get_document("doc") {
                        v.push(texte_brut(&document_en_json(d.clone()), c));
                    }
                }
                if let Some(b) = brut.filter(|_| v.is_empty()) {
                    if !relire(b, &mut v) {
                        return None;
                    }
                }
                let v = match o {
                    Origine::Constante(c) => Val::txt(c),
                    Origine::Lue(_) => Val::liste(v),
                    Origine::Premiere(_, sinon) => {
                        Val::Txt(v.into_iter().next().unwrap_or_else(|| sinon.clone()))
                    }
                    Origine::Texte(_) => Val::Txt(v.into_iter().next()?),
                };
                if !v.est_nul() {
                    l.insert(nom.clone(), v);
                }
            }
            Some(l)
        };
        for (i, (r, champs)) in conditions.iter().enumerate() {
            let Ok(lus) = id.get_document(format!("c{i}")) else {
                continue;
            };
            if !r.accepte(&remplir(champs, lus, "f")?) {
                return Some(());
            }
        }
        let mut l = remplir(&partie.champs, id, "k")?;
        if let Some(Bson::Int64(ms)) = id.get("t") {
            l.insert("_time".into(), Val::nb(*ms as f64 / 1000.0));
        }
        let n = f64_de(g, "n") as u64;
        if premiere {
            total.lignes += n as usize;
            if plan.etendue.is_some() && self.datation.is_some() {
                total.elargir(f64_de(g, "debut") / 1000.0, f64_de(g, "fin") / 1000.0);
            }
        }
        let mut restes: Vec<Option<Ligne>> = Vec::new();
        for (i, m) in partie.mesures.iter().enumerate() {
            let mut v = Vec::new();
            if !id.get(format!("r{i}")).is_none_or(|b| relire(b, &mut v)) {
                return None;
            }
            let v = Val::liste(v);
            restes.push((!v.est_nul()).then(|| Ligne::from([(m.chemin.clone(), v)])));
        }
        if plan.aggs.is_empty() {
            return Some(());
        }
        for k in plan.cle.de(&l) {
            let accus = total
                .groupes
                .entry(k)
                .or_insert_with(|| plan.aggs.iter().map(|a| a.accu()).collect());
            for (i, emploi) in &partie.aggs {
                let a = &plan.aggs[*i];
                let Emploi::Mesure(m) = emploi else {
                    a.pousser_fois(&mut accus[*i], &l, n);
                    continue;
                };
                accus[*i].fusionner(a.resume(resume_de(g, *m)));
                if let Some(l) = &restes[*m] {
                    let mut autres = a.accu();
                    a.pousser_fois(&mut autres, l, n);
                    accus[*i].fusionner(autres);
                }
            }
        }
        Some(())
    }

    /// Le calcul fait par la source ; `None` si urbex doit lire les documents.
    /// La periode exclut `fin`.
    pub(super) fn calcul(
        &self,
        plan: &Plan,
        debut: Option<i64>,
        fin: Option<i64>,
        limite: usize,
    ) -> Result<Option<Calcul>> {
        let releve = plan.aggs.is_empty() && plan.etendue.is_none();
        let datee = plan
            .etendue
            .as_deref()
            .is_none_or(|c| c == "_time" && self.datation.is_some());
        if self.source.tout_lire || plan.colonnes || releve || !datee {
            return Ok(None);
        }
        let Some((parties, largeur)) = self.parties(plan) else {
            return Ok(None);
        };
        let mut conditions = Vec::new();
        for r in &self.conditions {
            let mut lus = HashSet::new();
            r.lus(&mut lus);
            let Some(champs) = self.champs(lus.into_iter().collect()) else {
                return Ok(None);
            };
            conditions.push((champs, self.verdict(r)));
        }
        let juges: Vec<(&R, &Champs)> = self
            .conditions
            .iter()
            .zip(conditions.iter().map(|c| &c.0))
            .collect();
        // Au-dela, regrouper n'economise plus rien.
        let max = limite.saturating_mul(10);
        let mut total = Reduit::default();
        let mut envois = Vec::new();
        let temps = (largeur, plan.etendue.is_some());
        for (i, partie) in parties.iter().enumerate() {
            let periode = (debut, fin.map(|f| f - 1));
            let etapes = self.etapes(partie, &conditions, temps, periode, max);
            envois.push(Bson::from(etapes.clone()).to_string());
            let (mut lus, mut entiers) = (0, 0);
            let acheve = self.client.agreger(etapes, |g| {
                lus += 1;
                entiers += usize::from(entier(&g));
                lus <= max
                    && entiers <= MAX_LIGNES
                    && self
                        .verser(plan, partie, &juges, i == 0, &g, &mut total)
                        .is_some()
            })?;
            if !acheve {
                return Ok(None);
            }
        }
        Ok(Some(Calcul {
            total,
            envoi: envois.join(" ; "),
            entiers: false,
            tronque: false,
        }))
    }
}

/// Ce que la source a compte et additionne d'une mesure.
fn resume_de(g: &Document, i: usize) -> Resume {
    let lire = |nom: &str| f64_de(g, &format!("{nom}{i}"));
    let borne = |nom: &str| {
        let mut v = Vec::new();
        relire(g.get(format!("{nom}{i}"))?, &mut v);
        v.pop()
    };
    let n = lire("n") as u64;
    let (min, max) = (borne("min"), borne("max"));
    Resume {
        n,
        nombres: if min.is_some() { n } else { 0 },
        somme: lire("s"),
        restes: [lire("h"), lire("b")],
        decimales: lire("d") as i32,
        min,
        max,
        ..Default::default()
    }
}

//! `index=federated:<nom>` sur une collection MongoDB. Un champ peut y changer
//! de type d'un document a l'autre : un filtre envoye retient donc aussi les
//! valeurs d'autres types que son texte pourrait egaler, et urbex refiltre.

use super::documents::{aplatir, evenement_de, Calcul, Origines};
use super::Distante;
use crate::bases::mongodb::{document_en_json, Client, Collection};
use crate::event::Event;
use crate::langage::agregats::Plan;
use crate::langage::expr::cidr;
use crate::langage::recherche::R;
use crate::langage::valeur::{Ligne, Nb, Val};
use anyhow::{anyhow, bail, Result};
use mongodb::bson::{doc, oid::ObjectId, Bson, DateTime, Document};
use std::collections::{BTreeMap, HashSet};

mod calculs;

/// Ce que la source fait d'une condition.
enum Filtre {
    /// Rien : urbex juge seul.
    Rien,
    /// Aucun document ne la remplit.
    Aucun,
    Requete(Document),
}

/// Comment une collection date ses documents.
#[derive(Clone, Copy, PartialEq)]
enum Datation {
    Date,
    /// Des secondes.
    Nombre,
}

/// Types dont le texte ne se compare pas dans la source : urbex les juge.
const RARES: [&str; 6] = [
    "binData",
    "regex",
    "javascript",
    "symbol",
    "timestamp",
    "javascriptWithScope",
];
const NOMBRES: [&str; 4] = ["int", "long", "double", "decimal"];

pub(in crate::langage) struct Rangement {
    index: String,
    source: Collection,
    client: Client,
    datation: Option<Datation>,
    /// Champs qui sont ceux des documents : ce qui s'y applique peut partir.
    colonnes: HashSet<String>,
    origines: HashSet<&'static str>,
    filtres: Vec<Document>,
    /// Champs dont le chemin ne mene pas a la valeur, pour la source.
    detournes: HashSet<String>,
    /// Tout ce que la recherche exige.
    conditions: Vec<R>,
}

/// Releve les champs dont un nom contient un point, ou qui sont dans un tableau
/// de tableaux : la source les chercherait ailleurs.
fn relever(v: &Bson, chemin: &str, detourne: bool, out: &mut HashSet<String>) {
    match v {
        Bson::Document(d) => {
            for (k, v) in d {
                let c = match chemin {
                    "" => k.clone(),
                    c => format!("{c}.{k}"),
                };
                relever(v, &c, detourne || k.contains('.'), out);
            }
        }
        Bson::Array(l) => {
            for v in l {
                relever(v, chemin, detourne || matches!(v, Bson::Array(_)), out);
            }
        }
        _ if detourne => drop(out.insert(chemin.to_string())),
        _ => {}
    }
}

/// La valeur au bout d'un chemin, hors des tableaux.
fn au_bout<'a>(d: &'a Document, chemin: &str) -> Option<&'a Bson> {
    if let Some(v) = d.get(chemin) {
        return Some(v);
    }
    let (tete, suite) = chemin.split_once('.')?;
    au_bout(d.get(tete)?.as_document()?, suite)
}

/// Expression reguliere d'un texte ou `*` est un joker. Hors de l'ASCII, la
/// casse se plie autrement que dans urbex : tout y convient.
fn motif(texte: &str) -> String {
    let mut out = String::new();
    for c in texte.chars() {
        match c {
            c if c.is_ascii_alphanumeric() => out.push(c),
            '*' => out += ".*",
            c if c.is_ascii() && !c.is_ascii_control() => {
                out.push('\\');
                out.push(c);
            }
            _ => out += ".*",
        }
    }
    out
}

/// Les documents dont `champ` peut remplir la comparaison, et d'autres.
fn comparaison(champ: &str, op: &str, val: &str) -> Option<Document> {
    let est = |types: &[&str]| doc! { champ: { "$type": types.to_vec() } };
    let mut l: Vec<Document> = Vec::new();
    // Au-dela, urbex arrondit les entiers et la source non.
    let nombre = match Nb::lire(val).map(|n| n.v) {
        Some(v) if !v.is_finite() || v.abs() >= 9e15 => return None,
        v => v,
    };
    // Un decimal et un flottant de meme ecriture different de peu.
    let autour = |v: f64| match v.fract() == 0.0 {
        true => (v, v),
        false => (v - v.abs() * 1e-14, v + v.abs() * 1e-14),
    };
    match (op, nombre) {
        ("=", Some(v)) => {
            let (bas, haut) = autour(v);
            l.push(doc! { champ: { "$gte": bas, "$lte": haut } });
            // `200` egale aussi les textes `200.0` et `2e2`.
            l.push(doc! { champ: { "$regex": r"^[-+]?[0-9.]" } });
        }
        ("=", None) => {
            if val.contains('/') && cidr(val, "0.0.0.0").is_some() {
                l.push(est(&["string"]));
            } else {
                let m = format!("^{}$", motif(val));
                l.push(doc! { champ: { "$regex": m, "$options": "is" } });
            }
            if val.contains('*') {
                l.push(est(&NOMBRES));
                l.push(est(&["bool", "objectId", "date"]));
            } else {
                let bas = val.to_ascii_lowercase();
                match bas.as_str() {
                    "true" | "false" => l.push(doc! { champ: bas == "true" }),
                    "nan" | "infinity" | "-infinity" => l.push(est(&NOMBRES)),
                    _ => {}
                }
                if val.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '+')) {
                    l.push(est(&["date"]));
                }
            }
        }
        (">" | ">=" | "<" | "<=", Some(v)) => {
            let (bas, haut) = autour(v);
            l.push(match op.starts_with('>') {
                true => doc! { champ: { "$gte": bas } },
                false => doc! { champ: { "$lte": haut } },
            });
            // Un texte se compare comme un texte, meme a un nombre.
            l.push(est(&["string", "bool", "objectId", "date"]));
            l.push(doc! { champ: f64::NAN });
        }
        // Le champ doit exister.
        _ => return Some(doc! { champ: { "$exists": true } }),
    }
    if let Ok(i) = ObjectId::parse_str(val) {
        l.push(doc! { champ: i });
    }
    l.push(est(&RARES));
    Some(doc! { "$or": l })
}

impl Rangement {
    pub(super) fn new(
        index: &str,
        source: Collection,
        client: Client,
        calcules: impl FnOnce(&HashSet<String>) -> Option<HashSet<String>>,
    ) -> Result<Rangement> {
        let lus = client
            .echantillon()
            .map_err(|e| anyhow!("Cannot read the dataset of '{index}': {e:#}"))?;
        let datation = match source.date.as_str() {
            "" => None,
            d => {
                let mut vus = lus.iter().filter_map(|l| au_bout(l, d)).peekable();
                let vide = vus.peek().is_none();
                let mut nombre = false;
                let date = vus.any(|v| {
                    nombre |= matches!(v, Bson::Int32(_) | Bson::Int64(_) | Bson::Double(_));
                    matches!(v, Bson::DateTime(_))
                });
                match (date, nombre) {
                    (true, _) => Some(Datation::Date),
                    (_, true) => Some(Datation::Nombre),
                    _ if vide && lus.is_empty() => Some(Datation::Date),
                    _ if vide => bail!(
                        "The timefield '{d}' of '{index}' is not a field of '{}'.",
                        source.nom()
                    ),
                    _ => bail!("The timefield '{d}' of '{index}' is neither a date nor a number."),
                }
            }
        };
        let mut champs = BTreeMap::new();
        let mut detournes = HashSet::new();
        for d in lus {
            for (k, v) in &d {
                relever(v, k, k.contains('.'), &mut detournes);
            }
            aplatir(&document_en_json(d), "", &mut champs);
        }
        let champs: HashSet<String> = champs.into_keys().collect();
        let calcules = calcules(&champs);
        let libre = |c: &str| calcules.as_ref().is_some_and(|l| !l.contains(c));
        let colonnes = champs
            .into_iter()
            .filter(|c| !super::federe::RESERVES.contains(&c.as_str()))
            .filter(|c| (c == "_id" || !c.starts_with('_')) && libre(c))
            // Un tel nom ne s'ecrit pas dans un filtre.
            .filter(|c| !c.split('.').any(|p| p.is_empty() || p.starts_with('$')))
            .collect();
        let origines = super::federe::ORIGINES
            .into_iter()
            .filter(|c| libre(c))
            .collect();
        Ok(Rangement {
            index: index.to_string(),
            source,
            client,
            datation,
            colonnes,
            origines,
            filtres: Vec::new(),
            detournes,
            conditions: Vec::new(),
        })
    }

    fn champ(&self, r: &R, nom: &str, op: &str, val: &str) -> Filtre {
        let vraie = |valeur: &str| {
            let mut l = Ligne::new();
            l.insert(nom.to_string(), Val::txt(valeur));
            r.accepte(&l)
        };
        if !super::federe::ORIGINES.contains(&nom) {
            if !self.colonnes.contains(nom) {
                return Filtre::Rien;
            }
            return comparaison(nom, op, val).map_or(Filtre::Rien, Filtre::Requete);
        }
        if !self.origines.contains(nom) {
            return Filtre::Rien;
        }
        let (porteur, sinon) = match nom {
            "source" => {
                return match vraie(&self.source.nom()) {
                    true => Filtre::Rien,
                    false => Filtre::Aucun,
                }
            }
            "host" => (&self.source.hote_champ, self.source.fournisseur.as_str()),
            _ => (&self.source.sourcetype, "mongodb"),
        };
        // Un document sans le champ passe avec la valeur de repli.
        if vraie(sinon) {
            return Filtre::Rien;
        }
        let porteur = if porteur.is_empty() { nom } else { porteur };
        comparaison(porteur, op, val).map_or(Filtre::Rien, Filtre::Requete)
    }

    /// Un mot du texte brut. Sans champ designe, ce texte est le document
    /// entier, que la source ne sait pas fouiller.
    fn mot(&self, mot: &str) -> Filtre {
        let nom = self.source.texte.as_str();
        if nom.is_empty() || !mot.chars().any(char::is_alphanumeric) {
            return Filtre::Rien;
        }
        Filtre::Requete(doc! { "$or": [
            { nom: { "$regex": motif(mot), "$options": "is" } },
            { nom: { "$not": { "$type": "string" } } },
            // Un texte vide laisse la place au document entier.
            { nom: "" },
        ] })
    }

    fn juger(&self, r: &R) -> Filtre {
        match r {
            R::Et(l) => {
                let mut tous = Vec::new();
                for r in l {
                    match self.juger(r) {
                        Filtre::Aucun => return Filtre::Aucun,
                        Filtre::Requete(q) => tous.push(q),
                        Filtre::Rien => {}
                    }
                }
                match tous.is_empty() {
                    true => Filtre::Rien,
                    false => Filtre::Requete(doc! { "$and": tous }),
                }
            }
            R::Ou(l) => {
                let mut tous = Vec::new();
                let mut ouvert = false;
                for r in l {
                    match self.juger(r) {
                        Filtre::Requete(q) => tous.push(q),
                        Filtre::Rien => ouvert = true,
                        Filtre::Aucun => {}
                    }
                }
                match (ouvert, tous.is_empty()) {
                    (true, _) => Filtre::Rien,
                    (false, true) => Filtre::Aucun,
                    _ => Filtre::Requete(doc! { "$or": tous }),
                }
            }
            R::Mot { motif, .. } => self.mot(motif),
            R::Champ { nom, .. } if nom == "index" => Filtre::Rien,
            R::Champ { nom, op, val } => self.champ(r, nom, op, val),
            R::Exact { nom, motif } => self.champ(r, nom, "=", motif),
            // La negation d'un filtre trop large en oublierait.
            _ => Filtre::Rien,
        }
    }

    /// Retient ce que la source sait d'une condition exigee ; faux si aucun
    /// document ne la remplit.
    pub(super) fn filtrer(&mut self, r: &R) -> bool {
        if self.source.tout_lire {
            return true;
        }
        self.conditions.push(r.clone());
        match self.juger(r) {
            Filtre::Aucun => return false,
            Filtre::Requete(q) => self.filtres.push(q),
            Filtre::Rien => {}
        }
        true
    }

    /// La recherche envoyee pour cette periode ; `fin` comprise.
    fn requete(&self, debut: Option<i64>, fin: Option<i64>) -> Document {
        let mut tous = self.filtres.clone();
        if let Some(d) = self.datation {
            let borne = |ms: i64, exces: f64| match d {
                Datation::Date => Bson::DateTime(DateTime::from_millis(ms)),
                Datation::Nombre => Bson::Double(ms as f64 / 1000.0 + exces),
            };
            let genres = match d {
                Datation::Date => vec!["date"],
                Datation::Nombre => vec!["int", "long", "double"],
            };
            let mut bornes = doc! { "$type": genres };
            let (debut, fin) = match self.source.tout_lire {
                true => (None, None),
                false => (debut, fin),
            };
            if let Some(ms) = debut {
                bornes.insert("$gte", borne(ms, -0.001));
            }
            if let Some(ms) = fin {
                bornes.insert("$lte", borne(ms, 0.001));
            }
            // Un evenement a toujours une date.
            tous.push(doc! { self.source.date.as_str(): bornes });
        }
        match tous.len() {
            0 => doc! {},
            1 => tous.remove(0),
            _ => doc! { "$and": tous },
        }
    }

    fn evenement(&self, d: Document) -> Option<Event> {
        let time = match (self.datation, au_bout(&d, &self.source.date)) {
            (None, _) => 0,
            (Some(Datation::Date), Some(Bson::DateTime(t))) => t.timestamp_millis(),
            (Some(Datation::Nombre), Some(v)) => {
                let s = match v {
                    Bson::Int32(n) => *n as f64,
                    Bson::Int64(n) => *n as f64,
                    Bson::Double(f) if f.is_finite() => *f,
                    _ => return None,
                };
                (s * 1000.0).round() as i64
            }
            _ => return None,
        };
        let origines = Origines {
            index: &self.index,
            source: &self.source.nom(),
            texte: &self.source.texte,
            host: porteur(&self.source.hote_champ, "host", &self.source.fournisseur),
            sourcetype: porteur(&self.source.sourcetype, "sourcetype", "mongodb"),
        };
        Some(evenement_de(&document_en_json(d), time, &origines))
    }
}

/// Le champ qui porte une origine, et sa valeur a defaut.
fn porteur<'a>(designe: &'a str, nom: &'a str, sinon: &'a str) -> (&'a str, &'a str) {
    (if designe.is_empty() { nom } else { designe }, sinon)
}

impl Distante for Rangement {
    fn lire(
        &mut self,
        max: usize,
        debut: Option<i64>,
        fin: Option<i64>,
    ) -> Result<(Vec<Event>, bool)> {
        let tri = match self.datation {
            Some(_) => doc! { self.source.date.as_str(): -1 },
            None => doc! {},
        };
        let mut l = self
            .client
            .chercher(self.requete(debut, fin), tri, max.saturating_add(1))
            .map_err(|e| anyhow!("Cannot search '{}': {e:#}", self.index))?;
        let reste = l.len() > max;
        l.truncate(max);
        let dans_la_periode = |e: &Event| {
            self.datation.is_none()
                || (debut.is_none_or(|d| e.time >= d) && fin.is_none_or(|f| e.time <= f))
        };
        let events = l.into_iter().filter_map(|d| self.evenement(d));
        Ok((events.filter(dans_la_periode).collect(), reste))
    }

    fn datee(&self) -> bool {
        self.datation.is_some()
    }

    fn colonnes(&self) -> &HashSet<String> {
        &self.colonnes
    }

    fn index(&self) -> &str {
        &self.index
    }

    fn calculer(
        &self,
        plan: &Plan,
        debut: Option<i64>,
        fin: Option<i64>,
        limite: usize,
    ) -> Result<Option<Calcul>> {
        self.calcul(plan, debut, fin, limite)
    }

    fn annonce(&self, debut: Option<i64>, fin: Option<i64>) -> String {
        format!(
            "Search sent to '{}': {}",
            self.source.fournisseur,
            self.requete(debut, fin)
        )
    }
}

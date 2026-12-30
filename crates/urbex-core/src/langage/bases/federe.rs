//! `index=federated:<nom>` : une table lue comme un index. La recherche y est
//! ecrite en UPL ; la base filtre et calcule quand elle repond comme urbex, sinon
//! elle rend plus de lignes et urbex acheve.

use super::ailleurs::Ailleurs;
use super::collections::Rangement;
use super::documents::{Calcul, Indexe};
use super::{condition, traduire, DELAI, MAX_LIGNES};
use crate::bases::dates::ecrite;
use crate::bases::federation::Federe;
use crate::bases::sql::Source;
use crate::bases::{Base, Classe, Colonne, Rangee};
use crate::connaissances::chemin;
use crate::event::{Event, FieldValue};
use crate::joker::suit_joker;
use crate::langage::agregats::{Plan, Reduit};
use crate::langage::enrichir::produits_de;
use crate::langage::recherche::R;
use crate::langage::utiles::Noms;
use crate::langage::valeur::{Ligne, Nb, Val};
use crate::langage::Moteur;
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, NaiveDate, NaiveDateTime};
use std::collections::HashSet;

/// `sourcetype` d'une ligne qu'aucune colonne ne nomme.
const SORTE: &str = "db";

/// Champs que l'evenement porte sans les tenir d'une colonne du meme nom.
pub(super) const RESERVES: &[&str] = &[
    "_time",
    "_raw",
    "index",
    "host",
    "source",
    "sourcetype",
    "linecount",
    "splunk_server",
    "eventtype",
    "tag",
];

/// Champs que tout evenement porte, et qu'une base peut donner.
pub(super) const ORIGINES: [&str; 3] = ["host", "source", "sourcetype"];

/// D'ou un de ces champs tient sa valeur.
enum Origine {
    /// La meme pour toute la table.
    Constante(String),
    /// Le texte d'une colonne, et la valeur des lignes qui n'en ont pas.
    Lue(Colonne, String),
}

/// La meme condition, portee sur un autre champ.
fn renommee(r: &R, de: &str, vers: &str) -> R {
    let tous = |l: &[R]| l.iter().map(|r| renommee(r, de, vers)).collect();
    match r {
        R::Et(l) => R::Et(tous(l)),
        R::Ou(l) => R::Ou(tous(l)),
        R::Non(r) => R::Non(Box::new(renommee(r, de, vers))),
        R::Champ { nom, op, val } if nom == de => R::Champ {
            nom: vers.to_string(),
            op,
            val: val.clone(),
        },
        R::Exact { nom, motif } if nom == de => R::Exact {
            nom: vers.to_string(),
            motif: motif.clone(),
        },
        r => r.clone(),
    }
}

/// Vrai si une ligne qui n'a que ce champ passe la condition.
fn vraie_pour(r: &R, champ: &str, valeur: &str) -> bool {
    let mut l = Ligne::new();
    l.insert(champ.to_string(), Val::txt(valeur));
    r.accepte(&l)
}

/// Ce que la table fait d'une condition.
enum Sort {
    /// Toutes ses lignes la remplissent.
    Toutes,
    /// Aucune.
    Aucune,
    Sql(String),
    /// urbex la juge sur les lignes lues.
    Ici,
}

/// Ou chercher ce que demande une recherche.
pub(in crate::langage) enum Lieu {
    /// Dans les index du serveur.
    Local,
    /// Index federe inconnu ou interdit : rien, sans message, comme Splunk.
    Rien,
    Table(Box<Distant>),
    /// Des index d'un moteur de texte.
    Documents(Box<Indexe>),
    /// Une collection MongoDB.
    Collection(Box<Rangement>),
    /// Un index d'un autre Splunk.
    Splunk(Box<Ailleurs>),
}

/// Une source distante, pour la lecture de ses evenements.
pub(in crate::langage) trait Distante {
    /// Les evenements retenus, du plus recent au plus ancien, `max` au plus, et
    /// vrai s'il en restait. `debut` et `fin` sont inclus.
    fn lire(
        &mut self,
        max: usize,
        debut: Option<i64>,
        fin: Option<i64>,
    ) -> Result<(Vec<Event>, bool)>;
    /// Vrai si les evenements portent une date.
    fn datee(&self) -> bool;
    /// Champs dont la source fait foi.
    fn colonnes(&self) -> &HashSet<String>;
    fn index(&self) -> &str;
    /// Ce qui est envoye a la source.
    fn annonce(&self, debut: Option<i64>, fin: Option<i64>) -> String;
    /// Le calcul fait par la source, sur tous ses evenements ; `None` si elle ne
    /// repondrait pas comme urbex. La periode exclut `fin`.
    fn calculer(
        &self,
        _plan: &Plan,
        _debut: Option<i64>,
        _fin: Option<i64>,
        _limite: usize,
    ) -> Result<Option<Calcul>> {
        Ok(None)
    }
    /// Ce qui peut manquer a la reponse.
    fn reserve(&self) -> Option<String> {
        None
    }
}

/// La table d'un index federe, et ce que la base fera de la recherche.
pub(in crate::langage) struct Distant {
    index: String,
    federe: Federe,
    base: Box<dyn Base>,
    source: Source,
    date: Option<Colonne>,
    /// Fuseau des dates que la base rend sans le leur.
    zone: Fuseau,
    /// Fuseau dans lequel la base les garde.
    zone_base: Fuseau,
    /// La base retient exactement les lignes de la recherche.
    exact: bool,
    /// Colonnes qui sont des champs : ce qui s'y applique peut partir.
    colonnes: HashSet<String>,
    /// Parmi [`ORIGINES`], ceux qu'aucune regle ne recalcule.
    origines: HashSet<&'static str>,
}

/// Les index que la recherche nomme, partout dans la condition.
pub(super) fn nommes<'a>(r: &'a R, out: &mut Vec<&'a str>) {
    match r {
        R::Et(l) | R::Ou(l) => l.iter().for_each(|r| nommes(r, out)),
        R::Non(r) => nommes(r, out),
        R::Champ { nom, val, .. } if nom == "index" => out.push(val),
        _ => {}
    }
}

pub(super) fn federe_nomme(v: &str) -> bool {
    v.to_ascii_lowercase().starts_with("federated:")
}

/// Vrai si la recherche nomme un index federe.
pub(in crate::langage) fn est_federee(r: &R) -> bool {
    let mut l = Vec::new();
    nommes(r, &mut l);
    l.into_iter().any(federe_nomme)
}

/// Les conditions que la recherche exige toutes.
fn exigees<'a>(r: &'a R, out: &mut Vec<&'a R>) {
    match r {
        R::Et(l) => l.iter().for_each(|r| exigees(r, out)),
        R::Tout => {}
        r => out.push(r),
    }
}

/// Instant, en millisecondes, d'une date telle qu'une base l'ecrit.
fn instant(v: &str, c: &Colonne, zone: Fuseau) -> Option<i64> {
    if c.classe.numerique() {
        let s = v.parse::<f64>().ok().filter(|s| s.is_finite())?;
        return Some((s * 1000.0).floor() as i64);
    }
    let v = v.replacen('T', " ", 1);
    for forme in ["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%.f %:z"] {
        if let Ok(d) = DateTime::parse_from_str(&v, forme) {
            return Some(d.timestamp_millis());
        }
    }
    let naive = NaiveDateTime::parse_from_str(&v, "%Y-%m-%d %H:%M:%S%.f");
    let naive = naive.ok().or_else(|| {
        let jour = NaiveDate::parse_from_str(&v, "%Y-%m-%d").ok()?;
        jour.and_hms_opt(0, 0, 0)
    })?;
    Some(zone.instant(naive))
}

impl Distant {
    /// Borne la requete a la periode. Faux si la base rend plus de lignes que
    /// la periode n'en a.
    fn borner(&mut self, debut: Option<i64>, fin: Option<i64>) -> bool {
        let Some(c) = self.date.clone() else {
            return true;
        };
        let d = self.source.dialecte;
        let nom = d.nom(&c.nom);
        // Un evenement a toujours une date.
        self.source.filtrer(format!("{nom} IS NOT NULL"));
        if let Some(x) = d.finie(&c) {
            self.source.filtrer(x);
        }
        // `fin` est exclue.
        let bornes = [(">=", debut), ("<", fin)];
        if bornes.iter().all(|b| b.1.is_none()) {
            return !matches!(c.classe, Classe::Texte | Classe::Autre | Classe::Booleen);
        }
        if c.classe.numerique() {
            let mut exact = true;
            for (op, ms) in bornes {
                let Some(ms) = ms else { continue };
                match d.nombre(&c, op, &Nb::exact(ms as f64 / 1000.0), false) {
                    Some(x) => self.source.filtrer(x),
                    None => exact = false,
                }
            }
            return exact;
        }
        let exact = match c.classe {
            Classe::Instant | Classe::Convertie => {
                c.situee || matches!(self.zone_base, Fuseau::Fixe(_))
            }
            Classe::Date => false,
            _ => return false,
        };
        // Autour d'un changement d'heure, l'heure murale recule : on elargit.
        let marge = if exact { 0 } else { 7_200_000 };
        let ecrivable = Colonne {
            classe: match c.classe {
                Classe::Convertie => Classe::Instant,
                autre => autre,
            },
            ..c.clone()
        };
        for (op, ms) in bornes {
            let Some(ms) = ms else { continue };
            let (ms, op) = match op {
                ">=" => (ms - marge, op),
                // Le jour de la borne en fait partie.
                _ if c.classe == Classe::Date => (ms + marge, "<="),
                _ => (ms + marge, op),
            };
            match ecrite(ms, &ecrivable, Some(self.zone_base)) {
                Some(t) => {
                    let t = match c.situee {
                        true => d.instant(&t),
                        false => d.litteral(&t),
                    };
                    self.source.filtrer(format!("{nom} {op} {t}"));
                }
                None => return false,
            }
        }
        exact
    }

    /// `None` si le champ n'est pas de ceux que la base peut donner.
    fn origine(&self, champ: &str) -> Option<Origine> {
        if !self.origines.contains(champ) {
            return None;
        }
        let (designe, sinon) = match champ {
            "host" => (&self.federe.hote, self.federe.fournisseur.as_str()),
            "sourcetype" => (&self.federe.sourcetype, SORTE),
            _ => return Some(Origine::Constante(self.federe.table.clone())),
        };
        let nom = if designe.is_empty() { champ } else { designe };
        match self.source.colonne(nom) {
            None => Some(Origine::Constante(sinon.to_string())),
            // Un autre type ne s'ecrit pas forcement comme la base le rend.
            Some(c) => {
                (c.classe == Classe::Texte).then(|| Origine::Lue(c.clone(), sinon.to_string()))
            }
        }
    }

    /// La part que la table prend d'une condition qui lit ces champs.
    fn juger(&self, r: &R, lus: &HashSet<String>) -> Sort {
        let sql = |r: &R| condition(&self.source, r).map_or(Sort::Ici, Sort::Sql);
        if lus.iter().all(|l| self.colonnes.contains(l)) {
            return sql(r);
        }
        let mut lus = lus.iter();
        let (Some(champ), None) = (lus.next(), lus.next()) else {
            return Sort::Ici;
        };
        match self.origine(champ) {
            Some(Origine::Constante(v)) if vraie_pour(r, champ, &v) => Sort::Toutes,
            Some(Origine::Constante(_)) => Sort::Aucune,
            // Sur la colonne, les lignes sans valeur ne passent pas : il faut que
            // leur valeur de repli ne passe pas non plus.
            Some(Origine::Lue(c, sinon)) if !vraie_pour(r, champ, &sinon) => {
                sql(&renommee(r, champ, &c.nom))
            }
            _ => Sort::Ici,
        }
    }

    /// La source des calculs qui lisent ces champs ; `None` si la base ne les a
    /// pas tous.
    fn source_de(&self, lus: &Noms) -> Option<Source> {
        let mut source = match lus.contains("_time") {
            true => self.avec_temps()?,
            false => self.source.clone(),
        };
        let d = source.dialecte;
        for champ in ORIGINES.into_iter().filter(|c| lus.contains(*c)) {
            let expression = match self.origine(champ)? {
                Origine::Constante(v) => d.texte_ou(None, &v),
                Origine::Lue(c, sinon) => d.texte_ou(Some(&c), &sinon),
            };
            let colonne = Colonne {
                long: true,
                ..Colonne::new(champ, Classe::Texte)
            };
            source = source.avec_colonne(&expression, colonne);
        }
        let connu = |c: &String| {
            c == "_time" || ORIGINES.contains(&c.as_str()) || self.colonnes.contains(c)
        };
        lus.iter().all(connu).then_some(source)
    }

    /// La source avec `_time` en secondes, pour les calculs dans le temps.
    /// `None` si la base ne sait pas le dire comme urbex.
    fn avec_temps(&self) -> Option<Source> {
        let c = self.date.as_ref()?;
        if c.nom == "_time" {
            return c.classe.numerique().then(|| self.source.clone());
        }
        if self.source.colonne("_time").is_some() {
            return None;
        }
        // Dans un fuseau a heure d'ete, urbex et la base liraient autrement
        // l'heure doublee.
        let decalage = match self.zone {
            Fuseau::Fixe(m) => m,
            _ if c.situee || c.classe.numerique() => 0,
            _ => return None,
        };
        let secondes = self.source.dialecte.epoque(c, decalage)?;
        let temps = Colonne::new("_time", Classe::Double);
        Some(self.source.avec_colonne(&secondes, temps))
    }

    /// L'evenement d'une ligne ; `None` s'il n'a pas de date lisible.
    fn evenement(&self, l: Rangee) -> Option<Event> {
        let mut champs = std::collections::BTreeMap::new();
        let mut json = serde_json::Map::new();
        for (c, v) in self.source.colonnes.iter().zip(l) {
            let Some(v) = v.filter(|v| !v.is_empty()) else {
                continue;
            };
            let nombre = c.classe.numerique().then(|| v.parse().ok()).flatten();
            let j = nombre.map_or_else(
                || serde_json::Value::String(v.clone()),
                serde_json::Value::Number,
            );
            json.insert(c.nom.clone(), j);
            champs.insert(c.nom.clone(), v);
        }
        let designe = |col: &str, sinon: &str| {
            let col = if col.is_empty() { sinon } else { col };
            champs.get(col).cloned()
        };
        let time = match &self.date {
            Some(c) => instant(champs.get(&c.nom)?, c, self.zone)?,
            None => 0,
        };
        let raw = champs.get(&self.federe.texte).cloned();
        let host = designe(&self.federe.hote, "host");
        let sourcetype = designe(&self.federe.sourcetype, "sourcetype");
        let fields = champs
            .iter()
            .filter(|(k, _)| !RESERVES.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), FieldValue::Str(v.clone())))
            .collect();
        Some(Event {
            time,
            index: self.index.clone(),
            host: host.unwrap_or_else(|| self.federe.fournisseur.clone()),
            source: self.federe.table.clone(),
            sourcetype: sourcetype.unwrap_or_else(|| SORTE.to_string()),
            raw: raw.unwrap_or_else(|| serde_json::Value::Object(json).to_string()),
            fields,
        })
    }
}

impl Distante for Distant {
    /// Les evenements retenus, du plus recent au plus ancien, `max` au plus, et
    /// vrai s'il en restait. `debut` et `fin` sont inclus.
    fn lire(
        &mut self,
        max: usize,
        debut: Option<i64>,
        fin: Option<i64>,
    ) -> Result<(Vec<Event>, bool)> {
        let d = self.source.dialecte;
        let mut sql = self.source.lignes();
        if let Some(c) = &self.date {
            sql = format!("{sql}\nORDER BY {} DESC", d.nom(&c.nom));
            sql = d.premieres_triees(&sql, max.saturating_add(1));
        }
        let mut l = self.base.lire(&sql, max.saturating_add(1))?;
        let reste = l.len() > max;
        l.truncate(max);
        let dans_la_periode = |e: &Event| {
            self.date.is_none()
                || (debut.is_none_or(|d| e.time >= d) && fin.is_none_or(|f| e.time <= f))
        };
        let events = l.into_iter().filter_map(|l| self.evenement(l));
        Ok((events.filter(dans_la_periode).collect(), reste))
    }

    fn datee(&self) -> bool {
        self.date.is_some()
    }

    fn colonnes(&self) -> &HashSet<String> {
        &self.colonnes
    }

    fn index(&self) -> &str {
        &self.index
    }

    fn annonce(&self, _: Option<i64>, _: Option<i64>) -> String {
        format!(
            "SQL sent to '{}': {}",
            self.federe.connexion,
            self.source.lignes()
        )
    }
}

/// La valeur d'une colonne seule fait foi : une extraction ne doit pas en donner
/// une a la ligne qui n'en a pas.
pub(in crate::langage) fn faire_foi(colonnes: &HashSet<String>, e: &Event, l: &mut Ligne) {
    for c in colonnes {
        if !e.fields.contains_key(c) {
            l.remove(c);
        }
    }
}

/// Ce qui decide des regles de `props.conf` qui visent une source distante.
struct Regles<'a> {
    fournisseur: &'a str,
    source: &'a str,
    /// `sourcetype` des lignes qu'aucun champ ne nomme.
    sorte: &'a str,
    /// Vrai si `host`, ou `sourcetype`, change d'une ligne a l'autre.
    hote_lu: bool,
    sorte_lue: bool,
}

impl Moteur<'_> {
    /// Champs que les regles de `props.conf` peuvent donner aux lignes d'une
    /// table ; `None` si leurs noms ne se connaissent qu'a l'execution.
    fn calcules(&self, table: &Regles) -> Option<HashSet<String>> {
        let Some(c) = self.backend.context() else {
            return Some(HashSet::new());
        };
        let c = c.connaissances();
        // Une origine qui vient d'une colonne change d'une ligne a l'autre.
        let visent = c.props.0.iter().filter(|(stanza, _)| {
            if let Some(m) = stanza.strip_prefix("host::") {
                table.hote_lu || suit_joker(table.fournisseur, m)
            } else if let Some(m) = stanza.strip_prefix("source::") {
                chemin(m, table.source)
            } else {
                table.sorte_lue || stanza == table.sorte
            }
        });
        produits_de(&visent.map(|(_, r)| r).collect::<Vec<_>>())
    }

    /// Ou chercher `r`.
    pub(in crate::langage) fn lieu(&self, r: &R) -> Result<Lieu> {
        if !est_federee(r) {
            return Ok(Lieu::Local);
        }
        let imposes = r.valeurs_imposees("index").unwrap_or_default();
        let mut uniques: Vec<&String> = imposes.iter().collect();
        uniques.sort();
        uniques.dedup();
        let [index] = uniques[..] else {
            bail!("urbex searches one federated index at a time: name it alone, and use append to combine it with other indexes.");
        };
        if index.contains('*') {
            bail!("urbex does not accept a wildcard in a federated index name: '{index}'.");
        }
        let nom = &index["federated:".len()..];
        if !self.backend.index_lisible(index) {
            return Ok(Lieu::Rien);
        }
        if let Some(source) = self.backend.splunk(nom) {
            return Ok(Lieu::Splunk(Box::new(Ailleurs {
                client: self.backend.joindre_splunk(&source)?,
                source,
                index: index.clone(),
            })));
        }
        let Some(federe) = self.backend.federe(nom) else {
            return self.lieu_de_documents(r, nom, index);
        };
        let mut base = self.backend.base(&federe.connexion, DELAI as u64)?;
        let d = base.dialecte();
        let table: Vec<String> = federe.table.split('.').map(|p| d.nom(p)).collect();
        let source = Source::new(&format!("SELECT * FROM {}", table.join(".")), &mut *base)
            .map_err(|e| anyhow!("Cannot read the dataset of '{index}': {e:#}"))?;
        let date = match federe.date.as_str() {
            "" => None,
            c => Some(source.colonne(c).cloned().ok_or_else(|| {
                anyhow!(
                    "The timefield '{c}' of '{index}' is not a column of '{}'.",
                    federe.table
                )
            })?),
        };
        // Les dates que la connexion a converties sont a l'heure du serveur.
        let zone_base = federe.fuseau()?;
        let zone = match &date {
            Some(c) if c.classe == Classe::Convertie => fuseau_du_serveur(),
            _ => zone_base,
        };
        // Une origine qui vient d'une colonne change d'une ligne a l'autre.
        let lu = |designe: &str, sinon: &str| {
            !designe.is_empty() || source.colonnes.iter().any(|c| c.nom == sinon)
        };
        let calcules = self.calcules(&Regles {
            fournisseur: &federe.fournisseur,
            source: &federe.table,
            sorte: SORTE,
            hote_lu: lu(&federe.hote, "host"),
            sorte_lue: lu(&federe.sourcetype, "sourcetype"),
        });
        let colonnes = source
            .colonnes
            .iter()
            .map(|c| c.nom.clone())
            .filter(|c| {
                !RESERVES.contains(&c.as_str())
                    && !c.starts_with('_')
                    && calcules.as_ref().is_some_and(|l| !l.contains(c))
            })
            .collect();
        let origines = ORIGINES
            .into_iter()
            .filter(|c| calcules.as_ref().is_some_and(|l| !l.contains(*c)))
            .collect();
        let mut distant = Distant {
            origines,
            index: index.clone(),
            federe,
            base,
            source,
            date,
            zone,
            zone_base,
            exact: true,
            colonnes,
        };
        let ms = |t: f64| (t * 1000.0).round() as i64;
        // Sans traduction, tout est lu et juge par urbex.
        let traduit = distant.base.traduit();
        let borne = |t: Option<f64>| t.filter(|_| traduit).map(ms);
        distant.exact = distant.borner(borne(self.periode.earliest), borne(self.periode.latest));
        let mut conditions = Vec::new();
        exigees(r, &mut conditions);
        for c in conditions {
            // L'index est verifie par le choix de la table.
            if matches!(c, R::Champ { nom, op: "=", val } if nom == "index" && val == index) {
                continue;
            }
            let mut lus = HashSet::new();
            c.lus(&mut lus);
            let sort = match traduit {
                true => distant.juger(c, &lus),
                false => Sort::Ici,
            };
            match sort {
                Sort::Toutes => {}
                Sort::Aucune => return Ok(Lieu::Rien),
                Sort::Sql(sql) => distant.source.filtrer(sql),
                Sort::Ici => distant.exact = false,
            }
        }
        Ok(Lieu::Table(Box::new(distant)))
    }

    fn lieu_de_documents(&self, r: &R, nom: &str, index: &str) -> Result<Lieu> {
        let Some(source) = self.backend.documents(nom) else {
            return self.lieu_de_collection(r, nom, index);
        };
        let client = self.backend.source_de_documents(&source, DELAI as u64)?;
        let regles = source.clone();
        let mut d = Indexe::new(index, source, client, |champs| {
            let lu = |designe: &str, sinon: &str| !designe.is_empty() || champs.contains_key(sinon);
            self.calcules(&Regles {
                fournisseur: &regles.fournisseur,
                source: &regles.motif,
                sorte: &regles.genre,
                hote_lu: lu(&regles.hote_champ, "host"),
                sorte_lue: lu(&regles.sourcetype, "sourcetype"),
            })
        })?;
        let mut conditions = Vec::new();
        exigees(r, &mut conditions);
        for c in conditions {
            if matches!(c, R::Champ { nom, op: "=", val } if nom == "index" && val == index) {
                continue;
            }
            if !d.filtrer(c) {
                return Ok(Lieu::Rien);
            }
        }
        Ok(Lieu::Documents(Box::new(d)))
    }

    fn lieu_de_collection(&self, r: &R, nom: &str, index: &str) -> Result<Lieu> {
        let Some(source) = self.backend.collection(nom) else {
            return Ok(Lieu::Rien);
        };
        let client = self.backend.joindre_collection(&source, DELAI as u64)?;
        let regles = source.clone();
        let mut d = Rangement::new(index, source, client, |champs| {
            let lu = |designe: &str, sinon: &str| !designe.is_empty() || champs.contains(sinon);
            self.calcules(&Regles {
                fournisseur: &regles.fournisseur,
                source: &regles.nom(),
                sorte: "mongodb",
                hote_lu: lu(&regles.hote_champ, "host"),
                sorte_lue: lu(&regles.sourcetype, "sourcetype"),
            })
        })?;
        let mut conditions = Vec::new();
        exigees(r, &mut conditions);
        for c in conditions {
            if matches!(c, R::Champ { nom, op: "=", val } if nom == "index" && val == index) {
                continue;
            }
            if !d.filtrer(c) {
                return Ok(Lieu::Rien);
            }
        }
        Ok(Lieu::Collection(Box::new(d)))
    }

    /// Les evenements d'une source distante, pour les calculs d'urbex.
    pub(in crate::langage) fn lire_la_source(
        &self,
        d: &mut dyn Distante,
        debut: Option<i64>,
        fin: Option<i64>,
    ) -> Result<Vec<Event>> {
        let max = MAX_LIGNES.min(self.limite);
        self.backend.informer(d.annonce(debut, fin));
        if let Some(t) = d.reserve() {
            self.backend.avertir(t);
        }
        let (events, reste) = d.lire(max, debut, fin)?;
        if reste {
            self.backend.avertir(format!(
                "{}: only the {max} most recent rows were read. Results may be incomplete: filter the search or narrow the time range.",
                d.index()
            ));
        }
        self.dire_sans_date(d, debut.is_some() || fin.is_some());
        Ok(events)
    }

    fn dire_sans_date(&self, d: &dyn Distante, bornee: bool) {
        if bornee && !d.datee() {
            self.backend.avertir(format!(
                "{}: no federated.timefield, the time range is ignored.",
                d.index()
            ));
        }
    }

    /// Le calcul fait par une source de documents, sur tous ; `None` s'il faut
    /// les lire.
    pub(in crate::langage) fn calculer_dans_les_documents(
        &self,
        d: &dyn Distante,
        plan: &Plan,
    ) -> Result<Option<Reduit>> {
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let (debut, fin) = (self.periode.earliest.map(ms), self.periode.latest.map(ms));
        let fait = d
            .calculer(plan, debut, fin, self.limite)
            .map_err(|e| anyhow!("Cannot search '{}': {e:#}", d.index()))?;
        let Some(c) = fait else {
            return Ok(None);
        };
        self.dire_sans_date(d, debut.is_some() || fin.is_some());
        self.backend
            .informer(format!("Aggregation sent for '{}': {}", d.index(), c.envoi));
        if c.entiers {
            self.backend.informer(format!(
                "{}: computed by the source, which truncates decimals sent to an integer field.",
                d.index()
            ));
        }
        if c.tronque {
            self.backend.avertir(format!(
                "{}: only the first {} groups were read. Results may be incomplete.",
                d.index(),
                self.limite
            ));
        }
        Ok(Some(c.total))
    }

    /// Le calcul fait par la base, sur toutes ses lignes ; `None` s'il faut les
    /// lire. `lus` : champs que le plan lit.
    pub(in crate::langage) fn calculer_dans_la_table(
        &self,
        d: &mut Distant,
        plan: &Plan,
        lus: Option<Noms>,
    ) -> Result<Option<Reduit>> {
        let Some(lus) = lus else { return Ok(None) };
        // Sans agregat, seule l'etendue d'un champ se demande a la base.
        let releve = plan.aggs.is_empty() && (plan.colonnes || plan.etendue.is_none());
        if !d.exact || releve || !d.base.traduit() {
            return Ok(None);
        }
        let Some(source) = d.source_de(&lus) else {
            return Ok(None);
        };
        let Some(t) = traduire(&source, plan) else {
            return Ok(None);
        };
        self.dire_le_sql(&d.federe.connexion, &t.sql);
        let mut l = d.base.lire(&t.sql, self.limite + 1)?;
        if l.len() > self.limite {
            l.truncate(self.limite);
            self.backend.avertir(format!(
                "{}: only the first {} groups were read. Results may be incomplete.",
                d.index, self.limite
            ));
        }
        Ok(Some(t.reduit(&source, plan, l)))
    }
}

//! `index=federated:<nom>` : une table lue comme un index. La recherche y est
//! ecrite en UPL ; la base filtre et calcule quand elle repond comme urbex, sinon
//! elle rend plus de lignes et urbex acheve.

use super::{condition, traduire, DELAI, MAX_LIGNES};
use crate::bases::dates::ecrite;
use crate::bases::federation::Federe;
use crate::bases::sql::Source;
use crate::bases::{Base, Classe, Colonne, Rangee};
use crate::event::{Event, FieldValue};
use crate::langage::agregats::{Plan, Reduit};
use crate::langage::enrichir::Produits;
use crate::langage::recherche::R;
use crate::langage::utiles::Noms;
use crate::langage::valeur::{Ligne, Nb};
use crate::langage::Moteur;
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, NaiveDate, NaiveDateTime};
use std::collections::HashSet;

/// Champs que l'evenement porte sans les tenir d'une colonne du meme nom.
const RESERVES: &[&str] = &[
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

/// Ou chercher ce que demande une recherche.
pub(in crate::langage) enum Lieu {
    /// Dans les index du serveur.
    Local,
    /// Index federe inconnu ou interdit : rien, sans message, comme Splunk.
    Rien,
    Table(Box<Distant>),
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
}

/// Les index que la recherche nomme, partout dans la condition.
fn nommes<'a>(r: &'a R, out: &mut Vec<&'a str>) {
    match r {
        R::Et(l) | R::Ou(l) => l.iter().for_each(|r| nommes(r, out)),
        R::Non(r) => nommes(r, out),
        R::Champ { nom, val, .. } if nom == "index" => out.push(val),
        _ => {}
    }
}

fn federe_nomme(v: &str) -> bool {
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
                Some(t) => self
                    .source
                    .filtrer(format!("{nom} {op} {}", d.litteral(&t))),
                None => return false,
            }
        }
        exact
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
            sourcetype: sourcetype.unwrap_or_else(|| "db".to_string()),
            raw: raw.unwrap_or_else(|| serde_json::Value::Object(json).to_string()),
            fields,
        })
    }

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

    /// Vrai si les evenements portent une date.
    pub(in crate::langage) fn datee(&self) -> bool {
        self.date.is_some()
    }

    pub(in crate::langage) fn colonnes(&self) -> &HashSet<String> {
        &self.colonnes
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

impl Moteur<'_> {
    /// Ou chercher `r`. `produits` : champs que les regles de `props.conf`
    /// calculent, que la base ne connait pas.
    pub(in crate::langage) fn lieu(&self, r: &R, produits: &Produits) -> Result<Lieu> {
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
        let Some(federe) = self
            .backend
            .federe(nom)
            .filter(|_| self.backend.index_lisible(index))
        else {
            return Ok(Lieu::Rien);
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
        let colonnes = source
            .colonnes
            .iter()
            .map(|c| c.nom.clone())
            .filter(|c| {
                !RESERVES.contains(&c.as_str())
                    && !c.starts_with('_')
                    && produits.partout.is_empty()
                    && !produits.par_champ.contains_key(c)
            })
            .collect();
        let mut distant = Distant {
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
            let sql = lus
                .iter()
                .all(|l| traduit && distant.colonnes.contains(l))
                .then(|| condition(&distant.source, c))
                .flatten();
            match sql {
                Some(sql) => distant.source.filtrer(sql),
                None => distant.exact = false,
            }
        }
        Ok(Lieu::Table(Box::new(distant)))
    }

    /// Les evenements d'une table, pour les calculs d'urbex.
    pub(in crate::langage) fn lire_la_table(
        &self,
        d: &mut Distant,
        debut: Option<i64>,
        fin: Option<i64>,
    ) -> Result<Vec<Event>> {
        let max = MAX_LIGNES.min(self.limite);
        self.dire_le_sql(&d.federe.connexion, &d.source.lignes());
        let (events, reste) = d.lire(max, debut, fin)?;
        if reste {
            self.backend.avertir(format!(
                "{}: only the {max} most recent rows were read. Results may be incomplete: filter the search or narrow the time range.",
                d.index
            ));
        }
        if d.date.is_none() && (debut.is_some() || fin.is_some()) {
            self.backend.avertir(format!(
                "{}: no federated.timefield, the time range is ignored.",
                d.index
            ));
        }
        Ok(events)
    }

    /// Le calcul fait par la base, sur toutes ses lignes ; `None` s'il faut les
    /// lire. `lus` : champs que le plan lit.
    pub(in crate::langage) fn calculer_dans_la_table(
        &self,
        d: &mut Distant,
        plan: &Plan,
        lus: Option<Noms>,
    ) -> Result<Option<Reduit>> {
        let connus = lus.is_some_and(|l| l.iter().all(|c| d.colonnes.contains(c)));
        if !d.exact || !connus || plan.aggs.is_empty() || !d.base.traduit() {
            return Ok(None);
        }
        let Some(t) = traduire(&d.source, plan) else {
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
        Ok(Some(t.reduit(&d.source, plan, l)))
    }
}

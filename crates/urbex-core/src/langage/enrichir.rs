//! What the search head adds to an event read from an index: extractions, aliases,
//! calculated fields, lookups, eventtypes and tags, in Splunk's order.

use super::expr::{self, regex, E};
use super::recherche::{self, Recherche};
use super::utiles::{avec_etiquettes, Noms, Travail};
use super::valeur::{Ligne, Val};
use super::{extraire, ligne_de_base, paires, Moteur, Tab};
use crate::backend::Mots;
use crate::connaissances::{Connaissances, Extraction, Regles, Tags};
use crate::event::Event;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// `CLEAN_KEYS`: a name read in the data becomes a field name. Like Splunk, an
/// accented name stays as it is.
fn nom_de_champ(nom: &str) -> String {
    if !nom.is_ascii() {
        return nom.to_string();
    }
    let propre = nom.replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_");
    let debut = |c: char| c == '_' || c.is_ascii_digit();
    propre.trim_start_matches(debut).to_string()
}

fn extraire_selon(x: &Extraction, l: &mut Ligne) {
    let Some(texte) = l.get(&x.source).map(Val::texte) else {
        return;
    };
    let mut trouve: Vec<(String, String)> = Vec::new();
    if let Some(d) = x.delims.first() {
        if let Some(egal) = x.delims.get(1) {
            trouve = paires(&texte, Some(d), Some(egal));
        } else {
            let valeurs = texte.split(|c| d.contains(c));
            let noms = x.champs.iter().cloned();
            trouve = noms.zip(valeurs.map(str::to_string)).collect();
        }
    } else if let Ok(re) = regex(&x.regex) {
        // An expression without FORMAT names its fields by its groups.
        let toutes = x.multiple || !x.format.is_empty();
        let max = if toutes { usize::MAX } else { 1 };
        for c in re.captures_iter(&texte).flatten().take(max) {
            let remplacer = |motif: &str| {
                (0..c.len()).rev().fold(motif.to_string(), |s, i| {
                    s.replace(&format!("${i}"), c.get(i).map_or("", |m| m.as_str()))
                })
            };
            if x.format.is_empty() {
                for g in re.capture_names().flatten() {
                    if let Some(m) = c.name(g) {
                        trouve.push((g.to_string(), m.as_str().to_string()));
                    }
                }
            }
            for (nom, valeur) in &x.format {
                let nom = match x.noms_bruts || !nom.contains('$') {
                    true => remplacer(nom),
                    false => nom_de_champ(&remplacer(nom)),
                };
                trouve.push((nom, remplacer(valeur)));
            }
        }
    }
    let mut par_champ: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in trouve {
        if !k.is_empty() && !v.is_empty() {
            par_champ.entry(k).or_default().push(v);
        }
    }
    for (k, mut v) in par_champ {
        if !x.multiple {
            v.truncate(1);
        }
        l.entry(k).or_insert(Val::liste(v));
    }
}

/// Events where knowledge objects may create or change a field.
#[derive(Default)]
pub(super) struct Produits {
    /// There, any field: the names are only known at run time.
    pub partout: Vec<Mots>,
    pub par_champ: HashMap<String, Vec<Mots>>,
}

/// Events a `props.conf` stanza targets.
fn vises(stanza: &str) -> Mots {
    let (champ, motif) = if let Some(m) = stanza.strip_prefix("host::") {
        ("host", m.to_string())
    } else if let Some(m) = stanza.strip_prefix("source::") {
        ("source", m.replace("...", "*"))
    } else {
        ("sourcetype", stanza.to_string())
    };
    Mots::Meta(champ.into(), motif)
}

pub(super) fn produits(c: &Connaissances) -> Produits {
    let mut p = Produits::default();
    for (stanza, r) in &c.props.0 {
        match champs_produits(r) {
            Some(l) => {
                for champ in l {
                    p.par_champ.entry(champ).or_default().push(vises(stanza));
                }
            }
            None => p.partout.push(vises(stanza)),
        }
    }
    p
}

/// Fields these rules produce together, with the same caveat.
pub(super) fn produits_de(regles: &[&Regles]) -> Option<HashSet<String>> {
    let mut out = HashSet::new();
    for r in regles {
        out.extend(champs_produits(r)?);
    }
    Some(out)
}

/// Fields these rules produce; `None` if their names are only known at run time.
fn champs_produits(r: &Regles) -> Option<HashSet<String>> {
    let mut out = HashSet::new();
    for x in &r.extractions {
        out.extend(produits_par(x)?);
    }
    out.extend(r.alias.iter().map(|a| a.1.clone()));
    out.extend(r.calculs.iter().map(|c| c.0.clone()));
    for l in &r.lookups {
        let mots = super::mots(l);
        // Without OUTPUT, all the columns of the table come out.
        if !mots.iter().any(|m| m.to_uppercase().starts_with("OUTPUT")) {
            return None;
        }
        out.extend(mots.iter().map(|m| super::nu(m)));
    }
    Some(out)
}

/// Fields of an extraction, with the same caveat.
pub(super) fn produits_par(x: &Extraction) -> Option<Vec<String>> {
    if x.delims.len() > 1 || x.format.iter().any(|(nom, _)| nom.contains('$')) {
        return None;
    }
    let mut out = x.champs.clone();
    out.extend(x.format.iter().map(|f| f.0.clone()));
    if let Ok(re) = regex(&x.regex) {
        out.extend(re.capture_names().flatten().map(String::from));
    }
    Some(out)
}

type Origine = (String, String, String);

const ORIGINE: [&str; 4] = ["index", "sourcetype", "source", "host"];

/// Knowledge objects ready to serve a search: expressions and searches parsed,
/// reduced to what is useful to it.
pub(super) struct Prets<'a> {
    c: &'a Connaissances,
    utiles: Option<Noms>,
    eventtypes: Vec<(&'a str, &'a str, Recherche)>,
    calculs: HashMap<&'a str, E>,
    /// Work per sourcetype, host and source.
    travaux: Mutex<HashMap<Origine, Arc<Travail<'a>>>>,
}

impl<'a> Prets<'a> {
    pub fn utiles(&self) -> Option<&Noms> {
        self.utiles.as_ref()
    }

    pub fn new(c: &'a Connaissances, mut utiles: Option<Noms>) -> Prets<'a> {
        let voulu = |champ: &str| utiles.as_ref().is_none_or(|l| l.contains(champ));
        // A tag may bear on an eventtype.
        let par_tag = c.tags.0.contains_key("eventtype")
            && utiles
                .iter()
                .flatten()
                .any(|c| c == "tag" || c.starts_with("tag::"));
        let mut eventtypes = Vec::new();
        if voulu("eventtype") || par_tag {
            eventtypes.extend(c.eventtypes.iter().filter_map(|e| {
                let r = recherche::analyser(&e.recherche)
                    .map_err(|x| tracing::warn!("eventtype '{}' ignore : {x}", e.nom))
                    .ok()?;
                Some((e.nom.as_str(), e.couleur.as_str(), r))
            }));
        }
        if let Some(l) = &mut utiles {
            let r: Vec<_> = eventtypes.iter().map(|e| &e.2.r).collect();
            avec_etiquettes(c, &r, l);
        }
        let calculs = c.props.0.iter().flat_map(|(_, r)| &r.calculs);
        Prets {
            c,
            utiles,
            eventtypes,
            calculs: calculs
                .filter_map(|(_, e)| Some((e.as_str(), expr::analyser(e).ok()?)))
                .collect(),
            travaux: Mutex::default(),
        }
    }

    fn travail(&self, sourcetype: &str, host: &str, source: &str) -> Arc<Travail<'a>> {
        let origine = (sourcetype.into(), host.into(), source.into());
        if let Some(t) = self.travaux.lock().unwrap().get(&origine) {
            return t.clone();
        }
        let regles = self.c.props.pour(sourcetype, host, source);
        let t = Arc::new(Travail::new(&regles, self.utiles.as_ref()));
        self.travaux.lock().unwrap().insert(origine, t.clone());
        t
    }

    /// True if the index is enough for these events, without rereading their text.
    pub fn sans_texte(&self, events: &[Event]) -> bool {
        let mut vus = HashSet::new();
        events.iter().all(|e| {
            let o = (e.sourcetype.as_str(), e.host.as_str(), e.source.as_str());
            !vus.insert(o) || self.travail(o.0, o.1, o.2).sans_texte()
        })
    }

    /// True if no rule touches the useful fields.
    pub fn origines_intactes(&self) -> bool {
        let regles = self.c.props.0.iter();
        regles
            .map(|(_, r)| Travail::new(&[r], self.utiles.as_ref()))
            .all(|t| t.rien())
    }

    /// True if no rule touches the useful fields, for this origin.
    pub fn intacte(&self, sourcetype: &str, host: &str, source: &str) -> bool {
        self.travail(sourcetype, host, source).rien()
    }

    fn ligne(&self, e: &Event, t: &Travail) -> Ligne {
        // Internal fields cost nothing and `fields` keeps them.
        let interne = |c: &str| c.starts_with('_') && c != "_raw";
        let mut l = ligne_de_base(e, |c| t.garde(c) || interne(c));
        for x in &t.extractions {
            extraire_selon(x, &mut l);
        }
        if t.automatique {
            for (k, v) in extraire(&e.raw) {
                if t.garde(&k) {
                    l.entry(k).or_insert(v);
                }
            }
        }
        for (de, vers, nouveau) in &t.alias {
            match l.get(de).cloned() {
                Some(v) if !nouveau || !l.contains_key(vers) => drop(l.insert(vers.clone(), v)),
                None if !nouveau => drop(l.remove(vers)),
                _ => {}
            }
        }
        // Calculated fields do not see each other.
        let calcules: Vec<(&String, Val)> = t
            .calculs
            .iter()
            .filter_map(|(nom, e)| Some((nom, self.calculs.get(e.as_str())?.calc(&l))))
            .collect();
        for (nom, v) in calcules {
            super::commandes::poser(&mut l, nom.clone(), v);
        }
        l
    }

    fn etiqueter(&self, lignes: &mut [Ligne]) {
        let tags = !self.c.tags.0.is_empty()
            && self
                .utiles
                .as_ref()
                .is_none_or(|l| l.iter().any(|c| c == "tag" || c.starts_with("tag::")));
        if !tags && self.eventtypes.is_empty() {
            return;
        }
        // Almost all eventtypes are judged on the origin of the event: once per origin is
        // enough.
        let mut possibles = HashMap::new();
        for l in lignes {
            let types = possibles
                .entry(ORIGINE.map(|c| l.get(c).map(Val::valeurs)))
                .or_insert_with(|| self.possibles(l));
            self.etiqueter_une(l, types, tags);
        }
    }

    /// Eventtypes an event of the same origin as `l` may carry.
    fn possibles(&self, l: &Ligne) -> Vec<(&'a str, &'a str, Recherche)> {
        let types = self.eventtypes.iter();
        types
            .filter_map(|(nom, couleur, r)| {
                let reste = Recherche {
                    r: r.r.sachant(l, &ORIGINE)?,
                    ..*r
                };
                Some((*nom, *couleur, reste))
            })
            .collect()
    }

    fn etiqueter_une(&self, l: &mut Ligne, types: &[(&str, &str, Recherche)], tags: bool) {
        let types: Vec<_> = types.iter().filter(|(_, _, r)| r.accepte(l)).collect();
        if !types.is_empty() {
            let couleur = types
                .iter()
                .map(|(_, c, _)| *c)
                .find(|c| !c.is_empty())
                .unwrap_or("none");
            l.insert("_eventtype_color".into(), Val::txt(couleur));
            let mut noms: Vec<String> = types.iter().map(|(n, _, _)| n.to_string()).collect();
            noms.sort();
            l.insert("eventtype".into(), Val::liste(noms));
        }
        if tags {
            taguer(&self.c.tags, l, &OptionsTags::default());
        }
    }
}

/// Options of the `tags` command.
#[derive(Default)]
pub(super) struct OptionsTags {
    /// Fields examined; all if the list is empty.
    pub champs: Vec<String>,
    pub permis: Option<Vec<String>>,
    /// Single output field, instead of `tag` and `tag::<field>`.
    pub sortie: Option<String>,
    pub avec_nom: bool,
    pub avec_valeur: bool,
}

pub(super) fn taguer(tags: &Tags, l: &mut Ligne, o: &OptionsTags) {
    let mut tous = BTreeSet::new();
    let mut par_champ = Vec::new();
    for champ in tags.0.keys() {
        if !o.champs.is_empty() && !o.champs.contains(champ) {
            continue;
        }
        let mut du_champ = BTreeSet::new();
        for v in l.get(champ).map(Val::valeurs).unwrap_or_default() {
            for t in tags.de(champ, &v) {
                if o.permis.as_ref().is_some_and(|p| !p.contains(t)) {
                    continue;
                }
                let mut texte = String::new();
                if o.avec_nom {
                    texte += &format!("{champ}::");
                }
                if o.avec_valeur {
                    texte += &format!("{v}::");
                }
                tous.insert(texte + t);
                du_champ.insert(t.clone());
            }
        }
        if !du_champ.is_empty() {
            par_champ.push((format!("tag::{champ}"), du_champ));
        }
    }
    if o.sortie.is_none() {
        for (nom, t) in par_champ {
            l.insert(nom, Val::liste(t.into_iter().collect()));
        }
    }
    let sortie = o.sortie.as_deref().unwrap_or("tag");
    super::commandes::poser(l, sortie.into(), Val::liste(tous.into_iter().collect()));
}

impl Moteur<'_> {
    /// Rows of the events read, with the useful knowledge objects.
    pub(super) fn enrichir(&self, prets: &Prets, events: &[Event]) -> Result<Vec<Ligne>> {
        let mut travaux: HashMap<(&str, &str, &str), Arc<Travail>> = HashMap::new();
        let mut lookups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut lignes = Vec::with_capacity(events.len());
        for (i, e) in events.iter().enumerate() {
            let t = travaux
                .entry((&e.sourcetype, &e.host, &e.source))
                .or_insert_with(|| prets.travail(&e.sourcetype, &e.host, &e.source));
            for l in &t.lookups {
                lookups.entry(l).or_default().push(i);
            }
            lignes.push(prets.ligne(e, t));
        }
        for (args, places) in lookups {
            let extraites = places.iter().map(|i| std::mem::take(&mut lignes[*i]));
            let tab = Tab::de(Vec::new(), extraites.collect());
            let tab = self
                .lookup(args, tab)
                .map_err(|e| anyhow::anyhow!("Error in automatic lookup '{args}': {e}"))?;
            for (i, l) in places.into_iter().zip(tab.lignes) {
                lignes[i] = l;
            }
        }
        prets.etiqueter(&mut lignes);
        Ok(lignes)
    }
}

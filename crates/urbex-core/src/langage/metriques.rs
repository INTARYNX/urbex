//! `mstats` and `mcatalog` commands, on metric indexes.
//!
//! An event of such an index holds its measurements in its
//! `metric_name:<metric>` fields, or in the pair `metric_name` and `_value`; its
//! other fields are its dimensions.

use super::agregats::{Agregat, Arg, F};
use super::commandes::nommes;
use super::flux::{Connu, Lecture, Prepare};
use super::graphes::Intervalle;
use super::recherche::{self, Recherche, R};
use super::temps::Pas;
use super::valeur::{fixe, joker_exact, Ligne, Nb, Val};
use super::{nu, Moteur, Options, Tab};
use crate::backend::Genre;
use crate::event::Event;
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeSet;

const OPTIONS_CHART: &[&str] = &[
    "chart.limit",
    "chart.agg",
    "chart.usenull",
    "chart.useother",
    "chart.nullstr",
    "chart.otherstr",
];

/// Start of the `span` slice, next to the exact time the computations use, like
/// `rate`, `latest` or `max(_time)`.
pub(super) const TRANCHE: &str = "_tranche";

/// Gives the slice back its column name, `_time`.
pub(super) fn rendre_l_heure(tab: &mut Tab) {
    for c in tab.cols.iter_mut().filter(|c| *c == TRANCHE) {
        *c = "_time".into();
    }
    for l in &mut tab.lignes {
        if let Some(t) = l.remove(TRANCHE) {
            l.insert("_time".into(), t);
        }
    }
}

/// One row per measurement: `metric_name`, `_value`, the measurement under its own
/// name, and the dimensions.
pub(super) fn points(e: &Event) -> Vec<Ligne> {
    let mut base = Ligne::from([
        ("_time".to_string(), Val::nb(e.time as f64 / 1000.0)),
        ("host".into(), Val::txt(&e.host)),
        ("index".into(), Val::txt(&e.index)),
        ("source".into(), Val::txt(&e.source)),
        ("sourcetype".into(), Val::txt(&e.sourcetype)),
        ("splunk_server".into(), Val::txt("urbex")),
    ]);
    let mut mesures: Vec<(String, String)> = Vec::new();
    for (nom, v) in &e.fields {
        if let Some(m) = nom.strip_prefix("metric_name:") {
            mesures.push((m.to_string(), v.to_text()));
        } else if nom != "metric_name" && nom != "_value" {
            base.insert(nom.clone(), Val::Txt(v.to_text()));
        }
    }
    if let (Some(m), Some(v)) = (e.fields.get("metric_name"), e.fields.get("_value")) {
        mesures.push((m.to_text(), v.to_text()));
    }
    mesures.retain(|(_, v)| Nb::lire(v).is_some());
    let ligne = |(m, v): (String, String)| {
        let mut l = base.clone();
        l.insert("metric_name".into(), Val::txt(&m));
        l.insert("_value".into(), Val::txt(&v));
        l.insert(m, Val::Txt(v));
        l
    };
    mesures.into_iter().map(ligne).collect()
}

/// First word searched in the raw text, which a metric point does not have.
fn premier_mot(r: &R) -> Option<&str> {
    match r {
        R::Et(l) | R::Ou(l) => l.iter().find_map(premier_mot),
        R::Non(r) => premier_mot(r),
        R::Mot { motif, .. } => Some(motif),
        _ => None,
    }
}

/// Compares like a metric index: case counts, and `!=` is worth `NOT` except in
/// front of a number.
fn exactes(r: R) -> Result<R> {
    let toutes = |l: Vec<R>| l.into_iter().map(exactes).collect::<Result<_>>();
    Ok(match r {
        R::Et(l) => R::Et(toutes(l)?),
        R::Ou(l) => R::Ou(toutes(l)?),
        R::Non(r) => R::Non(Box::new(exactes(*r)?)),
        R::Champ { nom, op, val } if nom != "index" && Nb::lire(&val).is_none() => {
            let r = R::Exact { nom, motif: val };
            match op {
                "=" => r,
                "!=" => R::Non(Box::new(r)),
                _ => bail!("WHERE clause is not an exact query"),
            }
        }
        r => r,
    })
}

/// Replaces each `f(x*)` by one computation per metric read.
fn sans_joker(mots: &[String], metriques: &[String]) -> Result<String> {
    let mut l = Vec::new();
    let mut i = 0;
    while let Some(m) = mots.get(i) {
        let renomme = mots
            .get(i + 1)
            .is_some_and(|m| m.eq_ignore_ascii_case("as"));
        let fin = (i + if renomme { 3 } else { 1 }).min(mots.len());
        match m.split_once('(') {
            Some((f, champ)) if champ.contains('*') => {
                for a in Agregat::developper(Agregat::liste_stats(&mots[i..fin])?, metriques) {
                    if let Arg::Champ(c) = &a.arg {
                        l.push(format!("{f}({c}) as \"{}\"", a.nom));
                    }
                }
            }
            _ => l.extend_from_slice(&mots[i..fin]),
        }
        i = fin;
    }
    Ok(l.join(" "))
}

/// Reads the aggregates, and refuses those Splunk does not allow here.
fn agregats(mots: &[String]) -> Result<Vec<Agregat>> {
    let mut apres_as = false;
    for m in mots {
        if std::mem::take(&mut apres_as) {
            continue;
        }
        if m.eq_ignore_ascii_case("as") {
            apres_as = true;
            continue;
        }
        let Some((f, champ)) = m.split_once('(') else {
            if m.starts_with("backfill=") {
                bail!("The following argument can only be applied to windowed real-time search: backfill");
            }
            if m.contains('=') {
                bail!("Option '{m}' is invalid.");
            }
            if !["count", "c"].contains(&m.to_lowercase().as_str()) {
                bail!("Cannot use aggregations without arguments in Mstats.");
            }
            continue;
        };
        if champ.trim() == ")" {
            bail!("Missing field inside parentheses in token: {m}");
        }
        if champ.to_lowercase().starts_with("eval(") {
            bail!(
                "The tstats / mstats command cannot apply eval function to aggregation function."
            );
        }
        let f = f.to_lowercase();
        if f == "rate_avg" || f == "rate_sum" {
            if champ == "_value)" {
                bail!("rate_sum() and rate_avg() cannot be used with _value");
            }
            bail!("The {f} function is not supported by urbex.");
        }
        let permis = match Agregat::lire(m) {
            Err(e) if e.to_string().starts_with("Percentile") => return Err(e),
            Err(_) => false,
            Ok(a) => matches!(
                a.f,
                F::Count
                    | F::Sum
                    | F::Avg
                    | F::Min
                    | F::Max
                    | F::Range
                    | F::Stdev
                    | F::Stdevp
                    | F::Var
                    | F::Varp
                    | F::Sumsq
                    | F::Median
                    | F::Perc(_)
                    | F::Earliest
                    | F::Latest
                    | F::EarliestTime
                    | F::LatestTime
                    | F::Rate
            ),
        };
        if !permis {
            bail!("Unsupported aggregation type: {f}. Please see the Search Reference for supported mstats aggregations.");
        }
    }
    let l = Agregat::liste_stats(mots)?;
    nommes(&l)?;
    Ok(l)
}

/// These computations are written with six decimals.
fn a_six_decimales(f: F) -> bool {
    matches!(
        f,
        F::Sum | F::Min | F::Max | F::Range | F::Sumsq | F::Median | F::Perc(_)
    )
}

/// The words of a command: before `where`, its filter, and its `by`.
struct Demande {
    tete: Vec<String>,
    filtre: Recherche,
    by: Vec<String>,
}

impl Moteur<'_> {
    fn demande_de_mesures(&mut self, mots: &[String]) -> Result<Demande> {
        let pos = |mot: &str| mots.iter().position(|m| m.eq_ignore_ascii_case(mot));
        let ou = pos("where").unwrap_or(mots.len());
        let by = pos("by").unwrap_or(mots.len());
        if let Some(m) = mots.get(ou + 1).filter(|_| by < ou) {
            bail!("Option '{m}' is invalid.");
        }
        let filtre = mots.get(ou + 1..by).unwrap_or_default().join(" ");
        let mut filtre = recherche::analyser(&self.substituer(&filtre)?)?;
        if let Some(m) = premier_mot(&filtre.r) {
            bail!("Metrics indexes do not support term-based search: term={m}");
        }
        filtre.r = exactes(filtre.r)?.avec_index(&self.backend.index_defaut());
        self.periode.earliest = filtre.earliest.or(self.periode.earliest);
        self.periode.latest = filtre.latest.or(self.periode.latest);
        Ok(Demande {
            tete: mots[..ou.min(by)].to_vec(),
            filtre,
            by: mots.iter().skip(by + 1).map(|m| nu(m)).collect(),
        })
    }

    /// `mstats [prestats=] [append=] [chart=] <agregats> [where ...] [by ...] [span=]`.
    pub(super) fn mstats(&mut self, args: &str, mut tab: Tab, premiere: bool) -> Result<Tab> {
        const OPTIONS: &[&str] = &["prestats", "append", "chart", "span", "fillnull_value"];
        let o = Options::lire(args, &[OPTIONS, OPTIONS_CHART].concat());
        for nom in ["prestats", "append", "chart"] {
            let v = o.ou(nom, "f").to_lowercase();
            if !["t", "true", "1", "f", "false", "0"].contains(&v.as_str()) {
                bail!("Error in 'SearchProcessor': Invalid option value. Expecting a 'boolean' for option '{nom}'. Instead got '{v}'.");
            }
        }
        let [partiel, suite, tableau] = ["prestats", "append", "chart"].map(|n| o.bool(n, false));
        if suite && !partiel {
            bail!("The append argument is only valid for prestats mode.");
        }
        if !premiere && !suite {
            bail!("This command must be the first command of a search.");
        }
        if tableau && partiel {
            bail!("Chart mode is not compatible with prestats mode");
        }
        if let Some(m) = o.reste.iter().find_map(|m| m.strip_prefix("chart.")) {
            bail!("Invalid argument: '{m}'");
        }
        if let Some(n) = OPTIONS_CHART.iter().find(|n| o.texte(n).is_some()) {
            if !tableau {
                bail!("The {n} option is only valid for chart mode");
            }
        }

        let mut m = Moteur { ..*self };
        let Demande { tete, filtre, by } = m.demande_de_mesures(&o.reste)?;
        let aggs = agregats(&tete)?;
        // The metrics named by the functions; none with `_value`.
        let nommees: Vec<&str> = aggs
            .iter()
            .filter_map(|a| match &a.arg {
                Arg::Champ(c) if c != "_value" => Some(c.as_str()),
                _ => None,
            })
            .collect();
        if !nommees.is_empty() && nommees.len() < aggs.len() {
            bail!("Cannot include both normalized and denormalized calculations.");
        }
        if filtre.r.nomme("_value") {
            bail!("Filtering on the _value field is not allowed.");
        }
        match filtre.r.nomme("metric_name") {
            false if nommees.is_empty() => {
                bail!("You must include at least one metric_name filter.")
            }
            true if !nommees.is_empty() => {
                bail!("Cannot filter on 'metric_name' in normalized syntax.")
            }
            _ => {}
        }
        if by.iter().any(|c| c == "_time") {
            bail!("Specify the span argument to group events by time.");
        }
        if by.iter().any(|c| c == "_value") {
            bail!("Grouping by _value is not allowed.");
        }
        let span = o.texte("span");
        let pas = match span.filter(|s| !s.eq_ignore_ascii_case("auto")) {
            Some(s) => Some(
                Pas::lire(s)
                    .ok_or_else(|| anyhow!("Invalid timespan: {s}"))?
                    .aligne(self.periode.earliest),
            ),
            None => None,
        };

        let defaut = o.texte("fillnull_value");
        let visee = |nom: &str| nommees.iter().any(|m| joker_exact(m, nom));
        // Only keeps the measurements asked for, and what serves the computation.
        let ajuster = |lignes: &mut Vec<Ligne>, i: Option<&Intervalle>| {
            lignes.retain_mut(|l| {
                let metrique = l["metric_name"].texte();
                if !nommees.is_empty() && !visee(&metrique) {
                    return false;
                }
                if let Some(d) = defaut {
                    for c in &by {
                        l.entry(c.clone()).or_insert_with(|| Val::txt(d));
                    }
                }
                l.retain(|c, _| c == "_time" || c == "_value" || *c == metrique || by.contains(c));
                if let (Some(i), Some(t)) = (i, l.get("_time")) {
                    l.insert(TRANCHE.into(), i.placer(t));
                }
                by.iter().all(|c| l.contains_key(c))
            });
        };
        let lecture = Lecture {
            genre: Genre::Metriques,
            ..Default::default()
        };

        if partiel || tableau {
            // Like `tstats prestats=t`, returns the measurements themselves: the command that
            // follows recomputes them.
            let mut lignes = m.lire(&filtre, lecture)?;
            let lues: BTreeSet<String> = lignes.iter().map(|l| l["metric_name"].texte()).collect();
            ajuster(&mut lignes, None);
            if partiel {
                self.ajouter(&mut tab, Tab::de(Vec::new(), lignes));
                return Ok(tab);
            }
            let calculs = sans_joker(&tete, &lues.into_iter().collect::<Vec<_>>())?;
            if calculs.is_empty() {
                return Ok(Tab::default());
            }
            let mesures = Tab::de(Vec::new(), lignes);
            let mut options = String::new();
            for n in OPTIONS_CHART {
                if let Some(v) = o.texte(n) {
                    options += &format!("{}=\"{v}\" ", &n[6..]);
                }
            }
            let par: Vec<String> = by.iter().map(|c| format!("\"{c}\"")).collect();
            let (commande, args) = match (span, &par[..]) {
                (Some(s), []) => ("timechart", format!("span={s} {options}{calculs}")),
                (Some(s), [c]) => ("timechart", format!("span={s} {options}{calculs} by {c}")),
                (Some(_), _) => {
                    bail!("Chart mode with a span cannot support more than one groupby field.")
                }
                (None, [_] | [_, _]) => {
                    ("chart", format!("{options}{calculs} by {}", par.join(" ")))
                }
                (None, _) => bail!("Chart mode without a span requires one or two groupby fields."),
            };
            let mut tab = m.commande(commande, &args, mesures, false)?;
            let seule = aggs.len() == 1 && by.len() + usize::from(span.is_some()) == 2;
            decimales(&mut tab, |c| {
                let de = |a: &&Agregat| {
                    [a.nom.clone(), format!("{}: *", a.nom)]
                        .iter()
                        .any(|n| joker_exact(n, c))
                };
                if c == "_time" || by.first().is_some_and(|b| b == c) {
                    return None;
                }
                match aggs.first().filter(|_| seule) {
                    Some(a) => Some(a.f),
                    None => aggs.iter().find(de).map(|a| a.f),
                }
            });
            return Ok(tab);
        }

        let mut groupes = by.clone();
        if span.is_some() {
            groupes.insert(0, TRANCHE.into());
        }
        let preparer = |connu: &Connu| -> Result<(Prepare, Option<Intervalle>)> {
            let pas = match (span, &pas) {
                (None, _) => None,
                (_, Some(p)) => Some(*p),
                _ => match (m.periode.earliest, m.periode.latest, connu.etendue) {
                    (Some(a), Some(b), _) | (_, _, Some(Some((a, b)))) => {
                        Some(Pas::automatique(b - a, 100, 0.0))
                    }
                    (_, _, Some(None)) => None,
                    _ => return Ok((Prepare::Etendue("_time".into()), None)),
                },
            };
            let p = m.preparer_stats(aggs.clone(), groupes.clone(), connu)?;
            Ok((p, pas.map(Intervalle::Temps)))
        };
        let mut tab = m.reduire_la_lecture(&filtre, lecture, preparer, ajuster)?;
        rendre_l_heure(&mut tab);
        decimales(&mut tab, |c| {
            let de = |a: &&Agregat| joker_exact(&a.nom, c);
            let mut calculs = aggs
                .iter()
                .filter(|_| c != "_time" && !by.iter().any(|b| b == c));
            calculs.find(de).map(|a| a.f)
        });
        Ok(tab)
    }

    /// `mcatalog values(<field>)... [where ...] [by ...]`: the metrics, the dimensions
    /// (`_dims`) and their values.
    pub(super) fn mcatalog(&mut self, args: &str) -> Result<Tab> {
        let o = Options::lire(args, &["span", "prestats", "append"]);
        for n in ["span", "prestats", "append"] {
            if o.texte(n).is_some() {
                bail!("The {n} argument is invalid for an mcatalog search.");
            }
        }
        let mut m = Moteur { ..*self };
        let Demande { tete, filtre, by } = m.demande_de_mesures(&o.reste)?;
        if tete.is_empty() {
            return Ok(Tab::default());
        }
        let seulement = || anyhow!("The mcatalog command only supports aggregation on values");
        let aggs = Agregat::liste(&tete).map_err(|_| seulement())?;
        nommes(&aggs)?;
        for a in &aggs {
            match &a.arg {
                Arg::Champ(_) if a.f != F::Values => return Err(seulement()),
                Arg::Champ(c)
                    if ["index", "splunk_server", "splunk_server_group"].contains(&c.as_str()) =>
                {
                    bail!("Aggregations are not supported for index, splunk_server and splunk_server_group")
                }
                Arg::Champ(_) => {}
                _ => return Err(seulement()),
            }
        }
        let ajuster = |lignes: &mut Vec<Ligne>, _: Option<&Intervalle>| {
            const PROPRES: &[&str] = &[
                "host",
                "index",
                "metric_name",
                "source",
                "sourcetype",
                "splunk_server",
            ];
            for l in lignes {
                let metrique = l["metric_name"].texte();
                l.remove(&metrique);
                l.remove("_value");
                let dims = l
                    .keys()
                    .filter(|c| !c.starts_with('_') && !PROPRES.contains(&c.as_str()));
                let dims = Val::liste(dims.cloned().collect());
                l.insert("_dims".into(), dims);
            }
        };
        let lecture = Lecture {
            genre: Genre::Metriques,
            ..Default::default()
        };
        let preparer = |connu: &Connu| {
            let p = m.preparer_stats(aggs.clone(), by.clone(), connu)?;
            Ok((p, None))
        };
        m.reduire_la_lecture(&filtre, lecture, preparer, ajuster)
    }
}

/// Writes with six decimals the columns their function designates.
fn decimales(tab: &mut Tab, fonction: impl Fn(&str) -> Option<F>) {
    for l in &mut tab.lignes {
        for (c, v) in l.iter_mut() {
            if let Some(n) = v.f64().filter(|_| fonction(c).is_some_and(a_six_decimales)) {
                *v = Val::Txt(fixe(n, 6));
            }
        }
    }
}

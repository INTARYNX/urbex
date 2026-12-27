#![allow(clippy::too_many_arguments)]
use super::ast::*;
use crate::context::SplContext;
use crate::datamodel::TimeSpan;
use crate::event::{Event, FieldValue};
use crate::kvstore::{apply_lookup, KvTable};
use anyhow::Result;
use regex::Regex;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

/// Contraintes indexables transmises au moteur de recherche.
#[derive(Debug, Clone, Default)]
pub struct SearchRequest {
    pub indexes: Vec<String>,
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
    /// (champ, valeur, négation) sur les métadonnées indexées.
    pub field_filters: Vec<(String, String, bool)>,
    /// Termes plein texte : (groupe, terme). Les termes d'un meme groupe sont
    /// cumules (ET), les groupes sont cumules entre eux (OU).
    pub terms: Vec<(usize, String)>,
    /// (champ, valeurs) : la metadonnee vaut l'une des valeurs, jokers admis,
    /// sans tenir compte de la casse. Les entrees sont cumulees (ET).
    pub metadata_any: Vec<(String, Vec<String>)>,
    pub limit: usize,
}

/// Interface du moteur de recherche : la couche d'exécution ne connaît que
/// cette abstraction, ce qui permet de brancher une implémentation locale
/// (Tantivy) ou distante.
pub trait Backend {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>>;

    /// Ressources annexes : tables de correspondance, data models, tags.
    /// L'absence de contexte n'est pas une erreur, les commandes qui en
    /// ont besoin echouent alors avec un message explicite.
    fn context(&self) -> Option<Arc<SplContext>> {
        None
    }

    /// Ajoute des evenements a un index (commande `collect`).
    ///
    /// Seuls les backends locaux savent ecrire ; les autres refusent.
    fn collect(&self, index: &str, events: &[Event]) -> Result<()> {
        let _ = (index, events);
        Err(anyhow::anyhow!(
            "collect n est pas disponible sur ce backend"
        ))
    }
}

/// Champs de métadonnée indexés par le moteur.
pub const METADATA_FIELDS: &[&str] = &["index", "host", "source", "sourcetype"];

/// Exécute un pipeline SPL sur un backend de recherche.
pub fn execute<B: Backend>(
    backend: &B,
    pipeline: &Pipeline,
    default_limit: usize,
) -> Result<Vec<Event>> {
    let mut commands = pipeline.commands.clone();
    if commands.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Extraction des contraintes de tête de pipeline.
    let (req, residual) = match commands.remove(0) {
        Command::Search { terms } => build_request(&terms, default_limit),
        // « metadata » en tete restreint les index lus ; la commande reste
        // a appliquer au flux obtenu.
        Command::Metadata { field, indexes } => {
            commands.insert(
                0,
                Command::Metadata {
                    field,
                    indexes: Vec::new(),
                },
            );
            (
                SearchRequest {
                    indexes,
                    limit: default_limit,
                    ..Default::default()
                },
                Vec::new(),
            )
        }
        other => {
            commands.insert(0, other);
            (
                SearchRequest {
                    limit: default_limit,
                    ..Default::default()
                },
                Vec::new(),
            )
        }
    };

    // 2. Candidats : le moteur ne renvoie que ce que l'index sait indexer.
    let mut events = backend.search(&req)?;

    // 3. Filtrage fin sur l'événement brut (le « postfilter » de Splunk).
    for pred in &residual {
        events.retain(|e| eval_term(e, pred));
    }

    // 4. Commandes suivantes.
    let context = backend.context();
    for (position, cmd) in commands.into_iter().enumerate() {
        // Le `map` rejoue la recherche de tete : il lui faut la requete
        // d origine, pas seulement le flux courant.
        if let Command::Map { field, pipeline } = &cmd {
            if position != 0 {
                anyhow::bail!("« map » doit suivre directement la recherche");
            }
            events = map_search(backend, &req, &residual, field, pipeline, default_limit)?;
            continue;
        }
        events = apply_command(backend, context.as_deref(), events, cmd, default_limit)?;
    }
    Ok(events)
}

/// Rejoue la recherche de tete pour chaque valeur d'un champ.
///
/// C'est la commande `map` de Splunk : la sous-recherche fournit les
/// valeurs, puis la recherche de tete est reexecutee avec le champ force
/// sur chaque valeur ; les resultats sont concatenes.
fn map_search<B: Backend>(
    backend: &B,
    req: &SearchRequest,
    residual: &[SearchTerm],
    field: &str,
    pipeline: &Pipeline,
    default_limit: usize,
) -> Result<Vec<Event>> {
    // La sous-recherche fournit les valeurs a essayer.
    let valeurs = execute(backend, pipeline, default_limit)?;
    let mut cibles: Vec<String> = Vec::new();
    for e in &valeurs {
        if let Some(v) = e.field_text(field) {
            if !v.is_empty() && !cibles.contains(&v) {
                cibles.push(v);
            }
        }
    }
    if cibles.is_empty() {
        return Ok(Vec::new());
    }
    if cibles.len() > MAX_VALEURS_MAP {
        anyhow::bail!(
            "« map » exploiterait {} valeurs : la sous-recherche en rend trop",
            cibles.len()
        );
    }

    let mut out = Vec::new();
    for v in cibles {
        let mut evenements = if METADATA_FIELDS.contains(&field) {
            // Le champ est indexe : le filtre est pousse dans l'index et
            // remplace l eventuel filtre du meme champ.
            let mut requete = req.clone();
            requete.field_filters.retain(|(f, _, _)| f != field);
            requete
                .field_filters
                .push((field.to_string(), v.clone(), false));
            backend.search(&requete)?
        } else {
            // Le champ n est pas indexe : le filtre est applique apres coup.
            let mut evenements = backend.search(req)?;
            evenements.retain(|e| e.field_text(field).as_deref() == Some(v.as_str()));
            evenements
        };
        for pred in residual {
            evenements.retain(|e| eval_term(e, pred));
        }
        out.extend(evenements);
        if req.limit > 0 && out.len() >= req.limit {
            out.truncate(req.limit);
            break;
        }
    }
    Ok(out)
}

/// Transforme les termes de recherche en contraintes indexables + prédicats.
fn build_request(terms: &[SearchTerm], default_limit: usize) -> (SearchRequest, Vec<SearchTerm>) {
    let mut req = SearchRequest {
        limit: default_limit,
        ..Default::default()
    };
    let mut residual = Vec::new();
    for t in terms {
        match (&t.field, t.op) {
            (Some(f), TermOp::Eq) if f == "earliest" => {
                req.earliest = crate::time::parse_borne(&t.value);
            }
            (Some(f), TermOp::Eq) if f == "latest" => {
                req.latest = crate::time::parse_borne(&t.value);
            }
            // Le nom d'index selectionne les index a interroger : ce n'est
            // pas un champ indexe.
            (Some(f), TermOp::Eq) if f == "index" => {
                req.indexes.push(t.value.clone());
            }
            (Some(f), TermOp::Eq) if METADATA_FIELDS.contains(&f.as_str()) => {
                req.field_filters.push((f.clone(), t.value.clone(), false));
                if crate::joker::contient_joker(&t.value) {
                    // L index ne sait appliquer qu'un motif large : le joker
                    // est verifie sur l evenement.
                    residual.push(t.clone());
                }
            }
            (Some(f), TermOp::Ne) if METADATA_FIELDS.contains(&f.as_str()) => {
                if crate::joker::contient_joker(&t.value) {
                    // Une negation par joker ne peut pas etre poussee a
                    // l index : le motif de l index est plus large que le
                    // motif strict, il exclurait a tort.
                    residual.push(t.clone());
                } else {
                    req.field_filters.push((f.clone(), t.value.clone(), true));
                }
            }
            (None, TermOp::Keyword) => {
                req.terms.push((t.group, t.value.clone()));
                if crate::joker::contient_joker(&t.value) {
                    // Comme pour les metadonnees, le joker est verifie sur
                    // l evenement : l index ne fait que reduire.
                    residual.push(t.clone());
                }
            }
            _ => residual.push(t.clone()),
        }
    }
    (req, residual)
}

fn apply_command<B: Backend>(
    backend: &B,
    context: Option<&SplContext>,
    events: Vec<Event>,
    cmd: Command,
    default_limit: usize,
) -> Result<Vec<Event>> {
    match cmd {
        // Un `search` place apres le debut du pipeline filtre le flux
        // courant : il porte sur les evenements deja produits, sans
        // pouvoir reselectionner un index.
        Command::Search { terms } => Ok(search_interne(events, &terms)),
        Command::Where(expr) => Ok(events
            .into_iter()
            .filter(|e| truthy(&eval_expr(e, &expr)))
            .collect()),
        Command::Fields { keep, remove } => {
            if !remove.is_empty() {
                // « fields - champ » : le champ est retire du resultat.
                return Ok(events
                    .into_iter()
                    .map(|e| {
                        let mut fields = e.fields.clone();
                        for name in &remove {
                            fields.remove(name);
                        }
                        e.with_fields(fields)
                    })
                    .collect());
            }
            Ok(events
                .into_iter()
                .map(|e| {
                    let mut fields = BTreeMap::new();
                    for name in &keep {
                        if let Some(v) = e.field(name) {
                            fields.insert(name.clone(), v);
                        }
                    }
                    e.with_fields(fields)
                })
                .collect())
        }
        Command::Rename { mapping } => Ok(events
            .into_iter()
            .map(|e| {
                let mut fields = e.fields.clone();
                for (from, to) in &mapping {
                    if let Some(v) = fields.remove(from) {
                        fields.insert(to.clone(), v);
                    }
                }
                e.with_fields(fields)
            })
            .collect()),
        Command::Eval { assignments } => Ok(events
            .into_iter()
            .map(|e| {
                // Les affectations d'un meme eval sont chainees : une
                // expression voit les champs poses par les affectations
                // precedentes (eval a=1, b=a+1 donne b=2).
                let mut courant = e;
                for (name, expr) in &assignments {
                    let value = eval_expr(&courant, expr).unwrap_or(FieldValue::Null);
                    courant.fields.insert(name.clone(), value);
                }
                courant
            })
            .collect()),
        Command::Regex { field, pattern } => {
            let re = Regex::new(&pattern)?;
            Ok(events
                .into_iter()
                .filter(|e| {
                    e.field_text(&field)
                        .map(|v| re.is_match(&v))
                        .unwrap_or(false)
                })
                .collect())
        }
        Command::Rex { field, pattern } => {
            let re = Regex::new(&pattern)?;
            Ok(events
                .into_iter()
                .map(|e| {
                    let mut fields = e.fields.clone();
                    if let Some(texte) = e.field_text(&field) {
                        if let Some(captures) = re.captures(&texte) {
                            // Les groupes nommes deviennent des champs.
                            for nom in re.capture_names().flatten() {
                                if let Some(m) = captures.name(nom) {
                                    fields.insert(
                                        nom.to_string(),
                                        FieldValue::Str(m.as_str().to_string()),
                                    );
                                }
                            }
                        }
                    }
                    e.with_fields(fields)
                })
                .collect())
        }
        Command::Append { pipeline } => {
            let mut out = events;
            let droite = execute(backend, &pipeline, default_limit)?;
            out.extend(droite);
            Ok(out)
        }
        Command::Union { pipelines } => {
            let mut jeux: Vec<Vec<Event>> = Vec::new();
            for p in pipelines {
                jeux.push(execute(backend, &p, default_limit)?);
            }
            Ok(fusionner_communs(jeux))
        }
        Command::MultiSearch { pipelines } => {
            let mut out = Vec::new();
            for p in pipelines {
                out.extend(execute(backend, &p, default_limit)?);
            }
            Ok(out)
        }
        // Le `map` est traite dans `execute` : il rejoue la recherche.
        Command::Map { .. } => Err(anyhow::anyhow!(
            "« map » doit suivre directement la recherche"
        )),
        Command::Join { pipeline, field } => {
            let droite = execute(backend, &pipeline, default_limit)?;
            let mut out = Vec::new();
            for e in events {
                let Some(cle) = e.field_text(&field) else {
                    continue;
                };
                // Jointure interne : la premiere ligne droite qui porte la
                // meme valeur est fusionnee dans l evenement de gauche.
                let trouve = droite
                    .iter()
                    .find(|d| d.field_text(&field).as_deref() == Some(cle.as_str()));
                if let Some(d) = trouve {
                    let mut fields = d.fields.clone();
                    // Les champs de gauche l'emportent sur ceux de droite.
                    for (nom, valeur) in &e.fields {
                        fields.insert(nom.clone(), valeur.clone());
                    }
                    out.push(e.with_fields(fields));
                }
            }
            Ok(out)
        }
        Command::Selfjoin {
            fields,
            overwrite,
            max,
            keepsingle,
        } => {
            // Cle de jointure : les valeurs textuelles des champs demandes.
            let cle = |e: &Event| -> String {
                fields
                    .iter()
                    .map(|f| e.field_text(f).unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join("\u{1}")
            };
            let cles: Vec<String> = events.iter().map(cle).collect();
            let mut out = Vec::new();
            for (i, principal) in events.iter().enumerate() {
                let mut joints = 0usize;
                for (j, autre) in events.iter().enumerate() {
                    if i == j || cles[i] != cles[j] {
                        continue;
                    }
                    if max > 0 && joints >= max {
                        break;
                    }
                    joints += 1;
                    // Le resultat principal est la base ; les champs des
                    // autres resultats le completent, overwrite decidant qui
                    // l emporte en cas de conflit.
                    let mut champs = principal.fields.clone();
                    for (nom, valeur) in &autre.fields {
                        if overwrite || !champs.contains_key(nom) {
                            champs.insert(nom.clone(), valeur.clone());
                        }
                    }
                    out.push(principal.with_fields(champs));
                }
                if joints == 0 && keepsingle {
                    out.push(principal.clone());
                }
            }
            Ok(out)
        }
        Command::Convert {
            timeformat,
            conversions,
        } => {
            let format = timeformat.unwrap_or_else(|| "%m/%d/%Y %H:%M:%S".to_string());
            Ok(events
                .into_iter()
                .map(|e| {
                    // Les conversions sont appliquees dans l ordre : une
                    // conversion peut utiliser le champ produit par la
                    // precedente.
                    let mut courant = e;
                    for (fonction, champ, alias) in &conversions {
                        let Some(source) = courant.field(champ) else {
                            continue;
                        };
                        let cible = alias.clone().unwrap_or_else(|| champ.clone());
                        let converti = convertir_valeur(fonction, &source, &format);
                        let mut champs = courant.fields.clone();
                        champs.insert(cible, converti);
                        courant = courant.with_fields(champs);
                    }
                    courant
                })
                .collect())
        }
        Command::Spath { field } => Ok(events
            .into_iter()
            .map(|e| {
                let mut fields = e.fields.clone();
                if let Some(texte) = e.field_text(&field) {
                    for (i, segment) in chemin_de_url(&texte)
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .enumerate()
                    {
                        fields.insert(
                            format!("{field}{}", i + 1),
                            FieldValue::Str(segment.to_string()),
                        );
                    }
                }
                e.with_fields(fields)
            })
            .collect()),
        Command::Transaction {
            conditions,
            maxspan,
        } => {
            // Les evenements qui portent toutes les conditions sont regroupes
            // par valeurs de ces conditions.
            let mut groupes: Vec<(Vec<String>, Vec<Event>)> = Vec::new();
            for e in events {
                let mut cle = Vec::new();
                let mut convient = true;
                for (nom, valeur) in &conditions {
                    match e.field_text(nom) {
                        Some(v) if v == *valeur => cle.push(v),
                        _ => {
                            convient = false;
                            break;
                        }
                    }
                }
                if !convient {
                    continue;
                }
                match groupes.iter_mut().find(|(k, _)| *k == cle) {
                    Some((_, lignes)) => lignes.push(e),
                    None => groupes.push((cle, vec![e])),
                }
            }
            let span = maxspan
                .as_deref()
                .and_then(crate::datamodel::TimeSpan::parse)
                .map(|s| s.millis);
            let mut out = Vec::new();
            for (_, lignes) in groupes {
                for morceau in decouper_transaction(lignes, span) {
                    let premier = morceau.first();
                    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
                    for (nom, valeur) in &conditions {
                        fields.insert(nom.clone(), FieldValue::Str(valeur.clone()));
                    }
                    // Les champs du premier evenement completent le resultat.
                    if let Some(p) = premier {
                        for (nom, valeur) in &p.fields {
                            fields.entry(nom.clone()).or_insert_with(|| valeur.clone());
                        }
                    }
                    fields.insert(
                        "eventcount".to_string(),
                        FieldValue::Num(morceau.len() as f64),
                    );
                    out.push(Event {
                        time: premier.map(|e| e.time).unwrap_or(0),
                        index: premier.map(|e| e.index.clone()).unwrap_or_default(),
                        host: premier.map(|e| e.host.clone()).unwrap_or_default(),
                        source: premier.map(|e| e.source.clone()).unwrap_or_default(),
                        sourcetype: premier.map(|e| e.sourcetype.clone()).unwrap_or_default(),
                        raw: premier.map(|e| e.raw.clone()).unwrap_or_default(),
                        fields,
                    });
                }
            }
            Ok(out)
        }
        Command::MakeResults { count, fields } => {
            let mut out = Vec::new();
            for _ in 0..count {
                let mut map = BTreeMap::new();
                for (nom, valeur) in &fields {
                    map.insert(nom.clone(), valeur.clone());
                }
                out.push(Event {
                    time: crate::time::now_millis(),
                    index: String::new(),
                    host: String::new(),
                    source: String::new(),
                    sourcetype: String::new(),
                    raw: String::new(),
                    fields: map,
                });
            }
            Ok(out)
        }
        Command::EventStats { aggs } => {
            // Les statistiques portent sur l'ensemble du resultat, puis sont
            // reportees sur chaque evenement.
            let groupes = compute_stats(&events, &aggs, &[])?;
            let mut report: BTreeMap<String, FieldValue> = BTreeMap::new();
            if let Some(groupe) = groupes.first() {
                for (alias, _, _) in aggs {
                    if let Some(valeur) = groupe.fields.get(&alias) {
                        report.insert(alias.clone(), valeur.clone());
                    }
                }
            }
            Ok(events
                .into_iter()
                .map(|e| {
                    let mut fields = e.fields.clone();
                    for (nom, valeur) in &report {
                        fields.insert(nom.clone(), valeur.clone());
                    }
                    e.with_fields(fields)
                })
                .collect())
        }
        Command::StreamStats { aggs, by, window } => match window {
            None => cumul_global(&events, &aggs, &by),
            Some(fenetre) => fenetre_glissante(&events, &aggs, &by, fenetre),
        },
        Command::Chart { aggs, by } => {
            let groupes = compute_stats(&events, &aggs, &by)?;
            Ok(groupes)
        }
        Command::XySeries {
            x_field,
            y_name_field,
            y_data_fields,
            sep,
            grouped,
        } => {
            // grouped ne change rien : les lignes suivent l ordre
            // d apparition des valeurs de x.
            let _ = grouped;
            let mut xs: Vec<String> = Vec::new();
            let mut colonnes: Vec<(String, String)> = Vec::new();
            let mut cellules: BTreeMap<(String, String, String), FieldValue> = BTreeMap::new();
            for e in &events {
                let x = e.field_text(&x_field).unwrap_or_default();
                let y = e.field_text(&y_name_field).unwrap_or_default();
                if !xs.contains(&x) {
                    xs.push(x.clone());
                }
                for champ in &y_data_fields {
                    if !colonnes.iter().any(|(vy, ch)| *vy == y && ch == champ) {
                        colonnes.push((y.clone(), champ.clone()));
                    }
                    let valeur = e.field(champ).unwrap_or(FieldValue::Num(0.0));
                    cellules.insert((x.clone(), y.clone(), champ.clone()), valeur);
                }
            }
            let nom_colonne = |y: &str, champ: &str| -> String {
                if y_data_fields.len() == 1 {
                    y.to_string()
                } else {
                    format!("{y}{sep}{champ}")
                }
            };
            let mut out = Vec::new();
            for x in &xs {
                let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
                fields.insert(x_field.clone(), FieldValue::Str(x.clone()));
                for (y, champ) in &colonnes {
                    let valeur = cellules
                        .get(&(x.clone(), y.clone(), champ.clone()))
                        .cloned()
                        .unwrap_or(FieldValue::Num(0.0));
                    fields.insert(nom_colonne(y, champ), valeur);
                }
                out.push(Event {
                    time: 0,
                    index: String::new(),
                    host: String::new(),
                    source: String::new(),
                    sourcetype: String::new(),
                    raw: String::new(),
                    fields,
                });
            }
            Ok(out)
        }
        Command::Crosstab {
            row_field,
            column_field,
        } => {
            let mut lignes: Vec<String> = Vec::new();
            let mut colonnes: Vec<String> = Vec::new();
            let mut comptes: BTreeMap<(String, String), f64> = BTreeMap::new();
            for e in &events {
                let r = e.field_text(&row_field).unwrap_or_default();
                let c = e.field_text(&column_field).unwrap_or_default();
                if !lignes.contains(&r) {
                    lignes.push(r.clone());
                }
                if !colonnes.contains(&c) {
                    colonnes.push(c.clone());
                }
                *comptes.entry((r, c)).or_insert(0.0) += 1.0;
            }
            lignes.sort();
            colonnes.sort();
            let mut out = Vec::new();
            for r in lignes {
                let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
                fields.insert(row_field.clone(), FieldValue::Str(r.clone()));
                for c in &colonnes {
                    let n = comptes.get(&(r.clone(), c.clone())).copied().unwrap_or(0.0);
                    fields.insert(c.clone(), FieldValue::Num(n));
                }
                out.push(Event {
                    time: 0,
                    index: String::new(),
                    host: String::new(),
                    source: String::new(),
                    sourcetype: String::new(),
                    raw: String::new(),
                    fields,
                });
            }
            Ok(out)
        }
        Command::Bin { field, span } => {
            // Le pas depend du champ : une duree pour le temps, un nombre
            // pour un champ ordinaire.
            let pas = bin_pas(&field, &span)?;
            let mut out = Vec::with_capacity(events.len());
            for e in events {
                if field == "_time" {
                    let mut ev = e.clone();
                    ev.time = pas.seau_temps(e.time);
                    out.push(ev);
                    continue;
                }
                let valeur = match e.field(field.as_str()) {
                    None => {
                        return Err(anyhow::anyhow!(
                            "champ « {field} » absent de l'evenement : la decoupe est impossible"
                        ))
                    }
                    Some(v) => v.as_f64().ok_or_else(|| {
                        anyhow::anyhow!(
                            "champ « {field} » non numerique : la decoupe est impossible"
                        )
                    })?,
                };
                let mut fields = e.fields.clone();
                fields.insert(field.clone(), FieldValue::Num(pas.seau_nombre(valeur)));
                out.push(e.with_fields(fields));
            }
            Ok(out)
        }
        Command::TimeChart {
            aggs,
            by,
            span,
            limit,
            bins,
        } => {
            let span = if span.is_empty() {
                let debut = events.iter().map(|e| e.time).min().unwrap_or(0);
                let fin = events.iter().map(|e| e.time).max().unwrap_or(0);
                crate::datamodel::pas_automatique(fin - debut, bins.unwrap_or(100))
            } else {
                span
            };
            let pas = match TimeSpan::parse(&span) {
                Some(s) => s,
                None => return Err(anyhow::anyhow!("durée « {span} » invalide")),
            };
            compute_timechart(&events, &aggs, &by, pas, limit)
        }
        Command::Metadata { field, .. } => {
            // Par valeur : nombre d'evenements, premier et dernier instant.
            let mut bilan: BTreeMap<String, (usize, i64, i64)> = BTreeMap::new();
            for e in &events {
                let Some(valeur) = e.field_text(&field).filter(|v| !v.is_empty()) else {
                    continue;
                };
                let ligne = bilan.entry(valeur).or_insert((0, e.time, e.time));
                ligne.0 += 1;
                ligne.1 = ligne.1.min(e.time);
                ligne.2 = ligne.2.max(e.time);
            }
            Ok(bilan
                .into_iter()
                .map(|(valeur, (total, premier, dernier))| {
                    let mut ligne = evenement_groupe(&[valeur], std::slice::from_ref(&field));
                    for (nom, nombre) in [
                        ("totalCount", total as f64),
                        ("firstTime", (premier / 1000) as f64),
                        ("lastTime", (dernier / 1000) as f64),
                    ] {
                        ligne.fields.insert(nom.into(), FieldValue::Num(nombre));
                    }
                    ligne
                })
                .collect())
        }
        Command::GenTimes { start, end, span } => {
            // Commande generatrice : le flux courant est remplace par la
            // serie produite, comme chez Splunk.
            let pas = match span {
                Some(s) => TimeSpan::parse(&s).ok_or_else(|| {
                    anyhow::anyhow!("durée de seau « {s} » invalide pour gentimes")
                })?,
                // Splunk avance d'une minute par defaut.
                None => TimeSpan { millis: 60_000 },
            };
            let debut = match start {
                Some(s) => crate::time::parse_borne(&s).ok_or_else(|| {
                    anyhow::anyhow!("borne de début « {s} » illisible pour gentimes")
                })?,
                None => events
                    .iter()
                    .map(|e| e.time)
                    .min()
                    .ok_or_else(|| anyhow::anyhow!("« gentimes » sans aucun événement"))?,
            };
            let fin = match end {
                Some(s) => crate::time::parse_borne(&s).ok_or_else(|| {
                    anyhow::anyhow!("borne de fin « {s} » illisible pour gentimes")
                })?,
                None => events
                    .iter()
                    .map(|e| e.time)
                    .max()
                    .ok_or_else(|| anyhow::anyhow!("« gentimes » sans aucun événement"))?,
            };
            // Les seaux sont cales sur la grille du pas : une serie
            // produite par gentimes a les memes frontiers qu'un timechart.
            let debut = pas.bucket(debut);
            if fin < debut {
                return Ok(Vec::new());
            }
            let nombre = ((fin - debut) / pas.millis + 1) as usize;
            if nombre > MAX_SEAUX_GENTIMES {
                anyhow::bail!(
                    "« gentimes » produirait {nombre} seaux : la fenêtre est trop large pour le pas demandé"
                );
            }
            let mut out = Vec::with_capacity(nombre);
            let mut instant = debut;
            while instant <= fin {
                out.push(Event {
                    time: instant,
                    index: String::new(),
                    host: String::new(),
                    source: String::new(),
                    sourcetype: String::new(),
                    raw: String::new(),
                    fields: BTreeMap::new(),
                });
                instant += pas.millis;
            }
            Ok(out)
        }
        Command::Dedup { fields, keep_last } => {
            let mut seen: Vec<String> = Vec::new();
            let mut kept = Vec::new();
            let mut buffer: Vec<Event> = Vec::new();
            for e in events {
                let key = fields
                    .iter()
                    .map(|f| e.field_text(f).unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join("\u{1}");
                if seen.contains(&key) {
                    if keep_last {
                        buffer.push(e);
                    }
                    continue;
                }
                seen.push(key);
                kept.push(e.clone());
                if keep_last {
                    buffer.push(e);
                }
            }
            if keep_last {
                // On ne garde que la dernière occurrence de chaque clé.
                let mut last: BTreeMap<String, Event> = BTreeMap::new();
                let mut order: Vec<String> = Vec::new();
                for e in buffer {
                    let key = fields
                        .iter()
                        .map(|f| e.field_text(f).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("\u{1}");
                    if !last.contains_key(&key) {
                        order.push(key.clone());
                    }
                    last.insert(key, e);
                }
                Ok(order.into_iter().filter_map(|k| last.remove(&k)).collect())
            } else {
                Ok(kept)
            }
        }
        Command::Mvexpand { field, limit } => {
            // Un evenement par valeur du champ. Un champ absent ou nul est
            // ecarte ; un champ simple passe tel quel. limit=0 (defaut)
            // developpe toutes les valeurs.
            let borne = match limit {
                Some(n) if n > 0 => Some(n),
                _ => None,
            };
            let mut out = Vec::new();
            for e in events {
                let valeurs = match e.fields.get(&field) {
                    None | Some(FieldValue::Null) => continue,
                    Some(v) => v.as_list(),
                };
                let n = borne.map(|b| b.min(valeurs.len())).unwrap_or(valeurs.len());
                for valeur in valeurs.into_iter().take(n) {
                    let mut champs = e.fields.clone();
                    champs.insert(field.clone(), valeur);
                    out.push(e.with_fields(champs));
                }
            }
            Ok(out)
        }
        Command::Head { count, offset } => {
            Ok(events.into_iter().skip(offset).take(count).collect())
        }
        Command::Tail(n) => {
            let skip = events.len().saturating_sub(n);
            Ok(events.into_iter().skip(skip).collect())
        }
        Command::Table { fields: cols } => Ok(events
            .into_iter()
            .map(|e| {
                let mut fields = BTreeMap::new();
                for name in &cols {
                    if let Some(v) = e.field(name) {
                        fields.insert(name.clone(), v);
                    }
                }
                e.with_fields(fields)
            })
            .collect()),
        Command::Sort {
            fields: keys,
            limit,
        } => {
            let mut events = events;
            events.sort_by(|a, b| {
                for (name, dir) in &keys {
                    let ord = compare_values(a.field(name).as_ref(), b.field(name).as_ref());
                    let ord = match dir {
                        SortDir::Asc => ord,
                        SortDir::Desc => ord.reverse(),
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            });
            if let Some(l) = limit {
                events.truncate(l);
            }
            Ok(events)
        }
        Command::Stats {
            aggs,
            by,
            where_terms,
        } => {
            // La clause WHERE filtre les evenements qui alimentent
            // l agregation.
            let evenements = filtre_termes(events, where_terms.as_deref().unwrap_or(&[]));
            let groups = compute_stats(&evenements, &aggs, &by)?;
            Ok(groups)
        }
        Command::Top {
            field,
            by,
            limit,
            rare,
        } => {
            let mut regroupement = vec![field.clone()];
            if let Some(second) = by {
                regroupement.push(second.clone());
            }
            let mut lignes = compute_stats(
                &events,
                &[("count".to_string(), AggOp::Count, None)],
                &regroupement,
            )?;
            // `top` classe par ordre decroissant, `rare` par ordre croissant.
            lignes.sort_by(|a, b| {
                let ca = a.field_num("count").unwrap_or(0.0);
                let cb = b.field_num("count").unwrap_or(0.0);
                let ordre = ca.partial_cmp(&cb).unwrap_or(Ordering::Equal);
                if rare {
                    ordre
                } else {
                    ordre.reverse()
                }
            });
            lignes.truncate(limit);
            Ok(lignes)
        }
        Command::FillNull { value, fields } => Ok(events
            .into_iter()
            .map(|e| {
                let mut new_fields = e.fields.clone();
                let fill = eval_expr(&e, &value).unwrap_or(FieldValue::Null);
                for name in fields.iter() {
                    let missing = new_fields
                        .get(name)
                        .map(|v| matches!(v, FieldValue::Null))
                        .unwrap_or(true);
                    if missing {
                        new_fields.insert(name.clone(), fill.clone());
                    }
                }
                e.with_fields(new_fields)
            })
            .collect()),
        Command::Lookup {
            table,
            field,
            output,
        } => {
            let context =
                context.ok_or_else(|| anyhow::anyhow!("lookup sans contexte de tables"))?;
            let table = table_de_correspondance(context, &table).ok_or_else(|| {
                anyhow::anyhow!("table de correspondance « {table} » introuvable")
            })?;
            Ok(apply_lookup(&table, &field, &output, events, None))
        }
        Command::InputLookup { table } => {
            let context =
                context.ok_or_else(|| anyhow::anyhow!("inputlookup sans contexte de tables"))?;
            let table = table_de_correspondance(context, &table).ok_or_else(|| {
                anyhow::anyhow!("table de correspondance « {table} » introuvable")
            })?;
            Ok(table_to_events(&table))
        }
        Command::OutputLookup { table, key } => {
            let context =
                context.ok_or_else(|| anyhow::anyhow!("outputlookup sans contexte de tables"))?;
            let table = events_to_table(&table, key.as_deref(), events)?;
            context.write_table(table)?;
            Ok(Vec::new())
        }
        Command::Collect { index } => {
            backend.collect(&index, &events)?;
            Ok(events)
        }
        Command::Format {
            mvsep,
            maxresults,
            row_prefix,
            column_prefix,
            column_separator,
            column_end,
            row_separator,
            row_end,
            emptystr,
        } => {
            let retenus: Vec<&Event> = match maxresults {
                0 => events.iter().collect(),
                n => events.iter().take(n).collect(),
            };
            // Assemble des elements en les encadrant s ils sont demandes,
            // separes par des espaces comme chez Splunk : « ( a AND b ) ».
            let joindre = |prefixe: &str, elements: &[String], sep: &str, fin: &str| -> String {
                let mut out = String::new();
                if !prefixe.is_empty() {
                    out.push_str(prefixe);
                    out.push(' ');
                }
                let separateur = format!(" {} ", sep.trim());
                out.push_str(&elements.join(&separateur));
                if !fin.is_empty() {
                    if !elements.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(fin);
                }
                out
            };
            let mut lignes: Vec<String> = Vec::new();
            for e in &retenus {
                let mut colonnes: Vec<String> = Vec::new();
                for (nom, valeur) in &e.fields {
                    let valeurs: Vec<String> =
                        valeur.as_list().iter().map(|v| v.to_text()).collect();
                    if valeurs.is_empty() {
                        continue;
                    }
                    // Un champ multi-valeur donne une condition par valeur,
                    // jointes par mvsep.
                    let conditions: Vec<String> = valeurs
                        .iter()
                        .map(|texte| format!("{nom}=\"{}\"", texte.replace('"', "\\\"")))
                        .collect();
                    colonnes.push(conditions.join(&format!(" {} ", mvsep.trim())));
                }
                lignes.push(joindre(
                    &column_prefix,
                    &colonnes,
                    &column_separator,
                    &column_end,
                ));
            }
            let search = if lignes.is_empty() {
                emptystr.clone()
            } else {
                joindre(&row_prefix, &lignes, &row_separator, &row_end)
            };
            let mut fields = BTreeMap::new();
            fields.insert("search".to_string(), FieldValue::Str(search));
            let premier = events.first();
            Ok(vec![Event {
                time: premier.map(|e| e.time).unwrap_or(0),
                index: premier.map(|e| e.index.clone()).unwrap_or_default(),
                host: String::new(),
                source: String::new(),
                sourcetype: String::new(),
                raw: String::new(),
                fields,
            }])
        }
        Command::DataModel { name } => {
            let context = context.ok_or_else(|| anyhow::anyhow!("datamodel sans contexte"))?;
            let model = context
                .models
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("data model « {name} » inconnu"))?;
            // Le data model retient les evenements qui portent tous les champs
            // declares, et y pose le nom du modele.
            let required: Vec<String> = model.fields.iter().map(|f| f.source.clone()).collect();
            Ok(events
                .into_iter()
                .filter(|e| required.iter().all(|f| e.field(f).is_some()))
                .map(|e| {
                    let mut fields = e.fields.clone();
                    fields.insert("datamodel".to_string(), FieldValue::Str(name.clone()));
                    e.with_fields(fields)
                })
                .collect())
        }
        Command::Tags => {
            let context = context.ok_or_else(|| anyhow::anyhow!("tags sans contexte"))?;
            Ok(events
                .into_iter()
                .map(|e| {
                    let tags = context.tags.tags_for(&e);
                    let mut fields = e.fields.clone();
                    fields.insert("tags".to_string(), FieldValue::Str(tags.join(",")));
                    e.with_fields(fields)
                })
                .collect())
        }
        Command::TStats {
            aggs,
            from,
            where_terms,
            by,
            span,
        } => {
            // Un resume memorise evite de relire l index pour une requete
            // repetee. Seules les requetes sur un data model sont memorisees :
            // les autres dependent du flux courant.
            let cle = from
                .as_ref()
                .map(|_| resume_cle(&aggs, from.as_deref(), &where_terms, &by, span.as_deref()));
            if let (Some(context), Some(cle)) = (context, cle.as_deref()) {
                if let Some(lignes) = context.summaries.get(cle) {
                    return Ok(lignes);
                }
            }
            let events = match &from {
                Some(name) => {
                    // Le data model porte sa propre recherche : on l'execute
                    // comme une tete de pipeline.
                    let context = context.ok_or_else(|| anyhow::anyhow!("tstats sans contexte"))?;
                    let model = context
                        .models
                        .get(name)
                        .ok_or_else(|| anyhow::anyhow!("data model « {name} » inconnu"))?;
                    let pipeline = crate::spl::parse(&model.search)?;
                    execute(backend, &pipeline, default_limit)?
                }
                None => events,
            };
            let events = filtre_termes(events, &where_terms);
            let span = match &span {
                Some(text) => Some(
                    TimeSpan::parse(text)
                        .ok_or_else(|| anyhow::anyhow!("durée « {text} » invalide"))?,
                ),
                None => None,
            };
            let lignes = compute_tstats(&events, &aggs, &by, span);
            if let (Some(context), Some(cle)) = (context, cle.as_deref()) {
                context.summaries.put(cle, lignes.clone());
            }
            Ok(lignes)
        }
    }
}

/// Cle de memoisation d une requete tstats.
///
/// Elle reprend tous les parametres qui influent sur le resultat.
fn resume_cle(
    aggs: &[(String, AggOp, Option<String>)],
    from: Option<&str>,
    where_terms: &[SearchTerm],
    by: &[String],
    span: Option<&str>,
) -> String {
    let mut cle = String::from("tstats");
    if let Some(nom) = from {
        cle.push_str(&format!("|from={nom}"));
    }
    for (alias, op, champ) in aggs {
        cle.push_str(&format!(
            "|agg={alias}:{:?}:{}",
            op,
            champ.clone().unwrap_or_default()
        ));
    }
    for terme in where_terms {
        cle.push_str(&format!(
            "|where={} {:?} {}",
            terme.field.clone().unwrap_or_default(),
            terme.op,
            terme.value
        ));
    }
    for champ in by {
        cle.push_str(&format!("|by={champ}"));
    }
    if let Some(s) = span {
        cle.push_str(&format!("|span={s}"));
    }
    cle
}

/// Transforme une table de correspondance en événements, un par ligne.
fn table_to_events(table: &KvTable) -> Vec<Event> {
    table
        .rows
        .iter()
        .map(|row| {
            let mut fields = BTreeMap::new();
            for (i, name) in table.columns.iter().enumerate() {
                if let Some(value) = row.get(i) {
                    fields.insert(name.clone(), FieldValue::Str(value.clone()));
                }
            }
            Event {
                time: 0,
                index: String::new(),
                host: String::new(),
                source: String::new(),
                sourcetype: String::new(),
                raw: String::new(),
                fields,
            }
        })
        .collect()
}

/// Transforme le flux d'événements en table de correspondance.
fn events_to_table(name: &str, key: Option<&str>, events: Vec<Event>) -> Result<KvTable> {
    // Collecte des colonnes : l'ordre d'apparition des champs est conserve.
    let mut columns: Vec<String> = Vec::new();
    for e in &events {
        for k in e.fields.keys() {
            if !columns.contains(k) {
                columns.push(k.clone());
            }
        }
    }
    // La cle est toujours presente, meme si aucun evenement ne la porte.
    if let Some(k) = key {
        if !columns.contains(&k.to_string()) {
            columns.insert(0, k.to_string());
        }
    }
    let mut table = KvTable::new(name);
    for c in &columns {
        table.add_column(c.clone());
    }
    for e in events {
        let row: Vec<String> = columns
            .iter()
            .map(|c| e.field_text(c).unwrap_or_default())
            .collect();
        table.add_row(row)?;
    }
    Ok(table)
}

/// Statistiques temporelles : agrégation par champs, avec découpage du
/// temps en seaux quand une durée est donnée.
fn compute_tstats(
    events: &[Event],
    aggs: &[(String, AggOp, Option<String>)],
    by: &[String],
    span: Option<TimeSpan>,
) -> Vec<Event> {
    // Le temps est un groupe supplementaire quand un « span » est demande.
    let mut groups: Vec<(Vec<String>, Vec<Event>)> = Vec::new();
    for e in events {
        let mut key: Vec<String> = by
            .iter()
            .map(|f| e.field_text(f).unwrap_or_default())
            .collect();
        if let Some(s) = span {
            key.push(s.bucket(e.time).to_string());
        }
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(e.clone()),
            None => groups.push((key, vec![e.clone()])),
        }
    }
    let mut out = Vec::new();
    for (key, rows) in groups {
        let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
        for (i, name) in by.iter().enumerate() {
            fields.insert(name.clone(), FieldValue::Str(key[i].clone()));
        }
        // Le seau de temps est expose dans « _time ».
        if let Some(s) = span {
            if let Some(bucket) = key.last().and_then(|v| v.parse::<i64>().ok()) {
                fields.insert("_time".to_string(), FieldValue::Num(bucket as f64));
            }
            let _ = s;
        }
        for (alias, op, arg) in aggs {
            let value = match op {
                AggOp::Count => FieldValue::Num(rows.len() as f64),
                AggOp::Sum => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    FieldValue::Num(rows.iter().filter_map(|r| r.field_num(f)).sum())
                }
                AggOp::Avg => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let vals: Vec<f64> = rows.iter().filter_map(|r| r.field_num(f)).collect();
                    if vals.is_empty() {
                        FieldValue::Null
                    } else {
                        FieldValue::Num(vals.iter().sum::<f64>() / vals.len() as f64)
                    }
                }
                AggOp::Min => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let vals: Vec<f64> = rows.iter().filter_map(|r| r.field_num(f)).collect();
                    vals.iter()
                        .cloned()
                        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))
                        .map(FieldValue::Num)
                        .unwrap_or(FieldValue::Null)
                }
                AggOp::Max => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let vals: Vec<f64> = rows.iter().filter_map(|r| r.field_num(f)).collect();
                    vals.iter()
                        .cloned()
                        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))))
                        .map(FieldValue::Num)
                        .unwrap_or(FieldValue::Null)
                }
                AggOp::Values => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let mut vals: Vec<String> =
                        rows.iter().flat_map(|r| textes_du_champ(r, f)).collect();
                    vals.sort();
                    vals.dedup();
                    FieldValue::Multi(vals.into_iter().map(FieldValue::Str).collect())
                }
                AggOp::Distinct | AggOp::Dc => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let mut vals: Vec<String> =
                        rows.iter().flat_map(|r| textes_du_champ(r, f)).collect();
                    vals.sort();
                    vals.dedup();
                    FieldValue::Num(vals.len() as f64)
                }
            };
            fields.insert(alias.clone(), value);
        }
        out.push(Event {
            time: rows.first().map(|r| r.time).unwrap_or(0),
            index: rows.first().map(|r| r.index.clone()).unwrap_or_default(),
            host: String::new(),
            source: String::new(),
            sourcetype: String::new(),
            raw: String::new(),
            fields,
        });
    }
    out
}

/// Statistiques cumulees sur l'ensemble du flux, groupe par groupe.
fn cumul_global(
    events: &[Event],
    aggs: &[(String, AggOp, Option<String>)],
    by: &[String],
) -> Result<Vec<Event>> {
    let mut groupes: Vec<(Vec<String>, Cumul)> = Vec::new();
    let mut out = Vec::new();
    for e in events {
        let cle: Vec<String> = by
            .iter()
            .map(|f| e.field_text(f).unwrap_or_default())
            .collect();
        let position = match groupes.iter().position(|(k, _)| *k == cle) {
            Some(i) => i,
            None => {
                groupes.push((cle.clone(), Cumul::default()));
                groupes.len() - 1
            }
        };
        let cumul = &mut groupes[position].1;
        cumul.ajouter(e);
        for (_, _, champ) in aggs.iter() {
            if let Some(f) = champ {
                cumul.champ(e, f);
            }
        }
        let mut fields = e.fields.clone();
        for (alias, op, champ) in aggs {
            fields.insert(alias.clone(), cumul.valeur(op, champ.as_deref()));
        }
        out.push(e.with_fields(fields));
    }
    Ok(out)
}

/// Statistiques calculees sur une fenetre glissante.
///
/// La fenetre se termine sur l'evenement courant : elle contient les N
/// derniers evenements (`window=5`) ou ceux de la derniere duree
/// (`time_window=1h`). Chaque groupe a son propre tampon.
///
/// Le parcours se fait dans l'ordre **chronologique** : l'index restitue
/// du plus recent au plus ancien, mais « les N derniers evenements » se
/// dit dans le temps. Les valeurs sont ensuite replacees dans l'ordre de
/// restitution.
fn fenetre_glissante(
    events: &[Event],
    aggs: &[(String, AggOp, Option<String>)],
    by: &[String],
    fenetre: Fenetre,
) -> Result<Vec<Event>> {
    let mut ordre: Vec<usize> = (0..events.len()).collect();
    ordre.sort_by_key(|i| events[*i].time);

    let mut valeurs: Vec<Option<BTreeMap<String, FieldValue>>> = vec![None; events.len()];
    let mut tampons: Vec<(Vec<String>, VecDeque<Event>)> = Vec::new();
    for &i in &ordre {
        let e = &events[i];
        let cle: Vec<String> = by
            .iter()
            .map(|f| e.field_text(f).unwrap_or_default())
            .collect();
        let position = match tampons.iter().position(|(k, _)| *k == cle) {
            Some(i) => i,
            None => {
                tampons.push((cle.clone(), VecDeque::new()));
                tampons.len() - 1
            }
        };
        let tampon = &mut tampons[position].1;
        tampon.push_back(e.clone());
        match fenetre {
            Fenetre::Evenements(n) => {
                while tampon.len() > n {
                    tampon.pop_front();
                }
            }
            Fenetre::Duree(d) => {
                let debut = e.time - d;
                while let Some(premier) = tampon.front() {
                    if premier.time < debut {
                        tampon.pop_front();
                    } else {
                        break;
                    }
                }
            }
        }
        // L agregation porte sur la fenetre seule.
        let contenu: &[Event] = tampon.make_contiguous();
        let lignes = compute_stats(contenu, aggs, by)?;
        if let Some(ligne) = lignes.first() {
            let mut champs = BTreeMap::new();
            for (alias, _, _) in aggs {
                if let Some(valeur) = ligne.fields.get(alias) {
                    champs.insert(alias.clone(), valeur.clone());
                }
            }
            valeurs[i] = Some(champs);
        }
    }

    // Les evenements sont rendus dans l'ordre de restitution.
    let mut out = Vec::with_capacity(events.len());
    for (i, e) in events.iter().enumerate() {
        let mut fields = e.fields.clone();
        if let Some(champs) = &valeurs[i] {
            for (nom, valeur) in champs {
                fields.insert(nom.clone(), valeur.clone());
            }
        }
        out.push(e.with_fields(fields));
    }
    Ok(out)
}

fn compare_values(a: Option<&FieldValue>, b: Option<&FieldValue>) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => {
            if let (Some(nx), Some(ny)) = (x.as_f64(), y.as_f64()) {
                nx.partial_cmp(&ny).unwrap_or(Ordering::Equal)
            } else {
                x.to_text().cmp(&y.to_text())
            }
        }
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
    }
}

/// Agrégation : regroupement par champs, puis calcul des fonctions.
/// Pas de decoupe : une duree pour le temps, un nombre pour un champ.
///
/// Le temps se lit en millisecondes depuis l'epoque Unix, comme le reste
/// du moteur.
#[derive(Debug, Clone)]
enum BinPas {
    /// Seaux temporels.
    Temps(TimeSpan),
    /// Seaux numeriques.
    Nombre(f64),
}

impl BinPas {
    /// Seau temporel contenant un instant.
    fn seau_temps(&self, instant: i64) -> i64 {
        match self {
            BinPas::Temps(s) => s.bucket(instant),
            BinPas::Nombre(p) => ((instant as f64 / p).floor() * p) as i64,
        }
    }

    /// Seau numerique contenant une valeur.
    fn seau_nombre(&self, valeur: f64) -> f64 {
        match self {
            BinPas::Nombre(p) => (valeur / p).floor() * p,
            BinPas::Temps(_) => valeur,
        }
    }
}

/// Determine le pas de decoupe d'un champ.
///
/// Le temps se decoupe par duree (`1h`) ou, a defaut de duree lisible, par
/// nombre de millisecondes ; un champ ordinaire se decoupe par nombre.
fn bin_pas(field: &str, span: &str) -> Result<BinPas> {
    let texte = span.trim();
    if field == "_time" {
        if let Some(duree) = TimeSpan::parse(texte) {
            return Ok(BinPas::Temps(duree));
        }
    }
    match parse_bin_number(texte) {
        Some(valeur) => Ok(BinPas::Nombre(valeur)),
        None => {
            if field == "_time" {
                anyhow::bail!("duree « {texte} » invalide");
            }
            anyhow::bail!("pas de decoupe « {texte} » invalide : un nombre est attendu");
        }
    }
}

/// Analyse une largeur numerique : `100`, `10k`, `2m`, `1g`.
fn parse_bin_number(texte: &str) -> Option<f64> {
    let t = texte.trim();
    let (base, suffixe) = match t.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => (&t[..t.len() - 1], &t[t.len() - 1..]),
        _ => (t, ""),
    };
    let valeur: f64 = base.parse().ok()?;
    let facteur = match suffixe {
        "" => 1.0,
        "k" => 1_000.0,
        "m" => 1_000_000.0,
        "g" => 1_000_000_000.0,
        _ => return None,
    };
    if valeur <= 0.0 {
        return None;
    }
    Some(valeur * facteur)
}

/// Nombre maximal de seaux de temps produits par un `timechart`.
const MAX_SEAUX_TIMECHART: usize = 10_000;
/// Nombre maximal de lignes produites par un `timechart`.
const MAX_LIGNES_TIMECHART: usize = 100_000;
/// Nombre maximal de seaux produits par un `gentimes`.
const MAX_SEAUX_GENTIMES: usize = 10_000;
/// Nombre maximal de valeurs exploitees par un `map`.
const MAX_VALEURS_MAP: usize = 1_000;

/// Produit un histogramme temporel.
///
/// Les evenements sont regroupes par seau de temps puis par valeurs des
/// champs de regroupement. Comme chez Splunk, toutes les combinaisons
/// seau x serie sont produites : une serie absente d'un seau y vaut zero.
fn compute_timechart(
    events: &[Event],
    aggs: &[(String, AggOp, Option<String>)],
    by: &[String],
    span: TimeSpan,
    limit: Option<usize>,
) -> Result<Vec<Event>> {
    if events.is_empty() {
        return Ok(Vec::new());
    }

    // Les evenements groupes par seau et par serie.
    let mut groupes: BTreeMap<(i64, Vec<String>), Vec<Event>> = BTreeMap::new();
    for e in events {
        let cle = (span.bucket(e.time), cle_serie(e, by));
        groupes.entry(cle).or_default().push(e.clone());
    }

    let premier = groupes
        .keys()
        .next()
        .map(|(t, _)| *t)
        .expect("au moins un seau");
    let dernier = groupes
        .keys()
        .next_back()
        .map(|(t, _)| *t)
        .expect("au moins un seau");
    let nombre_seaux = ((dernier - premier) / span.millis + 1) as usize;
    if nombre_seaux > MAX_SEAUX_TIMECHART {
        anyhow::bail!(
            "« timechart » produirait {nombre_seaux} seaux : la fenêtre est trop large pour le pas demandé"
        );
    }

    // Les series : les combinaisons de valeurs des champs regroupes.
    let mut poids: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    for ((_, serie), lignes) in &groupes {
        *poids.entry(serie.clone()).or_default() += lignes.len();
    }
    let mut series: Vec<Vec<String>> = poids.keys().cloned().collect();
    if let Some(n) = limit {
        if series.len() > n {
            // Les series les plus peuplees sont conservees.
            series.sort_by(|a, b| poids[b].cmp(&poids[a]).then(a.cmp(b)));
            series.truncate(n);
        }
    }
    series.sort();

    let nombre_lignes = nombre_seaux * series.len();
    if nombre_lignes > MAX_LIGNES_TIMECHART {
        anyhow::bail!(
            "« timechart » produirait {nombre_lignes} lignes : la fenêtre est trop large pour le pas demandé"
        );
    }

    // Une ligne par combinaison seau x serie.
    let mut out = Vec::with_capacity(nombre_lignes);
    let mut instant = premier;
    while instant <= dernier {
        for serie in &series {
            let lignes = groupes
                .get(&(instant, serie.clone()))
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let mut ligne = if lignes.is_empty() {
                ligne_vide(aggs, by, serie)
            } else {
                compute_stats(lignes, aggs, by)?
                    .into_iter()
                    .next()
                    .expect("une ligne par groupe")
            };
            ligne.time = instant;
            out.push(ligne);
        }
        instant += span.millis;
    }
    Ok(out)
}

/// Cle de regroupement d'un evenement : les valeurs des champs regroupes.
fn cle_serie(e: &Event, by: &[String]) -> Vec<String> {
    by.iter()
        .map(|f| e.field_text(f).unwrap_or_default())
        .collect()
}

/// Ligne d'un `timechart` pour une serie absente d'un seau : les
/// aggregations y valent zero.
fn ligne_vide(aggs: &[(String, AggOp, Option<String>)], by: &[String], serie: &[String]) -> Event {
    let mut ligne = evenement_groupe(serie, by);
    for (alias, op, _) in aggs {
        let valeur = match op {
            AggOp::Values => FieldValue::Multi(Vec::new()),
            _ => FieldValue::Num(0.0),
        };
        ligne.fields.insert(alias.clone(), valeur);
    }
    ligne
}

/// Construit l'evenement d'un groupe : les metadonnees groupees portent la
/// valeur du groupe, les autres champs de regroupement deviennent des
/// champs extraits.
fn evenement_groupe(serie: &[String], by: &[String]) -> Event {
    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
    let mut host = String::new();
    let mut source = String::new();
    let mut sourcetype = String::new();
    let mut index = String::new();
    for (i, nom) in by.iter().enumerate() {
        let Some(valeur) = serie.get(i) else { continue };
        match nom.as_str() {
            "host" => host = valeur.clone(),
            "source" => source = valeur.clone(),
            "sourcetype" => sourcetype = valeur.clone(),
            "index" => index = valeur.clone(),
            _ => {
                fields.insert(nom.clone(), FieldValue::Str(valeur.clone()));
            }
        }
    }
    Event {
        time: 0,
        index,
        host,
        source,
        sourcetype,
        raw: String::new(),
        fields,
    }
}

fn compute_stats(
    events: &[Event],
    aggs: &[(String, AggOp, Option<String>)],
    by: &[String],
) -> Result<Vec<Event>> {
    let mut groups: Vec<(Vec<String>, Vec<Event>)> = Vec::new();
    for e in events {
        let key: Vec<String> = by
            .iter()
            .map(|f| e.field_text(f).unwrap_or_default())
            .collect();
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(e.clone()),
            None => groups.push((key, vec![e.clone()])),
        }
    }
    let mut out = Vec::new();
    for (key, rows) in groups {
        // Un regroupement sur une metadonnee (host, source, ...) porte la
        // metadonnee elle-meme : sinon la valeur du groupe serait masquee
        // par la metadonnee vide du nouvel evenement.
        let mut ligne = evenement_groupe(&key, by);
        for (alias, op, arg) in aggs {
            let value = match op {
                AggOp::Count => match arg.as_deref() {
                    // `count(champ)` ne compte que les evenements dont le
                    // champ est renseigne.
                    Some(f) => FieldValue::Num(
                        rows.iter()
                            .filter(|r| !matches!(r.field(f), None | Some(FieldValue::Null)))
                            .count() as f64,
                    ),
                    None => FieldValue::Num(rows.len() as f64),
                },
                AggOp::Sum => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let s: f64 = rows.iter().filter_map(|r| r.field_num(f)).sum();
                    FieldValue::Num(s)
                }
                AggOp::Avg => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let vals: Vec<f64> = rows.iter().filter_map(|r| r.field_num(f)).collect();
                    if vals.is_empty() {
                        FieldValue::Null
                    } else {
                        FieldValue::Num(vals.iter().sum::<f64>() / vals.len() as f64)
                    }
                }
                AggOp::Min => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let vals: Vec<f64> = rows.iter().filter_map(|r| r.field_num(f)).collect();
                    vals.iter()
                        .cloned()
                        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))
                        .map(FieldValue::Num)
                        .unwrap_or(FieldValue::Null)
                }
                AggOp::Max => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let vals: Vec<f64> = rows.iter().filter_map(|r| r.field_num(f)).collect();
                    vals.iter()
                        .cloned()
                        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))))
                        .map(FieldValue::Num)
                        .unwrap_or(FieldValue::Null)
                }
                AggOp::Values => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let mut vals: Vec<String> =
                        rows.iter().flat_map(|r| textes_du_champ(r, f)).collect();
                    vals.sort();
                    vals.dedup();
                    FieldValue::Multi(vals.into_iter().map(FieldValue::Str).collect())
                }
                AggOp::Distinct | AggOp::Dc => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let mut vals: Vec<String> =
                        rows.iter().flat_map(|r| textes_du_champ(r, f)).collect();
                    vals.sort();
                    vals.dedup();
                    FieldValue::Num(vals.len() as f64)
                }
            };
            ligne.fields.insert(alias.clone(), value);
        }
        ligne.time = rows.first().map(|r| r.time).unwrap_or(0);
        if ligne.index.is_empty() {
            ligne.index = rows.first().map(|r| r.index.clone()).unwrap_or_default();
        }
        out.push(ligne);
    }
    Ok(out)
}

/// Fusionne plusieurs jeux de resultats en ne gardant que les champs
/// presents dans tous les jeux (comportement de `union`).
fn fusionner_communs(jeux: Vec<Vec<Event>>) -> Vec<Event> {
    let mut communs: Option<BTreeSet<String>> = None;
    for jeu in &jeux {
        // Un jeu vide n affiche pas de champ : il ne restreint pas les
        // champs communs.
        if jeu.is_empty() {
            continue;
        }
        let noms: BTreeSet<String> = jeu.iter().flat_map(|e| e.fields.keys().cloned()).collect();
        communs = Some(match communs {
            Some(c) => c.intersection(&noms).cloned().collect(),
            None => noms,
        });
    }
    let communs = communs.unwrap_or_default();
    let mut out = Vec::new();
    for jeu in jeux {
        for e in jeu {
            let fields: BTreeMap<String, FieldValue> = e
                .fields
                .iter()
                .filter(|(nom, _)| communs.contains(*nom))
                .map(|(nom, valeur)| (nom.clone(), valeur.clone()))
                .collect();
            out.push(e.with_fields(fields));
        }
    }
    out
}

/// Decoupe une transaction en morceaux qui ne depassent pas la duree maximale.
///
/// Sans `maxspan`, la transaction reste entiere.
fn decouper_transaction(lignes: Vec<Event>, span: Option<i64>) -> Vec<Vec<Event>> {
    let Some(span) = span else {
        return vec![lignes];
    };
    // Les evenements sont ranges du plus ancien au plus recent : une
    // transaction se mesure dans le temps.
    let mut lignes = lignes;
    lignes.sort_by_key(|e| e.time);
    let mut morceaux: Vec<Vec<Event>> = Vec::new();
    let mut courant: Vec<Event> = Vec::new();
    let mut debut = 0i64;
    for l in lignes {
        if courant.is_empty() {
            debut = l.time;
            courant.push(l);
            continue;
        }
        if l.time - debut > span {
            morceaux.push(std::mem::take(&mut courant));
            debut = l.time;
        }
        courant.push(l);
    }
    if !courant.is_empty() {
        morceaux.push(courant);
    }
    morceaux
}

/// Etat cumulatif d'un groupe pour `streamstats`.
///
/// Textes des valeurs d'un champ, une entree par element dans le cas
/// d'un champ multi-valeur.
fn textes_du_champ(e: &Event, champ: &str) -> Vec<String> {
    match e.field(champ) {
        None | Some(FieldValue::Null) => Vec::new(),
        Some(v) => v.as_list().iter().map(|x| x.to_text()).collect(),
    }
}

/// Les valeurs sont portees champ par champ : une meme commande peut
/// cumuler `sum(duree)` et `dc(uri)` sur des champs differents.
#[derive(Debug, Default)]
struct Cumul {
    /// Nombre d'evenements vus.
    count: f64,
    /// Somme et nombre de valeurs numeriques, par champ.
    sommes: BTreeMap<String, (f64, f64)>,
    /// Minimum et maximum, par champ.
    extremes: BTreeMap<String, (Option<f64>, Option<f64>)>,
    /// Valeurs distinctes, par champ.
    distinctes: BTreeMap<String, BTreeSet<String>>,
    /// Nombre d'evenements dont le champ est renseigne, par champ.
    renseignes: BTreeMap<String, f64>,
}

impl Cumul {
    /// Enregistre un nouvel evenement.
    fn ajouter(&mut self, _e: &Event) {
        self.count += 1.0;
    }

    /// Enregistre la valeur d'un champ pour les agregations qui le citent.
    fn champ(&mut self, e: &Event, nom: &str) {
        let present = !matches!(e.field(nom), None | Some(FieldValue::Null));
        *self.renseignes.entry(nom.to_string()).or_insert(0.0) += if present { 1.0 } else { 0.0 };
        if let Some(v) = e.field_num(nom) {
            let entree = self.sommes.entry(nom.to_string()).or_insert((0.0, 0.0));
            entree.0 += v;
            entree.1 += 1.0;
            let extr = self.extremes.entry(nom.to_string()).or_insert((None, None));
            extr.0 = Some(extr.0.map_or(v, |m| m.min(v)));
            extr.1 = Some(extr.1.map_or(v, |m| m.max(v)));
        }
        for texte in textes_du_champ(e, nom) {
            self.distinctes
                .entry(nom.to_string())
                .or_default()
                .insert(texte);
        }
    }

    /// Valeur cumulee d'une agregation.
    fn valeur(&self, op: &AggOp, champ: Option<&str>) -> FieldValue {
        match op {
            AggOp::Count => FieldValue::Num(match champ {
                Some(f) => self.renseignes.get(f).copied().unwrap_or(0.0),
                None => self.count,
            }),
            AggOp::Sum => champ
                .and_then(|f| self.sommes.get(f))
                .map(|(somme, _)| FieldValue::Num(*somme))
                .unwrap_or(FieldValue::Null),
            AggOp::Avg => champ
                .and_then(|f| self.sommes.get(f))
                .map(|(somme, n)| {
                    if *n > 0.0 {
                        FieldValue::Num(somme / n)
                    } else {
                        FieldValue::Null
                    }
                })
                .unwrap_or(FieldValue::Null),
            AggOp::Min => champ
                .and_then(|f| self.extremes.get(f))
                .and_then(|(min, _)| *min)
                .map(FieldValue::Num)
                .unwrap_or(FieldValue::Null),
            AggOp::Max => champ
                .and_then(|f| self.extremes.get(f))
                .and_then(|(_, max)| *max)
                .map(FieldValue::Num)
                .unwrap_or(FieldValue::Null),
            AggOp::Distinct | AggOp::Dc => champ
                .and_then(|f| self.distinctes.get(f))
                .map(|d| FieldValue::Num(d.len() as f64))
                .unwrap_or(FieldValue::Null),
            AggOp::Values => champ
                .and_then(|f| self.distinctes.get(f))
                .map(|d| FieldValue::Multi(d.iter().cloned().map(FieldValue::Str).collect()))
                .unwrap_or(FieldValue::Null),
        }
    }
}

/// Prédicat de terme (search) évalué sur l'événement brut.
fn eval_term(e: &Event, t: &SearchTerm) -> bool {
    let field = match &t.field {
        Some(f) => f.clone(),
        None => {
            // Terme plein texte : la valeur doit apparaître dans l'événement.
            let tokens = crate::segment::tokenize(&e.raw);
            if crate::joker::contient_joker(&t.value) {
                // Un joker porte sur un mot de l'evenement.
                return tokens
                    .iter()
                    .any(|tok| crate::joker::suit_joker_sans_casse(tok, &t.value));
            }
            return tokens.iter().any(|tok| tok.eq_ignore_ascii_case(&t.value));
        }
    };
    let correspond = |candidat: &str| -> bool {
        if crate::joker::contient_joker(&t.value) {
            crate::joker::suit_joker(candidat, &t.value)
        } else {
            candidat == t.value
        }
    };
    // Un champ multi-valeur satisfait field=valeur si AU MOINS une de ses
    // valeurs correspond ; field!=valeur exige qu AUCUNE ne corresponde.
    let valeur = e.field(&field);
    match t.op {
        TermOp::Eq | TermOp::Keyword => match valeur {
            Some(v) => v
                .as_list()
                .iter()
                .any(|element| correspond(&element.to_text())),
            None => false,
        },
        TermOp::Ne => match valeur {
            Some(v) => !v
                .as_list()
                .iter()
                .any(|element| correspond(&element.to_text())),
            None => true,
        },
        TermOp::Gt | TermOp::Ge | TermOp::Lt | TermOp::Le => {
            let (Some(l), Some(r)) = (e.field_num(&field), t.value.parse::<f64>().ok()) else {
                return false;
            };
            match t.op {
                TermOp::Gt => l > r,
                TermOp::Ge => l >= r,
                TermOp::Lt => l < r,
                TermOp::Le => l <= r,
                _ => false,
            }
        }
    }
}

/// Retrouve une table de correspondance.
///
/// Le suffixe « .csv » est tolere : comme chez Splunk, la table peut etre
/// designee par le nom de son fichier.
fn table_de_correspondance(context: &SplContext, nom: &str) -> Option<KvTable> {
    if let Some(table) = context.table(nom) {
        return Some(table);
    }
    let sans_extension = nom.strip_suffix(".csv")?;
    context.table(sans_extension)
}

/// Ne garde que les événements qui satisfont les termes.
///
/// Les termes d'un même groupe sont cumulés (ET) ; un groupe suffit (OU).
fn filtre_termes(events: Vec<Event>, termes: &[SearchTerm]) -> Vec<Event> {
    if termes.is_empty() {
        return events;
    }
    let mut groupes: BTreeMap<usize, Vec<&SearchTerm>> = BTreeMap::new();
    for terme in termes {
        groupes.entry(terme.group).or_default().push(terme);
    }
    events
        .into_iter()
        .filter(|e| {
            groupes
                .values()
                .any(|groupe| groupe.iter().all(|t| eval_term(e, t)))
        })
        .collect()
}

/// Applique un `search` de milieu de pipeline.
///
/// Meme semantique de filtres que la tete de pipeline, mais la selection
/// d'index est sans objet : les evenements produits sont deja rattaches a
/// un index. Les bornes temporelles ne sont pas des champs, elles
/// restreignent donc la fenetre de temps du flux courant.
fn search_interne(events: Vec<Event>, termes: &[SearchTerm]) -> Vec<Event> {
    if termes.is_empty() {
        return events;
    }
    let mut bornes: Vec<(String, i64)> = Vec::new();
    let mut autres: Vec<SearchTerm> = Vec::new();
    for t in termes {
        match t.field.as_deref() {
            Some("earliest") | Some("latest") => {
                if let Some(v) = crate::time::parse_borne(&t.value) {
                    bornes.push((t.field.clone().unwrap_or_default(), v));
                }
            }
            _ => autres.push(t.clone()),
        }
    }
    let mut events = filtre_termes(events, &autres);
    for (champ, valeur) in bornes {
        events.retain(|e| {
            if champ == "earliest" {
                e.time >= valeur
            } else {
                e.time <= valeur
            }
        });
    }
    events
}

/// Évalue une expression sur un événement.
pub fn eval_expr(e: &Event, expr: &Expr) -> Option<FieldValue> {
    match expr {
        Expr::Str(s) => Some(FieldValue::Str(s.clone())),
        Expr::Num(n) => Some(FieldValue::Num(*n)),
        Expr::Bool(b) => Some(FieldValue::Bool(*b)),
        Expr::Null => Some(FieldValue::Null),
        Expr::Field(name) => e.field(name),
        Expr::Neg(inner) => eval_expr(e, inner)
            .and_then(|v| v.as_f64())
            .map(|n| FieldValue::Num(-n)),
        Expr::Not(inner) => Some(FieldValue::Bool(!truthy(&eval_expr(e, inner)))),
        Expr::Bin(op, l, r) => eval_bin(e, *op, l, r),
        Expr::Call(name, args) => eval_call(e, name, args),
    }
}

fn eval_bin(e: &Event, op: BinOp, l: &Expr, r: &Expr) -> Option<FieldValue> {
    match op {
        BinOp::And => {
            let lv = truthy(&eval_expr(e, l));
            let rv = if lv { truthy(&eval_expr(e, r)) } else { false };
            Some(FieldValue::Bool(lv && rv))
        }
        BinOp::Or => {
            let lv = truthy(&eval_expr(e, l));
            let rv = if lv { true } else { truthy(&eval_expr(e, r)) };
            Some(FieldValue::Bool(lv || rv))
        }
        BinOp::Xor => {
            let lv = truthy(&eval_expr(e, l));
            let rv = truthy(&eval_expr(e, r));
            Some(FieldValue::Bool(lv ^ rv))
        }
        _ => {
            let lv = eval_expr(e, l)?;
            let rv = eval_expr(e, r)?;
            match op {
                BinOp::Eq => Some(FieldValue::Bool(values_equal(&lv, &rv))),
                BinOp::Ne => Some(FieldValue::Bool(!values_equal(&lv, &rv))),
                BinOp::Gt | BinOp::Ge | BinOp::Lt | BinOp::Le => {
                    let ord = compare_values(Some(&lv), Some(&rv));
                    let res = match op {
                        BinOp::Gt => ord == Ordering::Greater,
                        BinOp::Ge => ord != Ordering::Less,
                        BinOp::Lt => ord == Ordering::Less,
                        _ => ord != Ordering::Greater,
                    };
                    Some(FieldValue::Bool(res))
                }
                BinOp::Add => {
                    if let (Some(a), Some(b)) = (lv.as_f64(), rv.as_f64()) {
                        Some(FieldValue::Num(a + b))
                    } else {
                        Some(FieldValue::Str(format!("{}{}", lv.to_text(), rv.to_text())))
                    }
                }
                BinOp::Sub => Some(FieldValue::Num(lv.as_f64()? - rv.as_f64()?)),
                BinOp::Mul => Some(FieldValue::Num(lv.as_f64()? * rv.as_f64()?)),
                BinOp::Div => {
                    let d = rv.as_f64()?;
                    if d == 0.0 {
                        Some(FieldValue::Null)
                    } else {
                        Some(FieldValue::Num(lv.as_f64()? / d))
                    }
                }
                BinOp::Mod => {
                    let d = rv.as_f64()?;
                    if d == 0.0 {
                        Some(FieldValue::Null)
                    } else {
                        Some(FieldValue::Num(lv.as_f64()? % d))
                    }
                }
                _ => None,
            }
        }
    }
}

fn values_equal(a: &FieldValue, b: &FieldValue) -> bool {
    if let (Some(x), Some(y)) = (a.as_f64(), b.as_f64()) {
        return (x - y).abs() < f64::EPSILON;
    }
    a.to_text() == b.to_text()
}

/// Interprétation booléenne d'une valeur (conventions Splunk).
pub fn truthy(v: &Option<FieldValue>) -> bool {
    match v {
        None | Some(FieldValue::Null) => false,
        Some(FieldValue::Bool(b)) => *b,
        Some(FieldValue::Num(n)) => *n != 0.0,
        Some(FieldValue::Str(s)) => !s.is_empty() && s != "false" && s != "0",
        // Une liste est vraie des qu'une de ses valeurs l'est.
        Some(FieldValue::Multi(valeurs)) => valeurs.iter().any(|v| truthy(&Some(v.clone()))),
    }
}

/// Analyse une duree « HH:MM:SS » ou « MM:SS » en secondes.
fn parse_duree_hms(texte: &str) -> Option<f64> {
    let parties: Vec<&str> = texte.trim().split(':').collect();
    let nombres: Vec<f64> = parties
        .iter()
        .map(|p| p.trim().parse::<f64>().ok())
        .collect::<Option<Vec<f64>>>()?;
    match nombres.as_slice() {
        [s] => Some(*s),
        [m, s] => Some(m * 60.0 + s),
        [h, m, s] => Some(h * 3600.0 + m * 60.0 + s),
        _ => None,
    }
}

/// Convertit une valeur selon une fonction de la commande convert.
///
/// Les instants sont en millisecondes, comme _time dans Urbex.
fn convertir_valeur(fonction: &str, valeur: &FieldValue, format: &str) -> FieldValue {
    let texte = valeur.to_text();
    match fonction {
        "none" => valeur.clone(),
        "rmcomma" => FieldValue::Str(texte.replace(',', "")),
        "rmunit" => {
            // Nombre au debut de la valeur, texte final retire.
            let debut: String = texte
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-' || *c == '+')
                .collect();
            match debut.parse::<f64>() {
                Ok(n) => FieldValue::Num(n),
                Err(_) => FieldValue::Null,
            }
        }
        "num" => match texte.trim().parse::<f64>() {
            Ok(n) => FieldValue::Num(n),
            Err(_) => FieldValue::Null,
        },
        "auto" => match texte.trim().parse::<f64>() {
            Ok(n) => FieldValue::Num(n),
            // Non convertible : le champ reste tel quel.
            Err(_) => valeur.clone(),
        },
        "memk" => {
            let t = texte.trim().to_ascii_lowercase();
            let (nombre, unite) = match t.chars().last() {
                Some(c) if c == 'k' || c == 'm' || c == 'g' => (&t[..t.len() - 1], c),
                _ => (t.as_str(), 'k'),
            };
            match nombre.trim().parse::<f64>() {
                Ok(n) => {
                    let facteur = match unite {
                        'm' => 1024.0,
                        'g' => 1024.0 * 1024.0,
                        _ => 1.0,
                    };
                    FieldValue::Num(n * facteur)
                }
                Err(_) => FieldValue::Null,
            }
        }
        "dur2sec" => {
            // « [D+]HH:MM:SS » : le jour s ecrit suivi d un signe plus.
            let t = texte.trim();
            let (jours, reste) = match t.find('+') {
                Some(i) => (
                    t[..i].trim().parse::<f64>().unwrap_or(0.0),
                    t[i + 1..].trim(),
                ),
                None => (0.0, t),
            };
            match parse_duree_hms(reste) {
                Some(secondes) => FieldValue::Num(jours * 86400.0 + secondes),
                None => FieldValue::Null,
            }
        }
        "mstime" => {
            // « [MM:]SS.SSS » en secondes.
            match parse_duree_hms(&texte) {
                Some(secondes) => FieldValue::Num(secondes),
                None => FieldValue::Null,
            }
        }
        "ctime" => match valeur.as_f64() {
            Some(ms) => chrono::DateTime::from_timestamp_millis(ms as i64)
                .map(|d| FieldValue::Str(d.format(format).to_string()))
                .unwrap_or(FieldValue::Null),
            None => FieldValue::Null,
        },
        "mktime" => {
            let millis = chrono::NaiveDateTime::parse_from_str(&texte, format)
                .ok()
                .map(|dt| dt.and_utc().timestamp_millis())
                .or_else(|| {
                    chrono::NaiveDate::parse_from_str(&texte, format)
                        .ok()
                        .and_then(|d| d.and_hms_opt(0, 0, 0))
                        .map(|dt| dt.and_utc().timestamp_millis())
                });
            match millis {
                Some(ms) => FieldValue::Num(ms as f64),
                None => FieldValue::Null,
            }
        }
        _ => FieldValue::Null,
    }
}

fn eval_call(e: &Event, name: &str, args: &[Expr]) -> Option<FieldValue> {
    let a0 = args.first().and_then(|a| eval_expr(e, a));
    match name {
        "len" => Some(FieldValue::Num(
            a0.map(|v| v.to_text().chars().count() as f64)
                .unwrap_or(0.0),
        )),
        "lower" => Some(FieldValue::Str(
            a0.map(|v| v.to_text().to_lowercase()).unwrap_or_default(),
        )),
        "upper" => Some(FieldValue::Str(
            a0.map(|v| v.to_text().to_uppercase()).unwrap_or_default(),
        )),
        "trim" => Some(FieldValue::Str(
            a0.map(|v| v.to_text().trim().to_string())
                .unwrap_or_default(),
        )),
        "tostring" => Some(FieldValue::Str(a0.map(|v| v.to_text()).unwrap_or_default())),
        "tonumber" => Some(match a0.as_ref().and_then(|v| v.as_f64()) {
            Some(n) => FieldValue::Num(n),
            None => FieldValue::Null,
        }),
        "abs" => Some(FieldValue::Num(
            a0.as_ref()
                .and_then(|v| v.as_f64())
                .map(f64::abs)
                .unwrap_or(0.0),
        )),
        "round" => {
            let digits = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let factor = 10f64.powi(digits as i32);
            Some(FieldValue::Num(
                (a0.as_ref().and_then(|v| v.as_f64()).unwrap_or(0.0) * factor).round() / factor,
            ))
        }
        "coalesce" => args
            .iter()
            .filter_map(|a| eval_expr(e, a))
            .find(|v| !matches!(v, FieldValue::Null))
            .or(Some(FieldValue::Null)),
        "if" => {
            let cond = args.first().and_then(|a| eval_expr(e, a));
            let then = args.get(1).and_then(|a| eval_expr(e, a));
            let els = args.get(2).and_then(|a| eval_expr(e, a));
            if truthy(&cond) {
                then
            } else {
                els
            }
        }
        "isnull" => Some(FieldValue::Bool(matches!(
            a0,
            None | Some(FieldValue::Null)
        ))),
        "isnotnull" => Some(FieldValue::Bool(!matches!(
            a0,
            None | Some(FieldValue::Null)
        ))),
        "contains" => {
            let hay = a0.map(|v| v.to_text()).unwrap_or_default();
            let needle = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            Some(FieldValue::Bool(hay.contains(&needle)))
        }
        "startswith" => {
            let hay = a0.map(|v| v.to_text()).unwrap_or_default();
            let needle = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            Some(FieldValue::Bool(hay.starts_with(&needle)))
        }
        "endswith" => {
            let hay = a0.map(|v| v.to_text()).unwrap_or_default();
            let needle = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            Some(FieldValue::Bool(hay.ends_with(&needle)))
        }
        "match" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let pat = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let ok = regex::Regex::new(&pat)
                .map(|re| re.is_match(&text))
                .unwrap_or(false);
            Some(FieldValue::Bool(ok))
        }
        "replace" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let from = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let to = args
                .get(2)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            Some(FieldValue::Str(text.replace(&from, &to)))
        }
        "split" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let delim = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let parts: Vec<FieldValue> = text
                .split(delim.as_str())
                .map(|s| FieldValue::Str(s.to_string()))
                .collect();
            Some(FieldValue::Multi(parts))
        }
        "mvappend" => {
            // Concatene les valeurs de ses arguments en un champ multi-valeur.
            let mut valeurs = Vec::new();
            for a in args {
                match eval_expr(e, a) {
                    Some(FieldValue::Multi(liste)) => valeurs.extend(liste),
                    Some(v) if !matches!(v, FieldValue::Null) => valeurs.push(v),
                    _ => {}
                }
            }
            Some(FieldValue::Multi(valeurs))
        }
        "mvcount" => {
            let n = match a0 {
                None | Some(FieldValue::Null) => 0,
                Some(FieldValue::Multi(liste)) => liste.len(),
                Some(_) => 1,
            };
            Some(FieldValue::Num(n as f64))
        }
        "mvindex" => {
            // mvindex(champ, debut[, fin]) : un indice renvoie la valeur,
            // une plage renvoie une sous-liste. Les indices negatifs
            // comptent depuis la fin.
            let liste = a0.map(|v| v.as_list()).unwrap_or_default();
            let n = liste.len() as i64;
            let normaliser = |i: i64| -> Option<usize> {
                let idx = if i < 0 { n + i } else { i };
                if (0..n).contains(&idx) {
                    Some(idx as usize)
                } else {
                    None
                }
            };
            let lire_indice = |a: &Expr| -> i64 {
                eval_expr(e, a).and_then(|v| v.as_f64()).unwrap_or(0.0) as i64
            };
            let debut = args.get(1).map(lire_indice).unwrap_or(0);
            match args.get(2) {
                None => Some(
                    normaliser(debut)
                        .map(|i| liste[i].clone())
                        .unwrap_or(FieldValue::Null),
                ),
                Some(a_fin) => {
                    let fin = lire_indice(a_fin);
                    match (normaliser(debut), normaliser(fin)) {
                        (Some(s), Some(f)) if s <= f => {
                            Some(FieldValue::Multi(liste[s..=f].to_vec()))
                        }
                        _ => Some(FieldValue::Multi(Vec::new())),
                    }
                }
            }
        }
        "mvjoin" => {
            let sep = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let liste = a0.map(|v| v.as_list()).unwrap_or_default();
            Some(FieldValue::Str(
                liste
                    .iter()
                    .map(|v| v.to_text())
                    .collect::<Vec<_>>()
                    .join(&sep),
            ))
        }
        "mvdedup" => {
            let liste = a0.map(|v| v.as_list()).unwrap_or_default();
            let mut vus: Vec<String> = Vec::new();
            let mut out = Vec::new();
            for v in liste {
                let texte = v.to_text();
                if !vus.contains(&texte) {
                    vus.push(texte);
                    out.push(v);
                }
            }
            Some(FieldValue::Multi(out))
        }
        "mvfind" => {
            // Indice de la premiere valeur qui correspond au motif, ou null.
            let liste = a0.map(|v| v.as_list()).unwrap_or_default();
            let motif = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let trouve = regex::Regex::new(&motif)
                .ok()
                .and_then(|re| liste.iter().position(|v| re.is_match(&v.to_text())));
            Some(match trouve {
                Some(i) => FieldValue::Num(i as f64),
                None => FieldValue::Null,
            })
        }
        "substr" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let start = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as usize;
            let len = args
                .get(2)
                .and_then(|a| eval_expr(e, a))
                .and_then(|v| v.as_f64());
            let chars: Vec<char> = text.chars().collect();
            let s = start.min(chars.len());
            let e = match len {
                Some(l) => (s + l as usize).min(chars.len()),
                None => chars.len(),
            };
            Some(FieldValue::Str(chars[s..e].iter().collect()))
        }
        "now" => Some(FieldValue::Num(crate::time::now_millis() as f64)),
        "true" => Some(FieldValue::Bool(true)),
        "false" => Some(FieldValue::Bool(false)),
        "floor" => Some(FieldValue::Num(
            a0.as_ref()
                .and_then(|v| v.as_f64())
                .map(|n| n.floor())
                .unwrap_or(0.0),
        )),
        "ceil" | "ceiling" => Some(FieldValue::Num(
            a0.as_ref()
                .and_then(|v| v.as_f64())
                .map(|n| n.ceil())
                .unwrap_or(0.0),
        )),
        "sqrt" => Some(FieldValue::Num(
            a0.as_ref()
                .and_then(|v| v.as_f64())
                .map(|n| n.sqrt())
                .unwrap_or(0.0),
        )),
        "exp" => Some(FieldValue::Num(
            a0.as_ref()
                .and_then(|v| v.as_f64())
                .map(f64::exp)
                .unwrap_or(0.0),
        )),
        "ln" | "log" => Some(FieldValue::Num(
            a0.as_ref()
                .and_then(|v| v.as_f64())
                .map(|n| n.ln())
                .unwrap_or(0.0),
        )),
        "log10" => Some(FieldValue::Num(
            a0.as_ref()
                .and_then(|v| v.as_f64())
                .map(|n| n.log10())
                .unwrap_or(0.0),
        )),
        "pow" | "power" => {
            let base = a0.as_ref().and_then(|v| v.as_f64()).unwrap_or(0.0);
            let exposant = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            Some(FieldValue::Num(base.powf(exposant)))
        }
        "like" => {
            // Comme chez Splunk : la chaine d'abord, le motif ensuite.
            // « % » vaut une suite de caracteres, « _ » un caractere.
            let texte = a0.map(|v| v.to_text()).unwrap_or_default();
            let motif = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            Some(FieldValue::Bool(motif_semble(&texte, &motif)))
        }
        "case" => {
            // case(cond1, val1, cond2, val2, …[, defaut])
            let paires = args.len() / 2;
            for i in 0..paires {
                let cond = eval_expr(e, &args[2 * i]);
                if truthy(&cond) {
                    return eval_expr(e, &args[2 * i + 1]);
                }
            }
            if args.len() % 2 == 1 {
                args.last().and_then(|a| eval_expr(e, a))
            } else {
                Some(FieldValue::Null)
            }
        }
        "isnum" => Some(FieldValue::Bool(
            a0.as_ref().and_then(|v| v.as_f64()).is_some(),
        )),
        "isint" => Some(FieldValue::Bool(
            match a0.as_ref().and_then(|v| v.as_f64()) {
                Some(n) => n.fract() == 0.0,
                None => false,
            },
        )),
        "isstr" => Some(FieldValue::Bool(matches!(a0, Some(FieldValue::Str(_))))),
        "strftime" => {
            let instant = a0.as_ref().and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
            let format = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            match chrono::DateTime::from_timestamp_millis(instant) {
                Some(date) => Some(FieldValue::Str(date.format(&format).to_string())),
                None => Some(FieldValue::Null),
            }
        }
        "nullif" => {
            // Comme chez Splunk : la valeur si les deux operandes
            // different, la valeur nulle sinon.
            let a1 = args.get(1).and_then(|a| eval_expr(e, a));
            Some(match (a0, a1) {
                (Some(x), Some(y)) if x == y => FieldValue::Null,
                (Some(x), _) => x,
                (None, _) => FieldValue::Null,
            })
        }
        "exact" => {
            // La valeur telle quelle, sans conversion de type.
            a0
        }
        "tointeger" => Some(match a0.as_ref().and_then(|v| v.as_f64()) {
            Some(n) => FieldValue::Num(n.trunc()),
            None => FieldValue::Null,
        }),
        "pi" => Some(FieldValue::Num(std::f64::consts::PI)),
        "strptime" => {
            // « strptime(<format>, <texte>) » : l'instant en millisecondes.
            let format = args
                .first()
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let texte = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let millis = chrono::NaiveDateTime::parse_from_str(&texte, &format)
                .ok()
                .map(|dt| dt.and_utc().timestamp_millis())
                .or_else(|| {
                    // Un format sans heure : le jour commence a minuit.
                    chrono::NaiveDate::parse_from_str(&texte, &format)
                        .ok()
                        .and_then(|d| d.and_hms_opt(0, 0, 0))
                        .map(|dt| dt.and_utc().timestamp_millis())
                });
            Some(match millis {
                Some(v) => FieldValue::Num(v as f64),
                None => FieldValue::Null,
            })
        }
        "relative_time" => {
            // « relative_time(<instant>, <decalage>) » : l'instant decale.
            let base = match a0.as_ref().and_then(|v| v.as_f64()) {
                Some(n) => n as i64,
                None => crate::time::now_millis(),
            };
            let decalage = args
                .get(1)
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            Some(match crate::time::parse_borne_temporelle(&decalage, base) {
                Some(v) => FieldValue::Num(v as f64),
                None => FieldValue::Null,
            })
        }
        "sha256" => {
            use sha2::{Digest, Sha256};
            let texte = a0.map(|v| v.to_text()).unwrap_or_default();
            let empreinte = Sha256::digest(texte.as_bytes());
            Some(FieldValue::Str(
                empreinte.iter().map(|b| format!("{b:02x}")).collect(),
            ))
        }
        "printf" => {
            let format = args
                .first()
                .and_then(|a| eval_expr(e, a))
                .map(|v| v.to_text())
                .unwrap_or_default();
            let mut valeurs = args.iter().skip(1).map(|a| eval_expr(e, a));
            let mut sortie = String::new();
            let mut caracteres = format.chars().peekable();
            while let Some(c) = caracteres.next() {
                if c != '%' {
                    sortie.push(c);
                    continue;
                }
                match caracteres.next() {
                    Some('%') => sortie.push('%'),
                    Some('s') => {
                        let v = valeurs
                            .next()
                            .flatten()
                            .map(|v| v.to_text())
                            .unwrap_or_default();
                        sortie.push_str(&v);
                    }
                    Some('d') => {
                        let v = valeurs
                            .next()
                            .flatten()
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0);
                        sortie.push_str(&(v as i64).to_string());
                    }
                    Some('f') => {
                        let v = valeurs
                            .next()
                            .flatten()
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0);
                        sortie.push_str(&format!("{v}"));
                    }
                    Some(autre) => {
                        sortie.push('%');
                        sortie.push(autre);
                    }
                    None => sortie.push('%'),
                }
            }
            Some(FieldValue::Str(sortie))
        }
        _ => None,
    }
}

/// Extrait la partie chemin d'une URL ou d'un chemin.
///
/// Le schema et l autorite sont retires, ainsi que la chaine de requete et
/// l ancre.
fn chemin_de_url(url: &str) -> &str {
    let sans_schema = match url.find("://") {
        Some(i) => match url[i + 3..].find('/') {
            Some(j) => &url[i + 3 + j..],
            None => "/",
        },
        None => url,
    };
    sans_schema.split(['?', '#']).next().unwrap_or(sans_schema)
}

/// Compare une chaine a un motif ou « % » vaut une suite de caracteres et
/// « _ » un caractere quelconque (semantique de `like` chez Splunk).
fn motif_semble(texte: &str, motif: &str) -> bool {
    let t: Vec<char> = texte.chars().collect();
    let m: Vec<char> = motif.chars().collect();
    fn compare(t: &[char], m: &[char], ti: usize, mi: usize) -> bool {
        if mi == m.len() {
            return ti == t.len();
        }
        match m[mi] {
            '%' => {
                for k in ti..=t.len() {
                    if compare(t, m, k, mi + 1) {
                        return true;
                    }
                }
                false
            }
            '_' => ti < t.len() && compare(t, m, ti + 1, mi + 1),
            c => ti < t.len() && t[ti] == c && compare(t, m, ti + 1, mi + 1),
        }
    }
    compare(&t, &m, 0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct EmptyBackend;

    impl Backend for EmptyBackend {
        fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
            Ok(Vec::new())
        }
    }

    /// Backend de test qui renvoie un seul evenement.
    struct UnEvenement;

    impl Backend for UnEvenement {
        fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
            Ok(vec![ev("hello world", "h1", &[])])
        }
    }

    fn ev(raw: &str, host: &str, extra: &[(&str, &str)]) -> Event {
        let mut fields = BTreeMap::new();
        for (k, v) in extra {
            fields.insert(k.to_string(), FieldValue::Str(v.to_string()));
        }
        Event {
            time: 1_700_000_000_000,
            index: "main".into(),
            host: host.into(),
            source: "src".into(),
            sourcetype: "st".into(),
            raw: raw.into(),
            fields,
        }
    }

    #[test]
    fn les_nouvelles_fonctions_eval_repondent() {
        let e = ev("x", "h", &[("duree", "12.5"), ("uri", "/admin/list")]);

        // case : premiere condition vraie.
        let expr = Expr::Call(
            "case".into(),
            vec![
                Expr::Bin(
                    BinOp::Gt,
                    Box::new(Expr::Field("duree".into())),
                    Box::new(Expr::Num(10.0)),
                ),
                Expr::Str("long".into()),
                Expr::Str("court".into()),
            ],
        );
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Str("long".into())));

        // like : « % » vaut une suite de caracteres.
        let expr = Expr::Call(
            "like".into(),
            vec![Expr::Field("uri".into()), Expr::Str("/admin/%".into())],
        );
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Bool(true)));

        // Arrondi au plus proche entier inferieur.
        let expr = Expr::Call("floor".into(), vec![Expr::Field("duree".into())]);
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Num(12.0)));

        // Empreinte sha256.
        let expr = Expr::Call("sha256".into(), vec![Expr::Str("abc".into())]);
        assert_eq!(
            eval_expr(&e, &expr).map(|v| v.to_text()),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string())
        );

        // printf.
        let expr = Expr::Call(
            "printf".into(),
            vec![
                Expr::Str("%s-%d".into()),
                Expr::Str("a".into()),
                Expr::Num(3.0),
            ],
        );
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Str("a-3".into())));
    }

    #[test]
    fn eval_enchaine_ses_affectations() {
        let pipeline = crate::spl::parse("search x | eval a=1, b=a+1").unwrap();
        let out = execute(&UnEvenement, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_num("a"), Some(1.0));
        assert_eq!(out[0].field_num("b"), Some(2.0));
    }

    #[test]
    fn eval_fonctions_multi_valeurs() {
        let pipeline = crate::spl::parse(
            "search x | eval mv=split(\"a,b,a\", \",\"), n=mvcount(mv), second=mvindex(mv, 1), dernier=mvindex(mv, -1), plage=mvindex(mv, 0, 1), j=mvjoin(mv, \"-\"), d=mvdedup(mv), app=mvappend(mv, \"z\"), idx=mvfind(mv, \"^b\")",
        )
        .unwrap();
        let out = execute(&UnEvenement, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 1);
        let e = &out[0];
        assert_eq!(
            e.field("mv"),
            Some(FieldValue::Multi(vec![
                FieldValue::Str("a".into()),
                FieldValue::Str("b".into()),
                FieldValue::Str("a".into()),
            ]))
        );
        assert_eq!(e.field_num("n"), Some(3.0));
        assert_eq!(e.field_text("second").as_deref(), Some("b"));
        assert_eq!(e.field_text("dernier").as_deref(), Some("a"));
        assert_eq!(e.field("plage").map(|v| v.as_list().len()), Some(2));
        assert_eq!(e.field_text("j").as_deref(), Some("a-b-a"));
        assert_eq!(e.field("d").map(|v| v.as_list().len()), Some(2));
        assert_eq!(e.field("app").map(|v| v.as_list().len()), Some(4));
        assert_eq!(e.field_num("idx"), Some(1.0));
        // Le rendu texte d une liste separe par des lignes.
        assert_eq!(e.field_text("mv").as_deref(), Some("a\nb\na"));
    }

    #[test]
    fn convert_applique_les_fonctions() {
        let pipeline = crate::spl::parse(
            "search x | eval a=\"1,000.5\", d=\"1+02:03:04\", h=\"2g\", u=\"12ms\", s=\"abc\", t=1700000000000 | convert timeformat=\"%Y-%m-%dT%H:%M:%S\" rmcomma(a), dur2sec(d), memk(h), rmunit(u), num(s) AS n, ctime(t) AS date, mktime(date) AS retour",
        )
        .unwrap();
        let out = execute(&UnEvenement, &pipeline, 10).unwrap();
        let e = &out[0];
        assert_eq!(e.field_text("a").as_deref(), Some("1000.5"));
        assert_eq!(e.field_num("d"), Some(93784.0));
        assert_eq!(e.field_num("h"), Some(2_097_152.0));
        assert_eq!(e.field_num("u"), Some(12.0));
        assert_eq!(e.field("n"), Some(FieldValue::Null));
        assert_eq!(e.field_text("date").as_deref(), Some("2023-11-14T22:13:20"));
        assert_eq!(e.field_num("retour"), Some(1_700_000_000_000.0));
    }

    #[test]
    fn xyseries_et_crosstab_pivotent_les_resultats() {
        struct Pivot;
        impl Backend for Pivot {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("r1", "h", &[("x", "a"), ("y", "m"), ("v", "1")]),
                    ev("r2", "h", &[("x", "a"), ("y", "n"), ("v", "2")]),
                    ev("r3", "h", &[("x", "b"), ("y", "m"), ("v", "3")]),
                    ev("r4", "h", &[("x", "a"), ("y", "m"), ("v", "9")]),
                ])
            }
        }
        let pipeline = crate::spl::parse("search x | xyseries x y v").unwrap();
        let out = execute(&Pivot, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("x").as_deref(), Some("a"));
        assert_eq!(out[0].field_num("m"), Some(9.0));
        assert_eq!(out[0].field_num("n"), Some(2.0));
        assert_eq!(out[1].field_text("x").as_deref(), Some("b"));
        assert_eq!(out[1].field_num("m"), Some(3.0));
        // Cellule absente : 0.
        assert_eq!(out[1].field_num("n"), Some(0.0));

        // Plusieurs champs de donnees : les colonnes portent sep.
        let pipeline =
            crate::spl::parse("search x | eval w=v | xyseries x y v, w sep=\"-\"").unwrap();
        let out = execute(&Pivot, &pipeline, 10).unwrap();
        assert_eq!(out[0].field_num("m-v"), Some(9.0));
        assert_eq!(out[0].field_num("m-w"), Some(9.0));

        // crosstab compte les paires de valeurs.
        let pipeline = crate::spl::parse("search x | crosstab x y").unwrap();
        let out = execute(&Pivot, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("x").as_deref(), Some("a"));
        assert_eq!(out[0].field_num("m"), Some(2.0));
        assert_eq!(out[0].field_num("n"), Some(1.0));
        assert_eq!(out[1].field_text("x").as_deref(), Some("b"));
        assert_eq!(out[1].field_num("m"), Some(1.0));
        assert_eq!(out[1].field_num("n"), Some(0.0));
    }

    #[test]
    fn selfjoin_joint_les_resultats_sur_le_champ() {
        struct Trois;
        impl Backend for Trois {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("e1", "a", &[("v", "1")]),
                    ev("e2", "a", &[("v", "2")]),
                    ev("e3", "b", &[("v", "3")]),
                ])
            }
        }
        // Par defaut : overwrite=true, max=1, keepsingle=false.
        let pipeline = crate::spl::parse("search x | selfjoin host").unwrap();
        let out = execute(&Trois, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("v").as_deref(), Some("2"));
        assert_eq!(out[1].field_text("v").as_deref(), Some("1"));

        // overwrite=false : les valeurs du resultat principal sont gardees.
        let pipeline =
            crate::spl::parse("search x | selfjoin overwrite=false keepsingle=true host").unwrap();
        let out = execute(&Trois, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].field_text("v").as_deref(), Some("1"));
        assert_eq!(out[1].field_text("v").as_deref(), Some("2"));
        // Le resultat sans equivalent est conserve tel quel.
        assert_eq!(out[2].field_text("v").as_deref(), Some("3"));
    }

    #[test]
    fn format_condense_les_resultats_en_un_champ_search() {
        struct Deux;
        impl Backend for Deux {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("x", "h1", &[("status", "200")]),
                    ev("y", "h2", &[("status", "500")]),
                ])
            }
        }
        let pipeline = crate::spl::parse("search x | format").unwrap();
        let out = execute(&Deux, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].field_text("search").as_deref(),
            Some(r#"( ( status="200" ) OR ( status="500" ) )"#)
        );

        // Limite et format personnalise.
        let pipeline = crate::spl::parse(
            "search x | format maxresults=1 mvsep=\" OR \" \"<\" \"\" \" AND \" \"\" \" OU \" \">\"",
        )
        .unwrap();
        let out = execute(&Deux, &pipeline, 10).unwrap();
        assert_eq!(
            out[0].field_text("search").as_deref(),
            Some(r#"< status="200" >"#)
        );

        // Aucun resultat : le texte vide (ou emptystr) est renvoye.
        let pipeline =
            crate::spl::parse("search x | where 1=0 | format emptystr=\"vide\"").unwrap();
        let out = execute(&Deux, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_text("search").as_deref(), Some("vide"));
    }

    #[test]
    fn stats_values_produit_un_champ_multi_valeur() {
        let pipeline = crate::spl::parse(
            "search x | eval tags=split(\"a,b,a\", \",\") | stats values(tags) AS tags, dc(tags) AS n",
        )
        .unwrap();
        let out = execute(&UnEvenement, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].field("tags"),
            Some(FieldValue::Multi(vec![
                FieldValue::Str("a".into()),
                FieldValue::Str("b".into()),
            ]))
        );
        // Les elements d'un champ multi-valeur comptent separement dans dc.
        assert_eq!(out[0].field_num("n"), Some(2.0));
    }

    #[test]
    fn mvexpand_developpe_un_evenement_par_valeur() {
        let pipeline =
            crate::spl::parse("search x | eval tags=split(\"a,b,c\", \",\") | mvexpand tags")
                .unwrap();
        let out = execute(&UnEvenement, &pipeline, 10).unwrap();
        let valeurs: Vec<String> = out.iter().filter_map(|e| e.field_text("tags")).collect();
        assert_eq!(valeurs, vec!["a", "b", "c"]);
        // Les autres champs restent portes par chaque evenement.
        assert!(out.iter().all(|e| e.host == "h1"));

        // La limite borne le nombre de valeurs developpees.
        let pipeline = crate::spl::parse(
            "search x | eval tags=split(\"a,b,c\", \",\") | mvexpand limit=2 tags",
        )
        .unwrap();
        let out = execute(&UnEvenement, &pipeline, 10).unwrap();
        assert_eq!(out.len(), 2);

        // Un champ absent ou nul ecarte l evenement.
        let pipeline = crate::spl::parse("search x | mvexpand absent").unwrap();
        let out = execute(&UnEvenement, &pipeline, 10).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn un_terme_correspond_a_une_des_valeurs_du_champ() {
        let mut champs = BTreeMap::new();
        champs.insert(
            "tags".to_string(),
            FieldValue::Multi(vec![
                FieldValue::Str("a".into()),
                FieldValue::Str("b".into()),
            ]),
        );
        let mut e = ev("x", "h", &[]);
        e.fields = champs;
        let terme = |op: TermOp, valeur: &str| SearchTerm {
            field: Some("tags".into()),
            op,
            value: valeur.into(),
            group: 0,
        };
        assert!(eval_term(&e, &terme(TermOp::Eq, "b")));
        assert!(!eval_term(&e, &terme(TermOp::Eq, "z")));
        assert!(!eval_term(&e, &terme(TermOp::Ne, "b")));
        assert!(eval_term(&e, &terme(TermOp::Ne, "z")));
    }

    #[test]
    fn eval_compares_numbers() {
        let e = ev("x", "h", &[("status", "200")]);
        let expr = Expr::Bin(
            BinOp::Eq,
            Box::new(Expr::Field("status".into())),
            Box::new(Expr::Num(200.0)),
        );
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Bool(true)));
    }

    #[test]
    fn stats_groups_and_counts() {
        let events = vec![ev("a", "h1", &[]), ev("b", "h1", &[]), ev("c", "h2", &[])];
        let aggs = vec![("count".to_string(), AggOp::Count, None)];
        let groups = compute_stats(&events, &aggs, &["host".to_string()]).unwrap();
        assert_eq!(groups.len(), 2);
        let h1 = groups.iter().find(|g| g.host == "h1").unwrap();
        assert_eq!(h1.fields.get("count"), Some(&FieldValue::Num(2.0)));
        // Le champ regroupe est porte par la metadonnee, lisible sous son nom.
        assert_eq!(h1.field_text("host").as_deref(), Some("h1"));
    }

    #[test]
    fn bin_decoupe_un_champ_numerique() {
        let events = vec![ev("a", "h1", &[("taille", "250")])];
        let out = apply_command(
            &EmptyBackend,
            None,
            events,
            Command::Bin {
                field: "taille".into(),
                span: "100".into(),
            },
            100,
        )
        .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_num("taille"), Some(200.0));
    }

    #[test]
    fn bin_decoupe_le_temps_par_duree() {
        let mut e = ev("a", "h1", &[]);
        // 2024-01-01T00:07:00Z
        e.time = 1_704_067_620_000;
        let out = apply_command(
            &EmptyBackend,
            None,
            vec![e],
            Command::Bin {
                field: "_time".into(),
                span: "1h".into(),
            },
            100,
        )
        .unwrap();
        // Le seau contient l'instant : 2024-01-01T00:00:00Z.
        assert_eq!(out[0].time, 1_704_067_200_000);
    }

    #[test]
    fn bin_refuse_un_champ_non_numerique() {
        let events = vec![ev("a", "h1", &[("taille", "grand")])];
        let out = apply_command(
            &EmptyBackend,
            None,
            events,
            Command::Bin {
                field: "taille".into(),
                span: "100".into(),
            },
            100,
        );
        assert!(out.is_err());
    }

    #[test]
    fn streamstats_avec_fenetre_glissante() {
        let events = vec![
            ev("a", "h1", &[("duree", "10")]),
            ev("b", "h1", &[("duree", "20")]),
            ev("c", "h1", &[("duree", "30")]),
        ];
        let aggs = vec![("somme".to_string(), AggOp::Sum, Some("duree".to_string()))];
        let out = fenetre_glissante(&events, &aggs, &[], Fenetre::Evenements(2)).unwrap();
        // La fenetre contient l'evenement courant et le precedent.
        assert_eq!(out[0].field_num("somme"), Some(10.0));
        assert_eq!(out[1].field_num("somme"), Some(30.0));
        assert_eq!(out[2].field_num("somme"), Some(50.0));
    }

    #[test]
    fn streamstats_avec_fenetre_suit_le_temps() {
        // Les evenements arrivent du plus recent au plus ancien : la fenetre
        // doit suivre l'ordre chronologique, pas celui de l'index.
        let mut e1 = ev("a", "h1", &[("duree", "10")]);
        e1.time = 1_000;
        let mut e2 = ev("b", "h1", &[("duree", "20")]);
        e2.time = 2_000;
        let mut e3 = ev("c", "h1", &[("duree", "30")]);
        e3.time = 3_000;
        let aggs = vec![("somme".to_string(), AggOp::Sum, Some("duree".to_string()))];
        let out = fenetre_glissante(&[e3, e1, e2], &aggs, &[], Fenetre::Evenements(2)).unwrap();
        // L ordre de restitution est conserve.
        assert_eq!(out[0].time, 3_000);
        assert_eq!(out[1].time, 1_000);
        assert_eq!(out[2].time, 2_000);
        // La fenetre porte sur les deux derniers evenements dans le temps.
        assert_eq!(out[0].field_num("somme"), Some(50.0));
        assert_eq!(out[1].field_num("somme"), Some(10.0));
        assert_eq!(out[2].field_num("somme"), Some(30.0));
    }

    #[test]
    fn streamstats_avec_fenetre_temporelle() {
        let mut e1 = ev("a", "h1", &[("duree", "10")]);
        e1.time = 0;
        let mut e2 = ev("b", "h1", &[("duree", "20")]);
        e2.time = 3_600_000;
        let aggs = vec![("somme".to_string(), AggOp::Sum, Some("duree".to_string()))];
        let out = fenetre_glissante(&[e1, e2], &aggs, &[], Fenetre::Duree(3_600_000)).unwrap();
        assert_eq!(out[0].field_num("somme"), Some(10.0));
        // L evenement d'une heure plus tot est encore dans la fenetre.
        assert_eq!(out[1].field_num("somme"), Some(30.0));
    }

    #[test]
    fn timechart_decoupe_le_temps_en_seaux() {
        let depart = 1_704_067_200_000; // 2024-01-01T00:00:00Z
        let mut e1 = ev("a", "h1", &[]);
        e1.time = depart;
        let mut e2 = ev("b", "h1", &[]);
        e2.time = depart + 3_600_000;
        let mut e3 = ev("c", "h2", &[]);
        e3.time = depart + 7_200_000;
        let aggs = vec![("count".to_string(), AggOp::Count, None)];
        let lignes = compute_timechart(
            &[e1, e2, e3],
            &aggs,
            &["host".to_string()],
            TimeSpan { millis: 3_600_000 },
            None,
        )
        .unwrap();
        // Deux series sur trois seaux : toutes les combinaisons sont
        // produites, comme chez Splunk.
        assert_eq!(lignes.len(), 6);
        assert_eq!(lignes[0].time, depart);
        assert_eq!(lignes[0].host, "h1");
        assert_eq!(lignes[0].field_num("count"), Some(1.0));
        // h2 est absent du premier seau : la ligne vaut zero.
        assert_eq!(lignes[1].host, "h2");
        assert_eq!(lignes[1].field_num("count"), Some(0.0));
        // Le dernier seau ne contient que h2.
        assert_eq!(lignes[5].time, depart + 7_200_000);
        assert_eq!(lignes[5].host, "h2");
        assert_eq!(lignes[5].field_num("count"), Some(1.0));
    }

    #[test]
    fn timechart_limite_le_nombre_de_series() {
        let depart = 1_704_067_200_000;
        let mut e1 = ev("a", "h1", &[]);
        e1.time = depart;
        let mut e2 = ev("b", "h2", &[]);
        e2.time = depart;
        let aggs = vec![("count".to_string(), AggOp::Count, None)];
        let lignes = compute_timechart(
            &[e1, e2],
            &aggs,
            &["host".to_string()],
            TimeSpan { millis: 3_600_000 },
            Some(1),
        )
        .unwrap();
        // Un seau, une seule serie.
        assert_eq!(lignes.len(), 1);
        assert_eq!(lignes[0].host, "h1");
    }

    #[test]
    fn les_bornes_temporelles_de_la_recherche_sont_comprises() {
        // Un epoch en secondes : il ne doit pas etre lu en millisecondes.
        let termes = vec![SearchTerm {
            field: Some("earliest".into()),
            op: TermOp::Eq,
            value: "1466784665".into(),
            group: 0,
        }];
        let (req, _) = build_request(&termes, 10);
        assert_eq!(req.earliest, Some(1_466_784_665_000));
        // Une borne relative.
        let termes = vec![SearchTerm {
            field: Some("latest".into()),
            op: TermOp::Eq,
            value: "-1h".into(),
            group: 0,
        }];
        let (req, _) = build_request(&termes, 10);
        assert!(req.latest.is_some());
    }

    #[test]
    fn fields_moins_retire_le_champ() {
        let events = vec![ev("a", "h1", &[("status", "200"), ("uri", "/x")])];
        let out = apply_command(
            &EmptyBackend,
            None,
            events,
            Command::Fields {
                keep: Vec::new(),
                remove: vec!["status".to_string()],
            },
            100,
        )
        .unwrap();
        assert!(out[0].field("status").is_none());
        assert_eq!(out[0].field_text("uri").as_deref(), Some("/x"));
    }

    #[test]
    fn stats_avec_where_ne_compte_que_les_evenements_retenus() {
        let events = vec![
            ev("a", "h1", &[("status", "200")]),
            ev("b", "h1", &[("status", "500")]),
            ev("c", "h2", &[("status", "200")]),
        ];
        let termes = vec![SearchTerm {
            field: Some("status".into()),
            op: TermOp::Eq,
            value: "200".into(),
            group: 0,
        }];
        let aggs = vec![("count".to_string(), AggOp::Count, None)];
        let out = filtre_termes(events.clone(), &termes);
        assert_eq!(out.len(), 2);
        let groupes = compute_stats(&out, &aggs, &["host".to_string()]).unwrap();
        assert_eq!(groupes.len(), 2);
        // Sans clause, tous les evenements comptent.
        let tous = filtre_termes(events, &[]);
        assert_eq!(tous.len(), 3);
    }

    #[test]
    fn les_jokers_sont_verifies_sur_l_evenement() {
        let e = ev("web01", "web01", &[("uri", "/admin/list")]);
        // Un joker sur un champ extrait.
        let terme = SearchTerm {
            field: Some("uri".into()),
            op: TermOp::Eq,
            value: "/admin*".into(),
            group: 0,
        };
        assert!(eval_term(&e, &terme));
        let terme = SearchTerm {
            field: Some("uri".into()),
            op: TermOp::Eq,
            value: "/public*".into(),
            group: 0,
        };
        assert!(!eval_term(&e, &terme));
        // Un joker sur une metadonnee.
        let terme = SearchTerm {
            field: Some("host".into()),
            op: TermOp::Eq,
            value: "web0?".into(),
            group: 0,
        };
        assert!(eval_term(&e, &terme));
        // La negation d un joker.
        let terme = SearchTerm {
            field: Some("host".into()),
            op: TermOp::Ne,
            value: "web0?".into(),
            group: 0,
        };
        assert!(!eval_term(&e, &terme));
        // Un joker en texte plein.
        let terme = SearchTerm {
            field: None,
            op: TermOp::Keyword,
            value: "we*".into(),
            group: 0,
        };
        assert!(eval_term(&e, &terme));
    }

    #[test]
    fn where_filters_events() {
        let events = vec![
            ev("a", "h1", &[("status", "500")]),
            ev("b", "h2", &[("status", "200")]),
        ];
        let expr = Expr::Bin(
            BinOp::Eq,
            Box::new(Expr::Field("status".into())),
            Box::new(Expr::Num(200.0)),
        );
        let out = apply_command(&EmptyBackend, None, events, Command::Where(expr), 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "h2");
    }

    #[test]
    fn fillnull_comble_les_champs_absents() {
        let events = vec![ev("a", "h1", &[("status", "200")])];
        let out = apply_command(
            &EmptyBackend,
            None,
            events,
            Command::FillNull {
                value: Expr::Num(0.0),
                fields: vec!["status".to_string(), "code".to_string()],
            },
            100,
        )
        .unwrap();
        assert_eq!(out[0].field_text("status").as_deref(), Some("200"));
        assert_eq!(out[0].field_text("code").as_deref(), Some("0"));
    }

    #[test]
    fn les_groupes_ou_sont_distingues_dans_les_termes() {
        let p = crate::spl::parse("search alpha OR beta gamma").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms.len(), 3);
                assert_eq!(terms[0].group, 0);
                assert_eq!(terms[1].group, 1);
                // Le AND lie plus fort que le OR : gamma reste dans le
                // groupe de beta.
                assert_eq!(terms[2].group, 1);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn pipeline_runs_on_backend() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![ev("hello world", "h1", &[])])
            }
        }
        let p = crate::spl::parse("search hello | stats count").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].fields.get("count"), Some(&FieldValue::Num(1.0)));
    }

    /// Backend de test qui renvoie des evenements fixes et expose un contexte.
    struct AvecContexte {
        context: Arc<SplContext>,
        events: Vec<Event>,
    }

    impl Backend for AvecContexte {
        fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
            Ok(self.events.clone())
        }

        fn context(&self) -> Option<Arc<SplContext>> {
            Some(self.context.clone())
        }
    }

    /// Construit un contexte avec une table de correspondance.
    fn contexte_avec_table() -> Arc<SplContext> {
        let mut table = KvTable::new("vendeurs");
        table.add_column("code");
        table.add_column("nom");
        table
            .add_row(vec!["1".to_string(), "Alice".to_string()])
            .unwrap();
        table
            .add_row(vec!["2".to_string(), "Bob".to_string()])
            .unwrap();
        let mut store = crate::kvstore::KvStore::new();
        store.put(table).unwrap();
        SplContext::new(
            crate::datamodel::DataModelRegistry::default(),
            crate::datamodel::TagStore::default(),
            store,
        )
    }

    #[test]
    fn lookup_enrichit_les_evenements() {
        let ctx = contexte_avec_table();
        let backend = AvecContexte {
            context: ctx.clone(),
            events: vec![ev("a", "h1", &[("code", "1")])],
        };
        let p = crate::spl::parse("search a | lookup vendeurs code AS nom").unwrap();
        let out = execute(&backend, &p, 100).unwrap();
        assert_eq!(out[0].field_text("nom").as_deref(), Some("Alice"));
    }

    #[test]
    fn lookup_accepte_le_suffixe_csv() {
        let ctx = contexte_avec_table();
        let backend = AvecContexte {
            context: ctx.clone(),
            events: vec![ev("a", "h1", &[("code", "1")])],
        };
        // Comme chez Splunk, la table peut etre designee par son fichier.
        let p = crate::spl::parse("search a | lookup vendeurs.csv code AS nom").unwrap();
        let out = execute(&backend, &p, 100).unwrap();
        assert_eq!(out[0].field_text("nom").as_deref(), Some("Alice"));
    }

    #[test]
    fn lookup_sur_table_inconnue_echoue() {
        let ctx = contexte_avec_table();
        let backend = AvecContexte {
            context: ctx.clone(),
            events: vec![ev("a", "h1", &[])],
        };
        let p = crate::spl::parse("search a | lookup absents code AS nom").unwrap();
        assert!(execute(&backend, &p, 100).is_err());
    }

    #[test]
    fn inputlookup_produit_un_evenement_par_ligne() {
        let ctx = contexte_avec_table();
        let backend = AvecContexte {
            context: ctx.clone(),
            events: Vec::new(),
        };
        let p = crate::spl::parse("search a | inputlookup vendeurs").unwrap();
        let out = execute(&backend, &p, 100).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("nom").as_deref(), Some("Alice"));
    }

    #[test]
    fn outputlookup_ecrit_une_table() {
        let ctx = contexte_avec_table();
        let backend = AvecContexte {
            context: ctx.clone(),
            events: vec![ev("a", "h1", &[("code", "1")])],
        };
        let p = crate::spl::parse("search a | outputlookup resultats code").unwrap();
        execute(&backend, &p, 100).unwrap();
        let table = ctx.table("resultats").unwrap();
        assert_eq!(table.len(), 1);
        assert_eq!(table.rows[0][0], "1");
    }

    #[test]
    fn tstats_decoupe_le_temps_en_seaux() {
        let events = vec![
            Event {
                time: 0,
                index: "main".into(),
                host: "h1".into(),
                source: "s".into(),
                sourcetype: "st".into(),
                raw: "a".into(),
                fields: BTreeMap::new(),
            },
            Event {
                time: 3_600_000,
                index: "main".into(),
                host: "h1".into(),
                source: "s".into(),
                sourcetype: "st".into(),
                raw: "b".into(),
                fields: BTreeMap::new(),
            },
        ];
        let aggs = vec![("count".to_string(), AggOp::Count, None)];
        let span = TimeSpan::parse("1h");
        let out = compute_tstats(&events, &aggs, &[], span);
        assert_eq!(out.len(), 2);
        assert!(out
            .iter()
            .all(|e| e.fields.get("count") == Some(&FieldValue::Num(1.0))));
    }

    #[test]
    fn datamodel_et_tags_ajoutent_leurs_champs() {
        let conf =
            crate::config::parse_conf("[Web]\nsearch = search a\n\n[Web.fields]\nuri = uri\n");
        let registry = crate::datamodel::DataModelRegistry::from_conf(&conf);
        let tags_conf = crate::config::parse_conf("[eventtype]\nweb = uri\n");
        let tag_store = crate::datamodel::TagStore::from_conf(&tags_conf);
        let ctx = SplContext::new(registry, tag_store, crate::kvstore::KvStore::new());
        let backend = AvecContexte {
            context: ctx,
            events: vec![ev("a", "h1", &[("uri", "/index.html")])],
        };
        let p = crate::spl::parse("search a | datamodel Web | tags").unwrap();
        let out = execute(&backend, &p, 100).unwrap();
        assert_eq!(out[0].field_text("datamodel").as_deref(), Some("Web"));
        assert_eq!(out[0].field_text("tags").as_deref(), Some("web"));
    }

    #[test]
    fn chart_produit_les_memes_lignes_que_stats() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("a", "h1", &[("status", "200"), ("duree", "10")]),
                    ev("b", "h2", &[("status", "200"), ("duree", "30")]),
                ])
            }
        }
        let p = crate::spl::parse("search x | chart status").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_text("status").as_deref(), Some("200"));
        assert_eq!(out[0].fields.get("count"), Some(&FieldValue::Num(2.0)));

        // Une fonction d agregation est acceptee.
        let p = crate::spl::parse("search x | chart avg(duree) by status").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].fields.get("avg"), Some(&FieldValue::Num(20.0)));

        // Un regroupement sans fonction d agregation est refuse.
        assert!(crate::spl::parse("search x | chart count").is_err());
    }

    #[test]
    fn rex_extrait_les_groupes_nommes() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![ev("alice@exemple.fr", "h1", &[])])
            }
        }
        let p =
            crate::spl::parse(r#"search x | rex _raw "(?<utilisateur>\w+)@(?<domaine>[\w.]+)""#)
                .unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out[0].field_text("utilisateur").as_deref(), Some("alice"));
        assert_eq!(out[0].field_text("domaine").as_deref(), Some("exemple.fr"));
    }

    #[test]
    fn les_agregations_acceptent_les_parentheses() {
        let events = vec![
            ev("a", "h1", &[("duree", "10")]),
            ev("b", "h1", &[("duree", "30")]),
        ];
        let aggs = vec![("total".to_string(), AggOp::Sum, Some("duree".to_string()))];
        let groupes = compute_stats(&events, &aggs, &[]).unwrap();
        assert_eq!(groupes[0].fields.get("total"), Some(&FieldValue::Num(40.0)));

        // `count(champ)` ne compte que les evenements dont le champ est
        // renseigne.
        let events = vec![ev("a", "h1", &[("duree", "10")]), ev("b", "h1", &[])];
        let aggs = vec![("count".to_string(), AggOp::Count, Some("duree".to_string()))];
        let groupes = compute_stats(&events, &aggs, &[]).unwrap();
        assert_eq!(groupes[0].fields.get("count"), Some(&FieldValue::Num(1.0)));
    }

    #[test]
    fn stats_conserve_la_metadonnee_regroupee() {
        let events = vec![ev("a", "h1", &[]), ev("b", "h2", &[])];
        let aggs = vec![("count".to_string(), AggOp::Count, None)];
        let groupes = compute_stats(&events, &aggs, &["host".to_string()]).unwrap();
        assert_eq!(groupes.len(), 2);
        assert_eq!(groupes[0].host, "h1");
        assert_eq!(groupes[0].field_text("host").as_deref(), Some("h1"));
    }

    #[test]
    fn parse_les_agregations_avec_parentheses() {
        let p = crate::spl::parse("search x | stats sum(bytes) AS total by status").unwrap();
        match &p.commands[1] {
            Command::Stats { aggs, by, .. } => {
                assert_eq!(aggs.len(), 1);
                assert_eq!(aggs[0].0, "total");
                assert_eq!(aggs[0].1, AggOp::Sum);
                assert_eq!(aggs[0].2.as_deref(), Some("bytes"));
                assert_eq!(by, &["status".to_string()]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn makeresults_genere_des_evenements() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(Vec::new())
            }
        }
        let p = crate::spl::parse("search x | makeresults count=3 statut=ok").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].field_text("statut").as_deref(), Some("ok"));
    }

    #[test]
    fn eventstats_reporte_les_statistiques_sur_chaque_evenement() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("a", "h1", &[("duree", "10")]),
                    ev("b", "h1", &[("duree", "30")]),
                ])
            }
        }
        let p = crate::spl::parse("search x | eventstats avg(duree)").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_num("avg"), Some(20.0));
        assert_eq!(out[1].field_num("avg"), Some(20.0));
    }

    #[test]
    fn streamstats_cumule_le_long_du_flux() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("a", "h1", &[("duree", "10"), ("uri", "/a")]),
                    ev("b", "h2", &[("duree", "30"), ("uri", "/b")]),
                    ev("c", "h2", &[("duree", "20"), ("uri", "/a")]),
                ])
            }
        }
        let p =
            crate::spl::parse("search x | streamstats count sum(duree) dc(uri) by host").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 3);
        // Premier evenement : son propre groupe.
        assert_eq!(out[0].field_num("count"), Some(1.0));
        assert_eq!(out[0].field_num("sum"), Some(10.0));
        assert_eq!(out[0].field_num("dc"), Some(1.0));
        // Troisieme evenement : deuxieme du groupe h2, deux uri distinctes.
        assert_eq!(out[2].field_num("count"), Some(2.0));
        assert_eq!(out[2].field_num("sum"), Some(50.0));
        assert_eq!(out[2].field_num("dc"), Some(2.0));
    }

    #[test]
    fn gentimes_produit_une_serie_de_temps() {
        // `gentimes` est une commande generatrice : elle remplace le flux
        // courant par la serie produite.
        let p = crate::spl::parse("search x | gentimes start=0 end=7200 span=1h").unwrap();
        let out = execute(&UnEvenement, &p, 100).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].time, 0);
        assert_eq!(out[1].time, 3_600_000);
        assert_eq!(out[2].time, 7_200_000);
    }

    #[test]
    fn gentimes_sans_borne_derive_du_flux() {
        // Sans `start` ni `end`, la fenetre va du premier au dernier
        // evenement du flux.
        let p = crate::spl::parse("search x | gentimes span=1h").unwrap();
        let out = execute(&UnEvenement, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].time, 1_699_999_200_000);
    }

    #[test]
    fn les_fonctions_de_nombre_et_de_date_repondent() {
        let e = ev("x", "h", &[("duree", "12.5")]);

        // nullif : la valeur si les operandes different, la valeur nulle
        // sinon.
        let expr = Expr::Call(
            "nullif".into(),
            vec![Expr::Str("a".into()), Expr::Str("b".into())],
        );
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Str("a".into())));
        let expr = Expr::Call(
            "nullif".into(),
            vec![Expr::Str("a".into()), Expr::Str("a".into())],
        );
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Null));

        // exact : la valeur telle quelle, sans conversion.
        let expr = Expr::Call("exact".into(), vec![Expr::Field("duree".into())]);
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Str("12.5".into())));

        // tointeger : la partie entiere.
        let expr = Expr::Call("tointeger".into(), vec![Expr::Field("duree".into())]);
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Num(12.0)));

        // pi.
        let expr = Expr::Call("pi".into(), vec![]);
        assert_eq!(
            eval_expr(&e, &expr),
            Some(FieldValue::Num(std::f64::consts::PI))
        );

        // strptime : l'instant en millisecondes.
        let expr = Expr::Call(
            "strptime".into(),
            vec![
                Expr::Str("%Y-%m-%d %H:%M:%S".into()),
                Expr::Str("2020-03-04 05:06:07".into()),
            ],
        );
        let attendu = chrono::DateTime::parse_from_rfc3339("2020-03-04T05:06:07Z")
            .unwrap()
            .timestamp_millis() as f64;
        assert_eq!(eval_expr(&e, &expr), Some(FieldValue::Num(attendu)));

        // relative_time : un instant decale d'une heure.
        let base = 1_700_000_000_000i64;
        let expr = Expr::Call(
            "relative_time".into(),
            vec![Expr::Num(base as f64), Expr::Str("-1h".into())],
        );
        assert_eq!(
            eval_expr(&e, &expr),
            Some(FieldValue::Num((base - 3_600_000) as f64))
        );
    }

    /// Backend de test qui honore les metadonnees poussees a l index.
    struct BackendHote;

    impl Backend for BackendHote {
        fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
            let mut evenements = vec![
                ev("a", "h1", &[("uri", "/a")]),
                ev("b", "h2", &[("uri", "/b")]),
                ev("c", "h1", &[("uri", "/c")]),
            ];
            for (champ, valeur, negation) in &req.field_filters {
                evenements.retain(|e| {
                    let v = e.field_text(champ).unwrap_or_default();
                    if *negation {
                        v != *valeur
                    } else {
                        v == *valeur
                    }
                });
            }
            Ok(evenements)
        }
    }

    #[test]
    fn map_rejoue_la_recherche_pour_chaque_valeur() {
        // La sous-recherche fournit les valeurs, la recherche de tete est
        // rejouee pour chacune d elles.
        let p =
            crate::spl::parse("search x | map host over [search y | stats count by host]").unwrap();
        let out = execute(&BackendHote, &p, 100).unwrap();
        // h1 puis h2 : trois evenements au total.
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].host, "h1");
        assert_eq!(out[1].host, "h1");
        assert_eq!(out[2].host, "h2");
    }

    #[test]
    fn map_exige_de_suivre_la_recherche() {
        let p = crate::spl::parse(
            "search x | stats count | map host over [search y | stats count by host]",
        )
        .unwrap();
        let err = execute(&BackendHote, &p, 100).unwrap_err();
        assert!(err.to_string().contains("map"), "erreur inattendue : {err}");
    }

    /// Backend de test qui filtre les evenements sur le premier terme recherche.
    struct FiltreBackend;

    impl Backend for FiltreBackend {
        fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
            let filtre = req
                .terms
                .first()
                .map(|(_, valeur)| valeur.clone())
                .unwrap_or_default();
            let evenements = vec![
                ev("a", "h1", &[("uri", "/a"), ("gauche", "1")]),
                ev("b", "h1", &[("uri", "/b"), ("droite", "1")]),
                ev("c", "h2", &[("uri", "/c")]),
            ];
            Ok(evenements
                .into_iter()
                .filter(|e| filtre.is_empty() || e.raw.contains(&filtre))
                .collect())
        }
    }

    #[test]
    fn append_ajoute_les_resultats_d_une_sous_recherche() {
        let p = crate::spl::parse("search a | append [search c]").unwrap();
        let out = execute(&FiltreBackend, &p, 100).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].raw, "a");
        assert_eq!(out[1].raw, "c");
    }

    #[test]
    fn union_ne_garde_que_les_champs_communs() {
        // `union` remplace le flux courant par l union de ses sous-recherches.
        let p = crate::spl::parse("search a | union [search b] [search c]").unwrap();
        let out = execute(&FiltreBackend, &p, 100).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("uri").as_deref(), Some("/b"));
        // Le champ « droite » n est pas dans le jeu « c » : il disparait.
        assert!(
            out[0].field("droite").is_none(),
            "un champ absent de l autre jeu doit disparaitre"
        );
    }

    #[test]
    fn multisearch_fusionne_plusieurs_recherches() {
        let p = crate::spl::parse("search a | multisearch [search b] [search c]").unwrap();
        let out = execute(&FiltreBackend, &p, 100).unwrap();
        // Comme `union`, `multisearch` remplace le flux courant.
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].raw, "b");
        assert_eq!(out[1].raw, "c");
    }

    #[test]
    fn search_de_milieu_filtre_le_flux_courant() {
        // Un `search` place apres le debut du pipeline filtre les
        // evenements deja produits, il ne relance pas une recherche.
        let p = crate::spl::parse("search a | search host=h1").unwrap();
        let out = execute(&FiltreBackend, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].raw, "a");

        // Le filtre porte sur le flux courant : « b » n y est pas.
        let p = crate::spl::parse("search a | search b").unwrap();
        let out = execute(&FiltreBackend, &p, 100).unwrap();
        assert!(
            out.is_empty(),
            "le flux courant ne contient pas le terme « b »"
        );

        // Une borne temporelle restreint la fenetre de temps du flux.
        let p = crate::spl::parse("search a | search earliest=0").unwrap();
        let out = execute(&FiltreBackend, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn join_fusionne_les_lignes_sur_le_champ_demande() {
        let p = crate::spl::parse("search a | join type=inner host [search b]").unwrap();
        let out = execute(&FiltreBackend, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        // Les champs de gauche l'emportent, ceux de droite sont ajoutes.
        assert_eq!(out[0].field_text("uri").as_deref(), Some("/a"));
        assert_eq!(out[0].field_text("droite").as_deref(), Some("1"));
    }

    #[test]
    fn spath_extrait_les_segments_du_chemin() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![ev(
                    "x",
                    "h1",
                    &[("uri", "https://exemple.fr/admin/list?a=1")],
                )])
            }
        }
        let p = crate::spl::parse("search x | spath uri").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out[0].field_text("uri1").as_deref(), Some("admin"));
        assert_eq!(out[0].field_text("uri2").as_deref(), Some("list"));
    }

    #[test]
    fn transaction_regroupe_les_evenements() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("a", "h1", &[("utilisateur", "alice")]),
                    ev("b", "h1", &[("utilisateur", "bob")]),
                    ev("c", "h1", &[("utilisateur", "alice")]),
                ])
            }
        }
        let p = crate::spl::parse("search x | transaction utilisateur=alice").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_num("eventcount"), Some(2.0));
        assert_eq!(out[0].field_text("utilisateur").as_deref(), Some("alice"));
    }

    #[test]
    fn une_sous_recherche_doit_commencer_par_search() {
        assert!(crate::spl::parse("search a | append [stats count]").is_err());
        assert!(crate::spl::parse("search a | append [search b").is_err());
    }

    #[test]
    fn tstats_memorise_le_resume() {
        use std::sync::atomic::AtomicUsize;

        struct Compteur {
            context: Arc<SplContext>,
            recherches: Arc<AtomicUsize>,
        }
        impl Backend for Compteur {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                self.recherches
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec![ev("a", "h1", &[("status", "200")])])
            }
            fn context(&self) -> Option<Arc<SplContext>> {
                Some(self.context.clone())
            }
        }

        let mut models = crate::datamodel::DataModelRegistry::default();
        models.insert(crate::datamodel::DataModel {
            name: "Web".to_string(),
            description: String::new(),
            search: "search status=200".to_string(),
            tags: Vec::new(),
            fields: Vec::new(),
        });
        let context = SplContext::new(
            models,
            crate::datamodel::TagStore::default(),
            crate::kvstore::KvStore::new(),
        );
        let recherches = Arc::new(AtomicUsize::new(0));
        let backend = Compteur {
            context: context.clone(),
            recherches: recherches.clone(),
        };
        let p = crate::spl::parse("search x | tstats count FROM datamodel=Web BY status span=1h")
            .unwrap();
        // La premiere execution lit l index : la recherche du data model
        // s ajoute a celle de tete de pipeline.
        execute(&backend, &p, 100).unwrap();
        assert_eq!(recherches.load(std::sync::atomic::Ordering::SeqCst), 2);
        // La seconde lit le resume : seule la tete de pipeline est relue.
        execute(&backend, &p, 100).unwrap();
        assert_eq!(recherches.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn top_classe_les_valeurs_frequentes() {
        struct Fake;
        impl Backend for Fake {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev("a", "h1", &[("status", "200")]),
                    ev("b", "h1", &[("status", "200")]),
                    ev("c", "h2", &[("status", "404")]),
                ])
            }
        }
        let p = crate::spl::parse("search x | top status").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("status").as_deref(), Some("200"));
        assert_eq!(out[0].fields.get("count"), Some(&FieldValue::Num(2.0)));
        assert_eq!(out[1].field_text("status").as_deref(), Some("404"));

        // `rare` classe a l inverse.
        let p = crate::spl::parse("search x | rare status limit=1").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_text("status").as_deref(), Some("404"));

        // Un second niveau de regroupement est possible.
        let p = crate::spl::parse("search x | top status by host limit=1").unwrap();
        let out = execute(&Fake, &p, 100).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_text("host").as_deref(), Some("h1"));
    }

    #[test]
    fn top_parse_ses_options() {
        let p = crate::spl::parse("search x | top status by host limit=5").unwrap();
        match &p.commands[1] {
            Command::Top {
                field,
                by,
                limit,
                rare,
            } => {
                assert_eq!(field, "status");
                assert_eq!(by.as_deref(), Some("host"));
                assert_eq!(*limit, 5);
                assert!(!rare);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // La limite peut preceder le champ.
        let p = crate::spl::parse("search x | top limit=3 status").unwrap();
        match &p.commands[1] {
            Command::Top { field, limit, .. } => {
                assert_eq!(field, "status");
                assert_eq!(*limit, 3);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Un champ est obligatoire.
        assert!(crate::spl::parse("search x | top").is_err());
    }

    #[test]
    fn parse_les_nouvelles_commandes() {
        let p = crate::spl::parse(
            "search a | lookup t c AS d | tstats count FROM datamodel=Web WHERE x=1 BY h span=1h",
        )
        .unwrap();
        assert_eq!(p.commands.len(), 3);
        match &p.commands[1] {
            Command::Lookup {
                table,
                field,
                output,
            } => {
                assert_eq!(table, "t");
                assert_eq!(field, "c");
                assert_eq!(output, "d");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        match &p.commands[2] {
            Command::TStats {
                from,
                by,
                span,
                where_terms,
                ..
            } => {
                assert_eq!(from.as_deref(), Some("Web"));
                assert_eq!(by, &["h".to_string()]);
                assert_eq!(span.as_deref(), Some("1h"));
                assert_eq!(where_terms.len(), 1);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn sql2_execute_les_clauses_sur_des_evenements() {
        struct Donnees;
        impl Backend for Donnees {
            fn search(&self, _req: &SearchRequest) -> Result<Vec<Event>> {
                Ok(vec![
                    ev(
                        "a",
                        "h1",
                        &[("status", "200"), ("uri", "/api/a"), ("taille", "10")],
                    ),
                    ev(
                        "b",
                        "h1",
                        &[("status", "404"), ("uri", "/admin/b"), ("taille", "20")],
                    ),
                    ev(
                        "c",
                        "h2",
                        &[("status", "200"), ("uri", "/api/c"), ("taille", "250")],
                    ),
                    ev(
                        "d",
                        "h2",
                        &[("status", "500"), ("uri", "/admin/d"), ("taille", "12")],
                    ),
                    ev(
                        "e",
                        "h2",
                        &[("status", "404"), ("uri", "/api/e"), ("taille", "300")],
                    ),
                ])
            }
        }
        let executer = |requete: &str| -> Vec<Event> {
            let pipeline = crate::spl::parse(requete).unwrap();
            execute(&Donnees, &pipeline, 100).unwrap()
        };

        // WHERE + GROUP BY + alias + ORDER BY.
        let out = executer(
            "SELECT host, count(*) AS n FROM main WHERE status = '404' OR status = '500' GROUP BY host ORDER BY n DESC",
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].host, "h2");
        assert_eq!(out[0].field_num("n"), Some(2.0));
        assert_eq!(out[1].host, "h1");
        assert_eq!(out[1].field_num("n"), Some(1.0));

        // Alias d'un champ de GROUP BY (y compris une metadonnee).
        let out = executer(
            "SELECT host AS machine, count(*) AS n FROM main GROUP BY host ORDER BY n DESC LIMIT 1",
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_text("machine").as_deref(), Some("h2"));
        assert_eq!(out[0].field_num("n"), Some(3.0));

        // LIKE et NOT LIKE.
        let out = executer("SELECT host FROM main WHERE uri LIKE '/admin/%' ORDER BY host");
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].host, "h1");
        assert_eq!(out[1].host, "h2");
        let out = executer("SELECT count(*) AS total FROM main WHERE uri NOT LIKE '/api/%'");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field_num("total"), Some(2.0));

        // XOR.
        let out = executer("SELECT count(*) AS n FROM main WHERE status = '200' XOR host = 'h1'");
        assert_eq!(out[0].field_num("n"), Some(2.0));

        // DISTINCT + LIMIT + OFFSET.
        let out = executer("SELECT DISTINCT host FROM main ORDER BY host LIMIT 1 OFFSET 1");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "h2");

        // Projection calculee avec alias.
        let out = executer(
            "SELECT uri, host AS machine FROM main WHERE uri LIKE '/api/%' ORDER BY uri LIMIT 2",
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("uri").as_deref(), Some("/api/a"));
        assert_eq!(out[0].field_text("machine").as_deref(), Some("h1"));
        assert_eq!(out[1].field_text("uri").as_deref(), Some("/api/c"));

        // SPAN dans GROUP BY.
        let out = executer(
            "SELECT taille, count(*) AS n FROM main GROUP BY SPAN(taille, 100) ORDER BY taille",
        );
        assert_eq!(out.len(), 3);
        let bins: Vec<(f64, f64)> = out
            .iter()
            .map(|e| (e.field_num("taille").unwrap(), e.field_num("n").unwrap()))
            .collect();
        assert_eq!(bins, vec![(0.0, 3.0), (200.0, 1.0), (300.0, 1.0)]);

        // IN / NOT IN et BETWEEN / NOT BETWEEN.
        let out = executer("SELECT count(*) AS n FROM main WHERE status IN ('404', '500')");
        assert_eq!(out[0].field_num("n"), Some(3.0));
        let out = executer("SELECT count(*) AS n FROM main WHERE status NOT IN ('404', '500')");
        assert_eq!(out[0].field_num("n"), Some(2.0));
        let out = executer("SELECT count(*) AS n FROM main WHERE taille BETWEEN 12 AND 250");
        assert_eq!(out[0].field_num("n"), Some(3.0));
        let out = executer("SELECT count(*) AS n FROM main WHERE taille NOT BETWEEN 12 AND 250");
        assert_eq!(out[0].field_num("n"), Some(2.0));

        // IS NULL / IS NOT NULL.
        let out = executer("SELECT count(*) AS n FROM main WHERE absent IS NULL");
        assert_eq!(out[0].field_num("n"), Some(5.0));
        let out = executer("SELECT count(*) AS n FROM main WHERE taille IS NOT NULL");
        assert_eq!(out[0].field_num("n"), Some(5.0));
        let out = executer("SELECT count(*) AS n FROM main WHERE absent IS NOT NULL");
        assert!(out.is_empty(), "aucun evenement ne porte le champ absent");

        // CASE WHEN et CASE simple.
        let out = executer(
            "SELECT host, status, CASE WHEN status = '200' THEN 'ok' WHEN status = '404' THEN 'absent' ELSE 'erreur' END AS categorie FROM main WHERE host = 'h1' ORDER BY status",
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_text("categorie").as_deref(), Some("ok"));
        assert_eq!(out[1].field_text("categorie").as_deref(), Some("absent"));
        let out = executer(
            "SELECT CASE status WHEN '200' THEN 'ok' ELSE 'autre' END AS c FROM main WHERE host = 'h1' | stats count by c",
        );
        assert_eq!(out.len(), 2);

        // HAVING sur alias, sur agregation hors SELECT, et ORDER BY numerique.
        let out = executer("SELECT host, count(*) AS n FROM main GROUP BY host HAVING n >= 3");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "h2");
        let out = executer("SELECT host FROM main GROUP BY host HAVING count(*) >= 3");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "h2");
        assert!(
            !out[0].fields.contains_key("_agg_0"),
            "la colonne cachee ne doit pas sortir"
        );
        let out =
            executer("SELECT host, count(*) AS n FROM main GROUP BY host ORDER BY 2 DESC LIMIT 1");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "h2");

        // Expression d'agregation dans SELECT.
        let out = executer(
            "SELECT host, sum(taille) / count(*) AS moyenne FROM main GROUP BY host ORDER BY host",
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_num("moyenne"), Some(15.0));
        let moyenne_h2 = out[1].field_num("moyenne").unwrap();
        assert!((moyenne_h2 - (562.0 / 3.0)).abs() < 1e-6);
        let out = executer(
            "SELECT host, max(taille) + 1 AS max_plus FROM main GROUP BY host ORDER BY host",
        );
        assert_eq!(out[0].field_num("max_plus"), Some(21.0));
        assert_eq!(out[1].field_num("max_plus"), Some(301.0));
    }
}

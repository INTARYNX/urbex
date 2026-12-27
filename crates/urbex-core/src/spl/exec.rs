#![allow(clippy::too_many_arguments)]
use super::ast::*;
use crate::event::{Event, FieldValue};
use anyhow::Result;
use regex::Regex;
use std::cmp::Ordering;
use std::collections::BTreeMap;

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
    pub limit: usize,
}

/// Interface du moteur de recherche : la couche d'exécution ne connaît que
/// cette abstraction, ce qui permet de brancher une implémentation locale
/// (Tantivy) ou distante.
pub trait Backend {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>>;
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
        other => {
            commands.insert(0, other);
            (SearchRequest { limit: default_limit, ..Default::default() }, Vec::new())
        }
    };

    // 2. Candidats : le moteur ne renvoie que ce que l'index sait indexer.
    let mut events = backend.search(&req)?;

    // 3. Filtrage fin sur l'événement brut (le « postfilter » de Splunk).
    for pred in &residual {
        events.retain(|e| eval_term(e, pred));
    }

    // 4. Commandes suivantes.
    for cmd in commands {
        events = apply_command(events, cmd)?;
    }
    Ok(events)
}

/// Transforme les termes de recherche en contraintes indexables + prédicats.
fn build_request(terms: &[SearchTerm], default_limit: usize) -> (SearchRequest, Vec<SearchTerm>) {
    let mut req = SearchRequest { limit: default_limit, ..Default::default() };
    let mut residual = Vec::new();
    for t in terms {
        match (&t.field, t.op) {
            (Some(f), TermOp::Eq) if f == "earliest" => {
                req.earliest = t.value.parse::<i64>().ok().or_else(|| {
                    crate::time::parse_timestamp(&t.value)
                });
            }
            (Some(f), TermOp::Eq) if f == "latest" => {
                req.latest = t.value.parse::<i64>().ok().or_else(|| {
                    crate::time::parse_timestamp(&t.value)
                });
            }
            // Le nom d'index selectionne les index a interroger : ce n'est
            // pas un champ indexe.
            (Some(f), TermOp::Eq) if f == "index" => {
                req.indexes.push(t.value.clone());
            }
            (Some(f), TermOp::Eq) if METADATA_FIELDS.contains(&f.as_str()) => {
                req.field_filters.push((f.clone(), t.value.clone(), false));
            }
            (Some(f), TermOp::Ne) if METADATA_FIELDS.contains(&f.as_str()) => {
                req.field_filters.push((f.clone(), t.value.clone(), true));
            }
            (None, TermOp::Keyword) => {
                req.terms.push((t.group, t.value.clone()));
            }
            _ => residual.push(t.clone()),
        }
    }
    (req, residual)
}

fn apply_command(events: Vec<Event>, cmd: Command) -> Result<Vec<Event>> {
    match cmd {
        Command::Search { .. } => Ok(events),
        Command::Where(expr) => Ok(events
            .into_iter()
            .filter(|e| truthy(&eval_expr(e, &expr)))
            .collect()),
        Command::Fields { keep } => Ok(events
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
            .collect()),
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
                let mut fields = e.fields.clone();
                for (name, expr) in &assignments {
                    let value = eval_expr(&e, expr).unwrap_or(FieldValue::Null);
                    fields.insert(name.clone(), value);
                }
                e.with_fields(fields)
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
        Command::Head(n) => {
            let mut events = events;
            events.truncate(n);
            Ok(events)
        }
        Command::Tail(n) => {
            let events = events;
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
        Command::Sort { fields: keys, limit } => {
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
        Command::Stats { aggs, by } => {
            let groups = compute_stats(&events, &aggs, &by)?;
            Ok(groups)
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
    }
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
        let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
        for (i, name) in by.iter().enumerate() {
            fields.insert(name.clone(), FieldValue::Str(key[i].clone()));
        }
        for (alias, op, arg) in aggs {
            let value = match op {
                AggOp::Count => FieldValue::Num(rows.len() as f64),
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
                    vals
                        .iter()
                        .cloned()
                        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))
                        .map(FieldValue::Num)
                        .unwrap_or(FieldValue::Null)
                }
                AggOp::Max => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let vals: Vec<f64> = rows.iter().filter_map(|r| r.field_num(f)).collect();
                    vals
                        .iter()
                        .cloned()
                        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))))
                        .map(FieldValue::Num)
                        .unwrap_or(FieldValue::Null)
                }
                AggOp::Values => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let mut vals: Vec<String> = rows.iter().filter_map(|r| r.field_text(f)).collect();
                    vals.sort();
                    vals.dedup();
                    FieldValue::Str(vals.join(","))
                }
                AggOp::Distinct | AggOp::Dc => {
                    let f = arg.as_deref().unwrap_or("_raw");
                    let mut vals: Vec<String> = rows.iter().filter_map(|r| r.field_text(f)).collect();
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
    Ok(out)
}

/// Prédicat de terme (search) évalué sur l'événement brut.
fn eval_term(e: &Event, t: &SearchTerm) -> bool {
    let field = match &t.field {
        Some(f) => f.clone(),
        None => {
            // Terme plein texte : la valeur doit apparaître dans l'événement.
            return crate::segment::tokenize(&e.raw)
                .iter()
                .any(|tok| tok.eq_ignore_ascii_case(&t.value));
        }
    };
    let left = e.field_text(&field);
    match t.op {
        TermOp::Eq | TermOp::Keyword => match left {
            Some(v) => v == t.value,
            None => false,
        },
        TermOp::Ne => match left {
            Some(v) => v != t.value,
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

/// Évalue une expression sur un événement.
pub fn eval_expr(e: &Event, expr: &Expr) -> Option<FieldValue> {
    match expr {
        Expr::Str(s) => Some(FieldValue::Str(s.clone())),
        Expr::Num(n) => Some(FieldValue::Num(*n)),
        Expr::Bool(b) => Some(FieldValue::Bool(*b)),
        Expr::Null => Some(FieldValue::Null),
        Expr::Field(name) => e.field(name),
        Expr::Neg(inner) => eval_expr(e, inner).and_then(|v| v.as_f64()).map(|n| FieldValue::Num(-n)),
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
    }
}

fn eval_call(e: &Event, name: &str, args: &[Expr]) -> Option<FieldValue> {
    let a0 = args.first().and_then(|a| eval_expr(e, a));
    match name {
        "len" => Some(FieldValue::Num(a0.map(|v| v.to_text().chars().count() as f64).unwrap_or(0.0))),
        "lower" => Some(FieldValue::Str(a0.map(|v| v.to_text().to_lowercase()).unwrap_or_default())),
        "upper" => Some(FieldValue::Str(a0.map(|v| v.to_text().to_uppercase()).unwrap_or_default())),
        "trim" => Some(FieldValue::Str(a0.map(|v| v.to_text().trim().to_string()).unwrap_or_default())),
        "tostring" => Some(FieldValue::Str(a0.map(|v| v.to_text()).unwrap_or_default())),
        "tonumber" => Some(match a0.as_ref().and_then(|v| v.as_f64()) {
            Some(n) => FieldValue::Num(n),
            None => FieldValue::Null,
        }),
        "abs" => Some(FieldValue::Num(a0.as_ref().and_then(|v| v.as_f64()).map(f64::abs).unwrap_or(0.0))),
        "round" => {
            let digits = args.get(1).and_then(|a| eval_expr(e, a)).and_then(|v| v.as_f64()).unwrap_or(0.0);
            let factor = 10f64.powi(digits as i32);
            Some(FieldValue::Num((a0.as_ref().and_then(|v| v.as_f64()).unwrap_or(0.0) * factor).round() / factor))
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
            let needle = args.get(1).and_then(|a| eval_expr(e, a)).map(|v| v.to_text()).unwrap_or_default();
            Some(FieldValue::Bool(hay.contains(&needle)))
        }
        "startswith" => {
            let hay = a0.map(|v| v.to_text()).unwrap_or_default();
            let needle = args.get(1).and_then(|a| eval_expr(e, a)).map(|v| v.to_text()).unwrap_or_default();
            Some(FieldValue::Bool(hay.starts_with(&needle)))
        }
        "endswith" => {
            let hay = a0.map(|v| v.to_text()).unwrap_or_default();
            let needle = args.get(1).and_then(|a| eval_expr(e, a)).map(|v| v.to_text()).unwrap_or_default();
            Some(FieldValue::Bool(hay.ends_with(&needle)))
        }
        "match" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let pat = args.get(1).and_then(|a| eval_expr(e, a)).map(|v| v.to_text()).unwrap_or_default();
            let ok = regex::Regex::new(&pat).map(|re| re.is_match(&text)).unwrap_or(false);
            Some(FieldValue::Bool(ok))
        }
        "replace" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let from = args.get(1).and_then(|a| eval_expr(e, a)).map(|v| v.to_text()).unwrap_or_default();
            let to = args.get(2).and_then(|a| eval_expr(e, a)).map(|v| v.to_text()).unwrap_or_default();
            Some(FieldValue::Str(text.replace(&from, &to)))
        }
        "split" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let delim = args.get(1).and_then(|a| eval_expr(e, a)).map(|v| v.to_text()).unwrap_or_default();
            let parts: Vec<String> = text.split(delim.as_str()).map(|s| s.to_string()).collect();
            Some(FieldValue::Str(parts.join("|")))
        }
        "substr" => {
            let text = a0.map(|v| v.to_text()).unwrap_or_default();
            let start = args.get(1).and_then(|a| eval_expr(e, a)).and_then(|v| v.as_f64()).unwrap_or(0.0) as usize;
            let len = args.get(2).and_then(|a| eval_expr(e, a)).and_then(|v| v.as_f64());
            let chars: Vec<char> = text.chars().collect();
            let s = start.min(chars.len());
            let e = match len {
                Some(l) => (s + l as usize).min(chars.len()),
                None => chars.len(),
            };
            Some(FieldValue::Str(chars[s..e].iter().collect()))
        }
        "now" => Some(FieldValue::Num(crate::time::now_millis() as f64)),
        _ => None,
    }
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
        let events = vec![
            ev("a", "h1", &[]),
            ev("b", "h1", &[]),
            ev("c", "h2", &[]),
        ];
        let aggs = vec![("count".to_string(), AggOp::Count, None)];
        let groups = compute_stats(&events, &aggs, &["host".to_string()]).unwrap();
        assert_eq!(groups.len(), 2);
        let h1 = groups
            .iter()
            .find(|g| g.fields.get("host").map(|v| v.to_text()) == Some("h1".into()))
            .unwrap();
        assert_eq!(h1.fields.get("count"), Some(&FieldValue::Num(2.0)));
    }

    #[test]
    fn where_filters_events() {
        let events = vec![ev("a", "h1", &[("status", "500")]), ev("b", "h2", &[("status", "200")])];
        let expr = Expr::Bin(
            BinOp::Eq,
            Box::new(Expr::Field("status".into())),
            Box::new(Expr::Num(200.0)),
        );
        let out = apply_command(events, Command::Where(expr)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "h2");
    }

    #[test]
    fn fillnull_comble_les_champs_absents() {
        let events = vec![ev("a", "h1", &[("status", "200")])];
        let out = apply_command(
            events,
            Command::FillNull {
                value: Expr::Num(0.0),
                fields: vec!["status".to_string(), "code".to_string()],
            },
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
}

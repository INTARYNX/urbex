//! Sous-dialecte SQL de SPL2 : `SELECT ... FROM ...`.
//!
//! Splunk SPL2 accepte deux formes, la forme SPL en tubes et une forme SQL
//! (bimodale). Ce module lit la forme SQL et la traduit en pipeline interne
//! (recherche, where, stats, sort, head, fields, eval...).
//!
//! Clauses reconnues : SELECT [DISTINCT] ... FROM ... [WHERE ...]
//! [GROUP BY ... | GROUPBY ... | BY ...] [ORDER BY ... | ORDERBY ...]
//! [LIMIT n] [OFFSET m]. Un tube SPL peut suivre les clauses SQL.
//!
//! Limites connues : une seule source apres FROM, alias explicite (AS)
//! obligatoire pour une expression calculee, GROUP BY sur des champs ou
//! SPAN, ORDER BY sur des noms de champs, agregations sur un champ simple.

use super::ast::*;
use super::lexer::{Tok, Token};
use super::parser::{ParseError, Parser};

#[derive(Debug)]
struct SelectItem {
    /// SELECT *.
    star: bool,
    /// Expression non agregee (champ ou calcul).
    expr: Option<Expr>,
    /// Agregation SQL : operation et champ eventuel.
    agg: Option<(AggOp, Option<String>)>,
    /// Alias explicite apres AS.
    alias: Option<String>,
}

#[derive(Debug)]
struct GroupItem {
    field: String,
    /// Intervalle SPAN(field, intervalle).
    span: Option<String>,
}

pub(super) fn parse_select(toks: Vec<Token>) -> Result<Pipeline, ParseError> {
    let mut p = Parser::depuis(toks);
    if !p.eat_ident("select") {
        return p.err("SELECT attendu");
    }
    let distinct = p.eat_ident("distinct");
    let items = parse_select_items(&mut p)?;
    if !p.eat_ident("from") {
        return p.err("FROM attendu apres la clause SELECT");
    }
    let index = parse_source(&mut p)?;

    let mut where_expr = None;
    if p.eat_ident("where") {
        where_expr = Some(p.parse_expr()?);
    }

    let mut groups: Vec<GroupItem> = Vec::new();
    if p.eat_ident("group") {
        p.expect_ident("by")?;
        groups = parse_group_items(&mut p)?;
    } else if p.eat_ident("groupby") || p.eat_ident("by") {
        groups = parse_group_items(&mut p)?;
    }

    let mut order: Vec<(String, SortDir)> = Vec::new();
    if p.eat_ident("order") {
        p.expect_ident("by")?;
        order = parse_order_items(&mut p)?;
    } else if p.eat_ident("orderby") {
        order = parse_order_items(&mut p)?;
    }

    let mut limit: Option<usize> = None;
    let mut offset = 0usize;
    loop {
        if p.eat_ident("limit") {
            limit = Some(p.parse_usize()?);
        } else if p.eat_ident("offset") {
            offset = p.parse_usize()?;
        } else {
            break;
        }
    }

    let mut commands = Vec::new();
    commands.push(Command::Search {
        terms: vec![SearchTerm {
            field: Some("index".to_string()),
            op: TermOp::Eq,
            value: index,
            group: 0,
        }],
    });
    if let Some(expr) = where_expr {
        commands.push(Command::Where(expr));
    }
    for g in &groups {
        if let Some(span) = &g.span {
            commands.push(Command::Bin {
                field: g.field.clone(),
                span: span.clone(),
            });
        }
    }

    let has_agg = items.iter().any(|i| i.agg.is_some());
    if !groups.is_empty() || has_agg {
        let (etapes, sortie) = construire_agregation(&p, &items, &groups, &order)?;
        commands.extend(etapes);
        if let Some(sortie) = sortie {
            commands.push(sortie);
        }
    } else if distinct {
        let (etapes, sortie) = construire_distinct(&p, &items, &order)?;
        commands.extend(etapes);
        if let Some(sortie) = sortie {
            commands.push(sortie);
        }
    } else {
        let (etapes, sortie) = construire_projection(&p, &items, &order)?;
        commands.extend(etapes);
        if let Some(sortie) = sortie {
            commands.push(sortie);
        }
    }

    if limit.is_some() || offset > 0 {
        commands.push(Command::Head {
            count: limit.unwrap_or(usize::MAX),
            offset,
        });
    }

    // Un tube SPL peut prolonger la requete SQL : SELECT ... FROM ... | stats ...
    if matches!(p.peek(), Tok::Pipe) {
        let suite = p.parse_pipeline()?;
        commands.extend(suite.commands);
    } else if !matches!(p.peek(), Tok::Eof) {
        return p.err("fin de requete SQL attendue");
    }

    Ok(Pipeline { commands })
}

fn jeton(p: &Parser, decalage: usize) -> Option<&Tok> {
    p.toks.get(p.idx + decalage).map(|t| &t.tok)
}

fn est_ident_a(p: &Parser, decalage: usize, mot: &str) -> bool {
    matches!(jeton(p, decalage), Some(Tok::Ident(s)) if s.eq_ignore_ascii_case(mot))
}

fn parse_select_items(p: &mut Parser) -> Result<Vec<SelectItem>, ParseError> {
    let mut items = Vec::new();
    loop {
        let coeur = parse_select_core(p)?;
        let mut alias = None;
        if p.eat_ident("as") {
            alias = Some(field_attendu(p)?);
        }
        let item = match coeur {
            Coeur::Etoile => {
                if alias.is_some() {
                    return p.err("SELECT * ne prend pas d'alias");
                }
                SelectItem {
                    star: true,
                    expr: None,
                    agg: None,
                    alias: None,
                }
            }
            Coeur::Agregat(op, champ) => SelectItem {
                star: false,
                expr: None,
                agg: Some((op, champ)),
                alias,
            },
            Coeur::Expression(expr) => {
                if let Some((op, champ)) = agregation_depuis_expr(&expr, p)? {
                    SelectItem {
                        star: false,
                        expr: None,
                        agg: Some((op, champ)),
                        alias,
                    }
                } else {
                    SelectItem {
                        star: false,
                        expr: Some(expr),
                        agg: None,
                        alias,
                    }
                }
            }
        };
        items.push(item);
        if matches!(p.peek(), Tok::Comma) {
            p.idx += 1;
            continue;
        }
        break;
    }
    if items.is_empty() {
        return p.err("liste SELECT vide");
    }
    Ok(items)
}

enum Coeur {
    Etoile,
    Agregat(AggOp, Option<String>),
    Expression(Expr),
}

fn parse_select_core(p: &mut Parser) -> Result<Coeur, ParseError> {
    // count(*)
    if est_ident_a(p, 0, "count")
        && matches!(jeton(p, 1), Some(Tok::LParen))
        && matches!(jeton(p, 2), Some(Tok::Op(o)) if o == "*")
        && matches!(jeton(p, 3), Some(Tok::RParen))
    {
        p.idx += 4;
        return Ok(Coeur::Agregat(AggOp::Count, None));
    }
    // count(distinct champ)
    if est_ident_a(p, 0, "count")
        && matches!(jeton(p, 1), Some(Tok::LParen))
        && est_ident_a(p, 2, "distinct")
        && matches!(jeton(p, 3), Some(Tok::Ident(_)))
        && matches!(jeton(p, 4), Some(Tok::RParen))
    {
        if let Some(Tok::Ident(champ)) = jeton(p, 3).cloned() {
            p.idx += 5;
            return Ok(Coeur::Agregat(AggOp::Dc, Some(champ)));
        }
    }
    if matches!(p.peek(), Tok::Op(o) if o == "*") {
        p.idx += 1;
        return Ok(Coeur::Etoile);
    }
    Ok(Coeur::Expression(p.parse_expr()?))
}

/// Reconnait un appel d'agregation SQL dans une expression de SELECT.
fn agregation_depuis_expr(
    expr: &Expr,
    p: &Parser,
) -> Result<Option<(AggOp, Option<String>)>, ParseError> {
    let Expr::Call(nom, args) = expr else {
        return Ok(None);
    };
    let op = match nom.as_str() {
        "count" => AggOp::Count,
        "sum" => AggOp::Sum,
        "avg" => AggOp::Avg,
        "min" => AggOp::Min,
        "max" => AggOp::Max,
        "values" => AggOp::Values,
        "distinct" => AggOp::Distinct,
        "dc" | "distinct_count" => AggOp::Dc,
        _ => return Ok(None),
    };
    let champ = match args.as_slice() {
        [] if op == AggOp::Count => None,
        [Expr::Field(f)] => Some(f.clone()),
        _ => return p.err(&format!("agregation {nom} : un champ simple est attendu")),
    };
    Ok(Some((op, champ)))
}

fn parse_source(p: &mut Parser) -> Result<String, ParseError> {
    if est_ident_a(p, 0, "index") && matches!(jeton(p, 1), Some(Tok::Op(o)) if o == "=") {
        p.idx += 2;
    }
    match p.next() {
        Tok::Ident(s) | Tok::Str(s) => Ok(s),
        autre => Err(ParseError {
            message: format!("nom d'index attendu, trouve {autre:?}"),
            pos: p.pos(),
        }),
    }
}

fn field_attendu(p: &mut Parser) -> Result<String, ParseError> {
    match p.field_name() {
        Some(f) => Ok(f),
        None => p.err("nom de champ attendu"),
    }
}

fn parse_group_items(p: &mut Parser) -> Result<Vec<GroupItem>, ParseError> {
    let mut groups = Vec::new();
    loop {
        let item = if p.eat_ident("span") {
            let (field, span) = if matches!(p.peek(), Tok::LParen) {
                p.idx += 1;
                let field = field_attendu(p)?;
                if !matches!(p.peek(), Tok::Comma) {
                    return p.err("virgule attendue dans SPAN");
                }
                p.idx += 1;
                let span = lire_span(p)?;
                if !matches!(p.peek(), Tok::RParen) {
                    return p.err("« ) » attendu apres SPAN");
                }
                p.idx += 1;
                (field, span)
            } else {
                let field = field_attendu(p)?;
                if !matches!(p.peek(), Tok::Comma) {
                    return p.err("virgule attendue dans SPAN");
                }
                p.idx += 1;
                let span = lire_span(p)?;
                (field, span)
            };
            GroupItem {
                field,
                span: Some(span),
            }
        } else {
            GroupItem {
                field: field_attendu(p)?,
                span: None,
            }
        };
        groups.push(item);
        if matches!(p.peek(), Tok::Comma) {
            p.idx += 1;
            continue;
        }
        break;
    }
    if groups.is_empty() {
        return p.err("liste GROUP BY vide");
    }
    Ok(groups)
}

fn lire_span(p: &mut Parser) -> Result<String, ParseError> {
    match p.next() {
        Tok::Ident(s) => Ok(s),
        Tok::Num(_, s) => Ok(s),
        Tok::Str(s) => Ok(s),
        autre => Err(ParseError {
            message: format!("intervalle SPAN attendu, trouve {autre:?}"),
            pos: p.pos(),
        }),
    }
}

fn parse_order_items(p: &mut Parser) -> Result<Vec<(String, SortDir)>, ParseError> {
    let mut out = Vec::new();
    loop {
        let champ = field_attendu(p)?;
        let dir = if p.eat_ident("desc") {
            SortDir::Desc
        } else {
            let _ = p.eat_ident("asc");
            SortDir::Asc
        };
        out.push((champ, dir));
        if matches!(p.peek(), Tok::Comma) {
            p.idx += 1;
            continue;
        }
        break;
    }
    if out.is_empty() {
        return p.err("liste ORDER BY vide");
    }
    Ok(out)
}

/// Nom de sortie d'un element SELECT (alias, ou nom par defaut).
fn nom_sortie(item: &SelectItem, p: &Parser) -> Result<String, ParseError> {
    if let Some(alias) = &item.alias {
        return Ok(alias.clone());
    }
    if let Some((op, _)) = &item.agg {
        return Ok(match op {
            AggOp::Count => "count",
            AggOp::Sum => "sum",
            AggOp::Avg => "avg",
            AggOp::Min => "min",
            AggOp::Max => "max",
            AggOp::Values => "values",
            AggOp::Distinct => "distinct",
            AggOp::Dc => "dc",
        }
        .to_string());
    }
    match &item.expr {
        Some(Expr::Field(f)) => Ok(f.clone()),
        _ => p.err("alias AS requis pour une expression calculee"),
    }
}

fn construire_agregation(
    p: &Parser,
    items: &[SelectItem],
    groups: &[GroupItem],
    order: &[(String, SortDir)],
) -> Result<(Vec<Command>, Option<Command>), ParseError> {
    if items.iter().any(|i| i.star) {
        return p.err("SELECT * est incompatible avec GROUP BY ou une agregation");
    }
    let group_fields: Vec<String> = groups.iter().map(|g| g.field.clone()).collect();
    let mut aggs: Vec<(String, AggOp, Option<String>)> = Vec::new();
    let mut outputs: Vec<String> = Vec::new();
    let mut aliasages: Vec<(String, Expr)> = Vec::new();
    for item in items {
        let out = nom_sortie(item, p)?;
        outputs.push(out.clone());
        if let Some((op, champ)) = &item.agg {
            aggs.push((out, *op, champ.clone()));
        } else {
            match &item.expr {
                Some(Expr::Field(f)) => {
                    if !group_fields.iter().any(|g| g == f) {
                        return p.err(&format!(
                            "le champ « {f} » n'est pas dans la clause GROUP BY"
                        ));
                    }
                    if out != *f {
                        aliasages.push((out.clone(), Expr::Field(f.clone())));
                    }
                }
                _ => {
                    return p.err(
                        "seules les agregations et les champs de GROUP BY sont acceptes dans SELECT",
                    );
                }
            }
        }
    }
    if aggs.is_empty() {
        return p.err("agregation attendue dans SELECT");
    }
    let mut commands = Vec::new();
    commands.push(Command::Stats {
        aggs,
        by: group_fields,
        where_terms: None,
    });
    if !aliasages.is_empty() {
        commands.push(Command::Eval {
            assignments: aliasages,
        });
    }
    if !order.is_empty() {
        commands.push(Command::Sort {
            fields: order.to_vec(),
            limit: None,
        });
    }
    let sortie = Some(Command::Fields {
        keep: outputs,
        remove: Vec::new(),
    });
    Ok((commands, sortie))
}

fn construire_distinct(
    p: &Parser,
    items: &[SelectItem],
    order: &[(String, SortDir)],
) -> Result<(Vec<Command>, Option<Command>), ParseError> {
    if items.iter().any(|i| i.star) {
        return p.err("SELECT DISTINCT * non pris en charge");
    }
    let mut fields = Vec::new();
    let mut outputs = Vec::new();
    let mut aliasages: Vec<(String, Expr)> = Vec::new();
    for item in items {
        let out = nom_sortie(item, p)?;
        match &item.expr {
            Some(Expr::Field(f)) => {
                fields.push(f.clone());
                outputs.push(out.clone());
                if out != *f {
                    aliasages.push((out.clone(), Expr::Field(f.clone())));
                }
            }
            _ => return p.err("SELECT DISTINCT accepte seulement des noms de champs"),
        }
    }
    let mut commands = Vec::new();
    commands.push(Command::Stats {
        aggs: vec![("count".to_string(), AggOp::Count, None)],
        by: fields,
        where_terms: None,
    });
    if !aliasages.is_empty() {
        commands.push(Command::Eval {
            assignments: aliasages,
        });
    }
    if !order.is_empty() {
        commands.push(Command::Sort {
            fields: order.to_vec(),
            limit: None,
        });
    }
    let sortie = Some(Command::Fields {
        keep: outputs,
        remove: Vec::new(),
    });
    Ok((commands, sortie))
}

fn construire_projection(
    p: &Parser,
    items: &[SelectItem],
    order: &[(String, SortDir)],
) -> Result<(Vec<Command>, Option<Command>), ParseError> {
    let mut eval_assignments: Vec<(String, Expr)> = Vec::new();
    let mut outputs: Vec<String> = Vec::new();
    if items.iter().any(|i| i.star) {
        if items.len() > 1 {
            return p.err("SELECT * doit etre seul dans la liste");
        }
    } else {
        for item in items {
            let out = nom_sortie(item, p)?;
            outputs.push(out.clone());
            match &item.expr {
                Some(Expr::Field(f)) => {
                    if out != *f {
                        eval_assignments.push((out.clone(), Expr::Field(f.clone())));
                    }
                }
                Some(expr) => eval_assignments.push((out.clone(), expr.clone())),
                None => return p.err("element SELECT invalide"),
            }
        }
    }
    let mut commands = Vec::new();
    if !eval_assignments.is_empty() {
        commands.push(Command::Eval {
            assignments: eval_assignments,
        });
    }
    if !order.is_empty() {
        commands.push(Command::Sort {
            fields: order.to_vec(),
            limit: None,
        });
    }
    let sortie = if outputs.is_empty() {
        None
    } else {
        Some(Command::Fields {
            keep: outputs,
            remove: Vec::new(),
        })
    };
    Ok((commands, sortie))
}

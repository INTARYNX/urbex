//! Analyse syntaxique descendante récursive de SPL.
//!
//! Les boucles de lecture de listes associent un `match` a un `break` ; le
//! corps de la boucle fait d'autres choses entre les deux, ce pour quoi la
//! reecriture en `while let` n'est pas possible.
#![allow(clippy::while_let_loop)]

use super::ast::*;
use super::lexer::{lex, Tok, Token};
use crate::event::FieldValue;
use std::fmt;

#[derive(Debug)]
pub struct ParseError {
    pub message: String,
    pub pos: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "erreur SPL à la position {} : {}",
            self.pos, self.message
        )
    }
}

impl std::error::Error for ParseError {}

pub(super) struct Parser {
    pub(super) toks: Vec<Token>,
    pub(super) idx: usize,
}

impl Parser {
    /// Construit un parseur sur une liste de jetons deja produite.
    pub(super) fn depuis(toks: Vec<Token>) -> Parser {
        Parser { toks, idx: 0 }
    }

    pub(super) fn peek(&self) -> &Tok {
        &self.toks[self.idx].tok
    }

    pub(super) fn next(&mut self) -> Tok {
        let t = self.toks[self.idx].tok.clone();
        self.idx += 1;
        t
    }

    pub(super) fn pos(&self) -> usize {
        self.toks
            .get(self.idx)
            .or_else(|| self.toks.last())
            .map(|t| t.pos)
            .unwrap_or(0)
    }

    pub(super) fn err<T>(&self, msg: &str) -> Result<T, ParseError> {
        Err(ParseError {
            message: msg.to_string(),
            pos: self.pos(),
        })
    }

    pub(super) fn eat_ident(&mut self, kw: &str) -> bool {
        if let Tok::Ident(s) = self.peek() {
            if s.eq_ignore_ascii_case(kw) {
                self.idx += 1;
                return true;
            }
        }
        false
    }

    pub(super) fn expect_ident(&mut self, kw: &str) -> Result<(), ParseError> {
        if self.eat_ident(kw) {
            Ok(())
        } else {
            self.err(&format!("« {kw} » attendu"))
        }
    }

    /// Vrai si le jeton a l'avance donne est le mot cle (insensible a la casse).
    fn est_ident_a(&self, decalage: usize, mot: &str) -> bool {
        matches!(
            self.toks.get(self.idx + decalage).map(|t| &t.tok),
            Some(Tok::Ident(s)) if s.eq_ignore_ascii_case(mot)
        )
    }

    /// Un identifiant de champ peut contenir des points (nom de champ Splunk) ;
    /// le lexer les a déjà avalés.
    pub(super) fn field_name(&mut self) -> Option<String> {
        match self.peek().clone() {
            Tok::Ident(s) => {
                self.idx += 1;
                Some(s)
            }
            _ => None,
        }
    }

    pub(super) fn parse_pipeline(&mut self) -> Result<Pipeline, ParseError> {
        let mut commands = Vec::new();
        loop {
            if matches!(self.peek(), Tok::Eof) {
                break;
            }
            // Un tube peut commencer la requete : « | stats count ».
            if matches!(self.peek(), Tok::Pipe) {
                self.idx += 1;
                continue;
            }
            commands.push(self.parse_command()?);
            if matches!(self.peek(), Tok::Pipe) {
                self.idx += 1;
                continue;
            }
            break;
        }
        if commands.is_empty() {
            return self.err("pipeline vide");
        }
        Ok(Pipeline { commands })
    }

    fn parse_command(&mut self) -> Result<Command, ParseError> {
        let name = match self.peek().clone() {
            Tok::Ident(s) => s.to_ascii_lowercase(),
            _ => return self.err("commande attendue"),
        };
        match name.as_str() {
            "search" => {
                self.idx += 1;
                let terms = self.parse_search_terms()?;
                Ok(Command::Search { terms })
            }
            "where" => {
                self.idx += 1;
                Ok(Command::Where(self.parse_expr()?))
            }
            "fields" => {
                self.idx += 1;
                self.parse_fields()
            }
            "rename" => {
                self.idx += 1;
                Ok(Command::Rename {
                    mapping: self.parse_rename()?,
                })
            }
            "eval" => {
                self.idx += 1;
                Ok(Command::Eval {
                    assignments: self.parse_eval()?,
                })
            }
            "stats" => {
                self.idx += 1;
                self.parse_stats()
            }
            "sort" => {
                self.idx += 1;
                self.parse_sort()
            }
            "head" => {
                self.idx += 1;
                let count = self.parse_usize()?;
                Ok(Command::Head { count, offset: 0 })
            }
            "tail" => {
                self.idx += 1;
                let n = self.parse_usize()?;
                Ok(Command::Tail(n))
            }
            "regex" => {
                self.idx += 1;
                self.parse_regex()
            }
            "dedup" => {
                self.idx += 1;
                let mut keep_last = false;
                let mut fields = Vec::new();
                if self.eat_ident("keep_last") {
                    keep_last = true;
                } else {
                    self.eat_ident("keep_first");
                }
                loop {
                    match self.field_name() {
                        Some(f) => fields.push(f),
                        None => break,
                    }
                }
                Ok(Command::Dedup { fields, keep_last })
            }
            "table" => {
                self.idx += 1;
                Ok(Command::Table {
                    fields: self.parse_field_list()?,
                })
            }
            "fillnull" => {
                self.idx += 1;
                // fillnull value=<valeur> <champ>...
                let mut value = Expr::Null;
                let mut fields = Vec::new();
                loop {
                    if let Some(name) = self.field_name() {
                        if name.eq_ignore_ascii_case("value")
                            && matches!(self.peek(), Tok::Op(ref o) if o == "=")
                        {
                            self.idx += 1;
                            value = self.parse_expr()?;
                            continue;
                        }
                        fields.push(name);
                        continue;
                    }
                    break;
                }
                if fields.is_empty() {
                    return self.err("fillnull sans champ");
                }
                Ok(Command::FillNull { value, fields })
            }
            "lookup" => {
                self.idx += 1;
                let table = self.field_name().ok_or_else(|| ParseError {
                    message: "table attendue".into(),
                    pos: self.pos(),
                })?;
                let field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ attendu".into(),
                    pos: self.pos(),
                })?;
                // « AS sortie » est facultatif : sans lui, la sortie porte
                // le nom du champ de la table.
                self.eat_ident("as");
                let output = self.field_name().ok_or_else(|| ParseError {
                    message: "champ de sortie attendu".into(),
                    pos: self.pos(),
                })?;
                Ok(Command::Lookup {
                    table,
                    field,
                    output,
                })
            }
            "inputlookup" => {
                self.idx += 1;
                let table = self.field_name().ok_or_else(|| ParseError {
                    message: "table attendue".into(),
                    pos: self.pos(),
                })?;
                Ok(Command::InputLookup { table })
            }
            "outputlookup" => {
                self.idx += 1;
                let table = self.field_name().ok_or_else(|| ParseError {
                    message: "table attendue".into(),
                    pos: self.pos(),
                })?;
                // Un second mot peut designer le champ cle.
                let key = self.field_name();
                Ok(Command::OutputLookup { table, key })
            }
            "format" => {
                self.idx += 1;
                let mut mvsep = "OR".to_string();
                let mut maxresults = 0usize;
                let mut emptystr = String::new();
                let mut positionnels: Vec<String> = Vec::new();
                loop {
                    match self.peek().clone() {
                        Tok::Ident(s) if s.eq_ignore_ascii_case("mvsep") => {
                            self.idx += 1;
                            if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                                return self.err("« = » attendu après mvsep");
                            }
                            self.idx += 1;
                            mvsep = self.parse_string()?;
                        }
                        Tok::Ident(s) if s.eq_ignore_ascii_case("maxresults") => {
                            self.idx += 1;
                            if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                                return self.err("« = » attendu après maxresults");
                            }
                            self.idx += 1;
                            maxresults = self.parse_usize()?;
                        }
                        Tok::Ident(s) if s.eq_ignore_ascii_case("emptystr") => {
                            self.idx += 1;
                            if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                                return self.err("« = » attendu après emptystr");
                            }
                            self.idx += 1;
                            emptystr = self.parse_string()?;
                        }
                        Tok::Str(_) => positionnels.push(self.parse_string()?),
                        _ => break,
                    }
                }
                // Les six chaines de mise en forme vont ensemble.
                let (
                    row_prefix,
                    column_prefix,
                    column_separator,
                    column_end,
                    row_separator,
                    row_end,
                ) = match positionnels.len() {
                    0 => (
                        "(".to_string(),
                        "(".to_string(),
                        "AND".to_string(),
                        ")".to_string(),
                        "OR".to_string(),
                        ")".to_string(),
                    ),
                    6 => {
                        let mut it = positionnels.into_iter();
                        (
                            it.next().unwrap_or_default(),
                            it.next().unwrap_or_default(),
                            it.next().unwrap_or_default(),
                            it.next().unwrap_or_default(),
                            it.next().unwrap_or_default(),
                            it.next().unwrap_or_default(),
                        )
                    }
                    n => {
                        return Err(ParseError {
                            message: format!(
                                "format attend 0 ou 6 chaînes de mise en forme ({n} reçues)"
                            ),
                            pos: self.pos(),
                        })
                    }
                };
                Ok(Command::Format {
                    mvsep,
                    maxresults,
                    row_prefix,
                    column_prefix,
                    column_separator,
                    column_end,
                    row_separator,
                    row_end,
                    emptystr,
                })
            }
            "collect" => {
                self.idx += 1;
                let mut index: Option<String> = None;
                loop {
                    let nom = match self.field_name() {
                        Some(f) => f,
                        None => break,
                    };
                    if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                        return self.err("« = » attendu dans collect");
                    }
                    self.idx += 1;
                    let valeur = self.parse_param()?;
                    if nom.eq_ignore_ascii_case("index") {
                        index = Some(valeur);
                    }
                }
                let index = index.ok_or_else(|| ParseError {
                    message: "« index=... » attendu après collect".into(),
                    pos: self.pos(),
                })?;
                Ok(Command::Collect { index })
            }
            "tstats" => {
                self.idx += 1;
                self.parse_tstats()
            }
            "append" => {
                self.idx += 1;
                let pipeline = self.parse_sub_pipeline()?;
                Ok(Command::Append {
                    pipeline: Box::new(pipeline),
                })
            }
            "union" => {
                self.idx += 1;
                let pipelines = self.parse_sub_pipelines()?;
                Ok(Command::Union { pipelines })
            }
            "multisearch" => {
                self.idx += 1;
                let pipelines = self.parse_sub_pipelines()?;
                Ok(Command::MultiSearch { pipelines })
            }
            "join" => {
                self.idx += 1;
                // « type=inner » est accepte et ignore : seul le type
                // interne est implemente.
                if matches!(self.peek(), Tok::Ident(s) if s.eq_ignore_ascii_case("type"))
                    && matches!(
                        self.toks.get(self.idx + 1).map(|t| &t.tok),
                        Some(Tok::Op(o)) if o == "="
                    )
                {
                    self.idx += 2;
                    let _ = self.field_name();
                }
                let field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ de jointure attendu".into(),
                    pos: self.pos(),
                })?;
                // « as alias » est accepte et ignore.
                if self.eat_ident("as") {
                    let _ = self.field_name();
                }
                let pipeline = self.parse_sub_pipeline()?;
                Ok(Command::Join {
                    pipeline: Box::new(pipeline),
                    field,
                })
            }
            "convert" => {
                self.idx += 1;
                let mut timeformat: Option<String> = None;
                if matches!(self.peek(), Tok::Ident(s) if s.eq_ignore_ascii_case("timeformat")) {
                    self.idx += 1;
                    if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                        return self.err("« = » attendu après timeformat");
                    }
                    self.idx += 1;
                    timeformat = Some(self.parse_string()?);
                }
                let mut conversions: Vec<(String, String, Option<String>)> = Vec::new();
                loop {
                    let fonction = match self.field_name() {
                        Some(f) => f.to_ascii_lowercase(),
                        None => break,
                    };
                    if !matches!(self.peek(), Tok::LParen) {
                        return self.err("« ( » attendu après la fonction convert");
                    }
                    self.idx += 1;
                    let champ = self.parse_string()?;
                    if !matches!(self.peek(), Tok::RParen) {
                        return self.err("« ) » attendu après le champ convert");
                    }
                    self.idx += 1;
                    let mut alias = None;
                    if self.eat_ident("as") {
                        alias = self.field_name();
                    }
                    conversions.push((fonction, champ, alias));
                    if matches!(self.peek(), Tok::Comma) {
                        self.idx += 1;
                    }
                }
                if conversions.is_empty() {
                    return self.err("convert sans fonction");
                }
                Ok(Command::Convert {
                    timeformat,
                    conversions,
                })
            }
            "selfjoin" => {
                self.idx += 1;
                let mut overwrite = true;
                let mut max = 1usize;
                let mut keepsingle = false;
                let mut fields: Vec<String> = Vec::new();
                loop {
                    let nom = match self.peek().clone() {
                        Tok::Ident(s) => s,
                        _ => break,
                    };
                    let option = matches!(
                        nom.to_ascii_lowercase().as_str(),
                        "overwrite" | "max" | "keepsingle"
                    ) && matches!(
                        self.toks.get(self.idx + 1).map(|t| &t.tok),
                        Some(Tok::Op(o)) if o == "="
                    );
                    if option {
                        self.idx += 2;
                        match nom.to_ascii_lowercase().as_str() {
                            "overwrite" => overwrite = self.parse_bool()?,
                            "keepsingle" => keepsingle = self.parse_bool()?,
                            "max" => max = self.parse_usize()?,
                            _ => {}
                        }
                        continue;
                    }
                    match self.field_name() {
                        Some(f) => fields.push(f),
                        None => break,
                    }
                    if matches!(self.peek(), Tok::Comma) {
                        self.idx += 1;
                    }
                }
                if fields.is_empty() {
                    return self.err("champ attendu après selfjoin");
                }
                Ok(Command::Selfjoin {
                    fields,
                    overwrite,
                    max,
                    keepsingle,
                })
            }
            "map" => {
                self.idx += 1;
                let field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ attendu après map".into(),
                    pos: self.pos(),
                })?;
                if !self.eat_ident("over") {
                    return self.err("« over » attendu après le champ de map");
                }
                let pipeline = self.parse_sub_pipeline()?;
                Ok(Command::Map {
                    field,
                    pipeline: Box::new(pipeline),
                })
            }
            "spath" => {
                self.idx += 1;
                let field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ attendu".into(),
                    pos: self.pos(),
                })?;
                Ok(Command::Spath { field })
            }
            "mvexpand" => {
                self.idx += 1;
                // SPL : mvexpand [limit=N] <champ> ; limit peut aussi suivre
                // le champ. 0 (defaut) signifie sans limite.
                let mut limit = None;
                if self.is_limit_kv() {
                    self.idx += 2;
                    limit = Some(self.parse_usize()?);
                }
                let field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ attendu après mvexpand".into(),
                    pos: self.pos(),
                })?;
                if limit.is_none() && self.is_limit_kv() {
                    self.idx += 2;
                    limit = Some(self.parse_usize()?);
                }
                Ok(Command::Mvexpand { field, limit })
            }
            "transaction" => {
                self.idx += 1;
                let mut conditions: Vec<(String, String)> = Vec::new();
                let mut maxspan = None;
                loop {
                    let nom = match self.field_name() {
                        Some(f) => f,
                        None => break,
                    };
                    if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                        return self.err("« = » attendu dans transaction");
                    }
                    self.idx += 1;
                    let valeur = self.parse_string()?;
                    if nom.eq_ignore_ascii_case("maxspan") {
                        maxspan = Some(valeur);
                        continue;
                    }
                    conditions.push((nom, valeur));
                }
                if conditions.is_empty() {
                    return self.err("transaction sans condition");
                }
                Ok(Command::Transaction {
                    conditions,
                    maxspan,
                })
            }
            "makeresults" => {
                self.idx += 1;
                let mut count = 1usize;
                let mut fields: Vec<(String, FieldValue)> = Vec::new();
                loop {
                    let nom = match self.field_name() {
                        Some(f) => f,
                        None => break,
                    };
                    if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                        return self.err("« = » attendu dans makeresults");
                    }
                    self.idx += 1;
                    let valeur = match self.next() {
                        Tok::Num(n, _) => FieldValue::Num(n),
                        Tok::Str(s) => FieldValue::Str(s),
                        Tok::Ident(s) => FieldValue::Str(s),
                        other => {
                            return Err(ParseError {
                                message: format!("valeur attendue, trouvé {other:?}"),
                                pos: self.pos(),
                            })
                        }
                    };
                    if nom.eq_ignore_ascii_case("count") {
                        count = valeur.as_f64().unwrap_or(1.0).max(0.0) as usize;
                    } else {
                        fields.push((nom, valeur));
                    }
                    if matches!(self.peek(), Tok::Comma) {
                        self.idx += 1;
                    }
                }
                Ok(Command::MakeResults { count, fields })
            }
            "eventstats" => {
                self.idx += 1;
                let aggs = self.parse_agg_list()?;
                if aggs.is_empty() {
                    return self.err("eventstats sans agrégation");
                }
                Ok(Command::EventStats { aggs })
            }
            "streamstats" => {
                self.idx += 1;
                self.parse_streamstats()
            }
            "chart" => {
                self.idx += 1;
                self.parse_chart()
            }
            "xyseries" => {
                self.idx += 1;
                let mut grouped = false;
                let mut sep = ":".to_string();
                self.parse_xyseries_options(&mut grouped, &mut sep)?;
                let x_field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ x attendu après xyseries".into(),
                    pos: self.pos(),
                })?;
                let y_name_field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ y attendu après xyseries".into(),
                    pos: self.pos(),
                })?;
                let mut y_data_fields: Vec<String> = Vec::new();
                loop {
                    let est_option = self.is_xyseries_option();
                    if est_option {
                        break;
                    }
                    match self.field_name() {
                        Some(f) => y_data_fields.push(f),
                        None => break,
                    }
                    if matches!(self.peek(), Tok::Comma) {
                        self.idx += 1;
                        continue;
                    }
                    break;
                }
                if y_data_fields.is_empty() {
                    return self.err("champ de données attendu après xyseries");
                }
                self.parse_xyseries_options(&mut grouped, &mut sep)?;
                Ok(Command::XySeries {
                    x_field,
                    y_name_field,
                    y_data_fields,
                    sep,
                    grouped,
                })
            }
            "crosstab" => {
                self.idx += 1;
                let row_field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ de ligne attendu après crosstab".into(),
                    pos: self.pos(),
                })?;
                let column_field = self.field_name().ok_or_else(|| ParseError {
                    message: "champ de colonne attendu après crosstab".into(),
                    pos: self.pos(),
                })?;
                Ok(Command::Crosstab {
                    row_field,
                    column_field,
                })
            }
            "bin" => {
                self.idx += 1;
                self.parse_bin()
            }
            "timechart" => {
                self.idx += 1;
                self.parse_timechart()
            }
            "gentimes" => {
                self.idx += 1;
                self.parse_gentimes()
            }
            "rex" => {
                self.idx += 1;
                // « rex "..." » porte sur _raw ; « rex field=x "..." » et la
                // forme courte « rex x "..." » designent un champ.
                let field = if matches!(self.peek(), Tok::Str(_)) {
                    "_raw".to_string()
                } else {
                    if self.est_ident_a(0, "field") && self.est_egal(self.idx + 1) {
                        self.idx += 2;
                    }
                    self.field_name().ok_or_else(|| ParseError {
                        message: "champ attendu".into(),
                        pos: self.pos(),
                    })?
                };
                let pattern = self.parse_string()?;
                Ok(Command::Rex { field, pattern })
            }
            "top" | "rare" => {
                self.idx += 1;
                self.parse_top(name == "rare")
            }
            "datamodel" => {
                self.idx += 1;
                let name = self.field_name().ok_or_else(|| ParseError {
                    message: "data model attendu".into(),
                    pos: self.pos(),
                })?;
                Ok(Command::DataModel { name })
            }
            "tags" => {
                self.idx += 1;
                Ok(Command::Tags)
            }
            "metadata" => {
                self.idx += 1;
                self.parse_metadata()
            }
            _ => self.err(&format!("commande inconnue « {name} »")),
        }
    }

    /// Analyse `metadata type=hosts|sources|sourcetypes [index=...]`.
    fn parse_metadata(&mut self) -> Result<Command, ParseError> {
        let mut field = None;
        let mut indexes = Vec::new();
        while matches!(self.peek(), Tok::Ident(_)) {
            let (cle, _, valeur) = self.parse_term()?;
            match cle.as_deref() {
                Some("type") => {
                    field = match valeur.as_str() {
                        "hosts" => Some("host".to_string()),
                        "sources" => Some("source".to_string()),
                        "sourcetypes" => Some("sourcetype".to_string()),
                        _ => return self.err("type attendu : hosts, sources ou sourcetypes"),
                    }
                }
                // « index=* » designe tous les index : aucune restriction.
                Some("index") if valeur != "*" => indexes.push(valeur),
                Some("index") => {}
                _ => return self.err("argument de metadata inconnu"),
            }
        }
        let field = field.ok_or_else(|| ParseError {
            message: "« type=... » attendu après metadata".into(),
            pos: self.pos(),
        })?;
        Ok(Command::Metadata { field, indexes })
    }

    /// Analyse une liste d'index entre parentheses : `(index=a OR index=b)`.
    /// C'est la seule forme parenthesee prise en charge dans une recherche.
    fn parse_index_list(&mut self, group: usize) -> Result<Vec<SearchTerm>, ParseError> {
        const REFUS: &str =
            "parenthèses : seule une liste « index=a OR index=b » est prise en charge";
        self.idx += 1; // « ( »
        let mut terms = Vec::new();
        loop {
            let (field, op, value) = self.parse_term()?;
            if field.as_deref() != Some("index") || op != TermOp::Eq {
                return self.err(REFUS);
            }
            terms.push(SearchTerm {
                field,
                op,
                value,
                group,
            });
            if matches!(self.peek(), Tok::RParen) {
                self.idx += 1;
                return Ok(terms);
            }
            if !self.eat_ident("or") {
                return self.err(REFUS);
            }
        }
    }

    /// Nombre maximal d'evenements dans une fenetre glissante.
    const MAX_FENETRE: usize = 10_000;

    /// Analyse `streamstats [window=N | time_window=<duree>] <aggs> [by <champ>]`.
    ///
    /// Les options de fenetre peuvent se placer avant l'agregation ou apres le
    /// regroupement.
    fn parse_streamstats(&mut self) -> Result<Command, ParseError> {
        let mut window: Option<Fenetre> = None;
        self.parse_streamstats_options(&mut window)?;
        let aggs = self.parse_agg_list()?;
        if aggs.is_empty() {
            return self.err("streamstats sans agrégation");
        }
        let mut by = Vec::new();
        if self.eat_ident("by") {
            by = self.parse_champs();
        }
        self.parse_streamstats_options(&mut window)?;
        Ok(Command::StreamStats { aggs, by, window })
    }

    /// Lit les options de fenetre d'un `streamstats`.
    ///
    /// Une fenetre nulle n'en est pas une : le cumul reste global.
    fn parse_streamstats_options(
        &mut self,
        window: &mut Option<Fenetre>,
    ) -> Result<(), ParseError> {
        loop {
            if self.eat_ident("window") {
                if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                    return self.err("« = » attendu après window");
                }
                self.idx += 1;
                let n = self.parse_usize()?;
                if n > Self::MAX_FENETRE {
                    return self.err(&format!(
                        "fenêtre de {n} événements : la limite est de {}",
                        Self::MAX_FENETRE
                    ));
                }
                if n > 0 {
                    *window = Some(Fenetre::Evenements(n));
                }
                continue;
            }
            if self.eat_ident("time_window") {
                if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                    return self.err("« = » attendu après time_window");
                }
                self.idx += 1;
                let texte = self.parse_param()?;
                let duree =
                    crate::datamodel::TimeSpan::parse(&texte).ok_or_else(|| ParseError {
                        message: format!("durée « {texte} » invalide"),
                        pos: self.pos(),
                    })?;
                *window = Some(Fenetre::Duree(duree.millis));
                continue;
            }
            break;
        }
        Ok(())
    }

    /// Analyse `timechart [span=1h] [<agreg>(<champ>)] [by <champ>]`.
    ///
    /// Les options `span=` et `limit=` peuvent preceder ou suivre le
    /// regroupement. Le pas de temps est obligatoire : sans lui, la
    /// commande n'a pas de sens.
    fn parse_timechart(&mut self) -> Result<Command, ParseError> {
        let mut span: Option<String> = None;
        let mut limit: Option<usize> = None;
        let mut bins: Option<usize> = None;
        self.parse_timechart_options(&mut span, &mut limit, &mut bins)?;

        // L agregation est facultative : `timechart span=1h by host` compte
        // les evenements.
        let aggs = if self.mange_ident("by") {
            vec![("count".to_string(), AggOp::Count, None)]
        } else {
            self.parse_timechart_aggs()?
        };

        let mut by = Vec::new();
        if self.eat_ident("by") {
            by = self.parse_champs();
        }
        self.parse_timechart_options(&mut span, &mut limit, &mut bins)?;

        Ok(Command::TimeChart {
            aggs,
            by,
            span: span.unwrap_or_default(),
            limit,
            bins,
        })
    }

    /// Analyse `gentimes start=... end=... [span=...]`.
    ///
    /// `increment=` est accepte comme synonyme de `span=`, comme chez
    /// Splunk. Les bornes sont des instants : epoch, ISO ou relatives
    /// (`-1h`).
    fn parse_gentimes(&mut self) -> Result<Command, ParseError> {
        let mut start = None;
        let mut end = None;
        let mut span = None;
        loop {
            if self.eat_ident("start") {
                start = Some(self.parse_gentimes_value("start")?);
                continue;
            }
            if self.eat_ident("end") {
                end = Some(self.parse_gentimes_value("end")?);
                continue;
            }
            if self.eat_ident("span") || self.eat_ident("increment") {
                span = Some(self.parse_gentimes_value("span")?);
                continue;
            }
            break;
        }
        Ok(Command::GenTimes { start, end, span })
    }

    /// Analyse la valeur d'une option de `gentimes`.
    fn parse_gentimes_value(&mut self, nom: &str) -> Result<String, ParseError> {
        if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
            return self.err(&format!("« = » attendu après {nom}"));
        }
        self.idx += 1;
        self.parse_term_value()
    }

    /// Vrai si le jeton courant est le mot cle « by ».
    fn mange_ident(&self, mot: &str) -> bool {
        matches!(self.peek(), Tok::Ident(s) if s.eq_ignore_ascii_case(mot))
    }

    /// Lit les options `span=` et `limit=` d'un `timechart`.
    fn parse_timechart_options(
        &mut self,
        span: &mut Option<String>,
        limit: &mut Option<usize>,
        bins: &mut Option<usize>,
    ) -> Result<(), ParseError> {
        loop {
            if self.eat_ident("bins") {
                if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                    return self.err("« = » attendu après bins");
                }
                self.idx += 1;
                *bins = Some(self.parse_usize()?);
                continue;
            }
            if self.eat_ident("span") {
                if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                    return self.err("« = » attendu après span");
                }
                self.idx += 1;
                *span = Some(self.parse_param()?);
                continue;
            }
            if self.eat_ident("limit") {
                if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                    return self.err("« = » attendu après limit");
                }
                self.idx += 1;
                *limit = Some(self.parse_usize()?);
                continue;
            }
            break;
        }
        Ok(())
    }

    /// Analyse les agregations d'un `timechart`.
    ///
    /// Le nom de colonne par defaut reprend celui de Splunk : `count` pour
    /// un comptage, `sum(bytes)` pour une somme. Un alias explicite
    /// (`AS total`) prime.
    fn parse_timechart_aggs(&mut self) -> Result<Vec<(String, AggOp, Option<String>)>, ParseError> {
        let mut aggs = Vec::new();
        loop {
            let fname = match self.field_name() {
                Some(f) => f.to_ascii_lowercase(),
                None => break,
            };
            let (op, champ, defaut) = match fname.as_str() {
                "count" => {
                    let champ = if matches!(self.peek(), Tok::LParen) {
                        Some(self.parse_agg_field()?)
                    } else {
                        None
                    };
                    let defaut = match &champ {
                        Some(c) => format!("count({c})"),
                        None => "count".to_string(),
                    };
                    (AggOp::Count, champ, defaut)
                }
                "sum" | "avg" | "min" | "max" | "values" | "distinct" | "dc" => {
                    let arg = self.parse_agg_field()?;
                    let op = match fname.as_str() {
                        "sum" => AggOp::Sum,
                        "avg" => AggOp::Avg,
                        "min" => AggOp::Min,
                        "max" => AggOp::Max,
                        "values" => AggOp::Values,
                        "distinct" => AggOp::Distinct,
                        _ => AggOp::Dc,
                    };
                    (op, Some(arg.clone()), format!("{fname}({arg})"))
                }
                _ => return self.err(&format!("agrégation inconnue « {fname} »")),
            };
            let mut alias = defaut;
            if self.eat_ident("as") {
                alias = self.field_name().ok_or_else(|| ParseError {
                    message: "alias attendu".into(),
                    pos: self.pos(),
                })?;
            }
            aggs.push((alias, op, champ));
            if matches!(self.peek(), Tok::Comma) {
                self.idx += 1;
                continue;
            }
            break;
        }
        if aggs.is_empty() {
            aggs.push(("count".to_string(), AggOp::Count, None));
        }
        Ok(aggs)
    }

    /// Analyse `bin <champ> span=<x>` ou `bin span=<x> <champ>`.
    ///
    /// Le pas est une duree (`1h`) pour le temps, un nombre (`100`) pour un
    /// champ ordinaire.
    fn parse_bin(&mut self) -> Result<Command, ParseError> {
        let mut field: Option<String> = None;
        let mut span: Option<String> = None;
        loop {
            if self.eat_ident("span") {
                if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                    return self.err("« = » attendu après span");
                }
                self.idx += 1;
                span = Some(self.parse_param()?);
                continue;
            }
            match self.field_name() {
                Some(f) => {
                    if field.is_some() {
                        return self.err("« bin » ne découpe qu'un seul champ");
                    }
                    field = Some(f);
                }
                None => break,
            }
        }
        let field = field.ok_or_else(|| ParseError {
            message: "champ attendu après bin".into(),
            pos: self.pos(),
        })?;
        let span = span.ok_or_else(|| ParseError {
            message: "« span=... » attendu après bin".into(),
            pos: self.pos(),
        })?;
        Ok(Command::Bin { field, span })
    }

    /// Analyse `top` et `rare` : un champ, un regroupement optionnel et une
    /// limite. La limite s'ecrit `limit=N` ; un nombre suivi d'un champ est
    /// aussi accepte (`top 5 status`).
    fn parse_top(&mut self, rare: bool) -> Result<Command, ParseError> {
        let mut limit = 10usize;
        if self.is_limit_kv() {
            self.idx += 2;
            limit = self.parse_usize()?;
        }
        if matches!(self.peek(), Tok::Num(_, _))
            && matches!(
                self.toks.get(self.idx + 1).map(|t| &t.tok),
                Some(Tok::Ident(_))
            )
        {
            limit = self.parse_usize()?;
        }
        let field = self.field_name().ok_or_else(|| ParseError {
            message: "champ attendu".into(),
            pos: self.pos(),
        })?;
        let mut by = None;
        if self.eat_ident("by") {
            by = Some(self.field_name().ok_or_else(|| ParseError {
                message: "champ attendu apres by".into(),
                pos: self.pos(),
            })?);
        }
        if self.is_limit_kv() {
            self.idx += 2;
            limit = self.parse_usize()?;
        }
        Ok(Command::Top {
            field,
            by,
            limit,
            rare,
        })
    }

    /// Vrai si les deux prochains jetons forment `limit=`.
    fn is_limit_kv(&self) -> bool {
        matches!(self.peek(), Tok::Ident(s) if s.eq_ignore_ascii_case("limit"))
            && matches!(
                self.toks.get(self.idx + 1).map(|t| &t.tok),
                Some(Tok::Op(o)) if o == "="
            )
    }

    /// Analyse `chart [<agg>(<champ>)] [by <champ>]` ou `chart <champ> [by <champ>]`.
    ///
    /// Le rendu graphique n'etant pas dans le perimetre, `chart` produit les
    /// memes lignes que `stats`.
    fn parse_chart(&mut self) -> Result<Command, ParseError> {
        let mut aggs: Vec<(String, AggOp, Option<String>)> = Vec::new();

        let nom = match self.peek().clone() {
            Tok::Ident(s) => s.to_ascii_lowercase(),
            _ => String::new(),
        };
        let est_agregat = matches!(
            nom.as_str(),
            "count" | "sum" | "avg" | "min" | "max" | "dc" | "distinct" | "values"
        );
        if est_agregat {
            // L analyseur d agregations commun est reutilise :
            // `chart avg(duree) by status` comme `stats avg duree`.
            aggs = self.parse_agg_list()?;
        }

        // Regroupement : le premier champ est l axe, « by » en ajoute un autre.
        let mut by: Vec<String> = Vec::new();
        if !est_agregat {
            by.push(self.field_name().ok_or_else(|| ParseError {
                message: "champ attendu".into(),
                pos: self.pos(),
            })?);
        }
        if self.eat_ident("by") {
            by = self.parse_champs();
        }
        if aggs.is_empty() {
            aggs.push(("count".to_string(), AggOp::Count, None));
        }
        if by.is_empty() {
            return self.err("chart sans regroupement");
        }
        Ok(Command::Chart { aggs, by })
    }

    /// Analyse une ou plusieurs sous-recherches entre crochets.
    fn parse_sub_pipelines(&mut self) -> Result<Vec<Pipeline>, ParseError> {
        let mut pipelines = Vec::new();
        while matches!(self.peek(), Tok::LBracket) {
            pipelines.push(self.parse_sub_pipeline()?);
        }
        if pipelines.is_empty() {
            return self.err("sous-recherche attendue entre crochets");
        }
        Ok(pipelines)
    }

    /// Analyse une sous-recherche : `[search ... | stats ...]`.
    ///
    /// Comme chez Splunk, la sous-recherche commence par une recherche.
    fn parse_sub_pipeline(&mut self) -> Result<Pipeline, ParseError> {
        if !matches!(self.peek(), Tok::LBracket) {
            return self.err("« [ » attendu pour une sous-recherche");
        }
        self.idx += 1;
        let mut commands = Vec::new();
        loop {
            if matches!(self.peek(), Tok::Eof) {
                return self.err("« ] » attendu");
            }
            commands.push(self.parse_command()?);
            if matches!(self.peek(), Tok::Pipe) {
                self.idx += 1;
                continue;
            }
            break;
        }
        if !matches!(self.peek(), Tok::RBracket) {
            return self.err("« ] » attendu");
        }
        self.idx += 1;
        if commands.is_empty() {
            return self.err("sous-recherche vide");
        }
        if !matches!(commands[0], Command::Search { .. }) {
            return self.err("une sous-recherche doit commencer par search");
        }
        Ok(Pipeline { commands })
    }

    /// Analyse `tstats <aggs> FROM datamodel=X [WHERE ...] BY ... [span=1h]`.
    fn parse_tstats(&mut self) -> Result<Command, ParseError> {
        let aggs = self.parse_agg_list()?;
        if aggs.is_empty() {
            return self.err("tstats sans agrégation");
        }

        // FROM datamodel=Nom
        let mut from = None;
        if self.eat_ident("from") {
            if self.eat_ident("datamodel") {
                if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                    return self.err("« = » attendu après datamodel");
                }
                self.idx += 1;
                from = Some(self.parse_string()?);
            } else {
                return self.err("seul « FROM datamodel=... » est supported");
            }
        }

        // WHERE ...
        let mut where_terms = Vec::new();
        if self.eat_ident("where") {
            where_terms = self.parse_search_terms()?;
        }

        // BY ...
        let mut by = Vec::new();
        if self.eat_ident("by") {
            by = self.parse_champs();
        }

        // span=1h
        let mut span = None;
        if self.eat_ident("span") {
            if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                return self.err("« = » attendu après span");
            }
            self.idx += 1;
            span = Some(self.parse_string()?);
        }

        Ok(Command::TStats {
            aggs,
            from,
            where_terms,
            by,
            span,
        })
    }

    /// Vrai si les deux jetons courants forment une option de xyseries
    /// (`grouped=`, `sep=` ou `format=`).
    fn is_xyseries_option(&self) -> bool {
        matches!(self.peek(), Tok::Ident(s) if matches!(s.to_ascii_lowercase().as_str(), "grouped" | "sep" | "format"))
            && matches!(
                self.toks.get(self.idx + 1).map(|t| &t.tok),
                Some(Tok::Op(o)) if o == "="
            )
    }

    /// Lit les options de xyseries ; `format=` est accepte et ignore.
    fn parse_xyseries_options(
        &mut self,
        grouped: &mut bool,
        sep: &mut String,
    ) -> Result<(), ParseError> {
        while self.is_xyseries_option() {
            let nom = match self.peek().clone() {
                Tok::Ident(s) => s.to_ascii_lowercase(),
                _ => break,
            };
            self.idx += 2;
            match nom.as_str() {
                "grouped" => *grouped = self.parse_bool()?,
                "sep" => *sep = self.parse_string()?,
                "format" => {
                    let _ = self.parse_string()?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_bool(&mut self) -> Result<bool, ParseError> {
        let texte = self.parse_string()?;
        match texte.to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" => Ok(true),
            "false" | "f" | "0" | "no" => Ok(false),
            autre => Err(ParseError {
                message: format!("booléen attendu, trouvé {autre}"),
                pos: self.pos(),
            }),
        }
    }

    pub(super) fn parse_usize(&mut self) -> Result<usize, ParseError> {
        match self.next() {
            Tok::Num(n, _) if n >= 0.0 => Ok(n as usize),
            other => Err(ParseError {
                message: format!("nombre attendu, trouvé {other:?}"),
                pos: self.pos(),
            }),
        }
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        match self.next() {
            Tok::Str(s) => Ok(s),
            Tok::Ident(s) => Ok(s),
            other => Err(ParseError {
                message: format!("valeur attendue, trouvé {other:?}"),
                pos: self.pos(),
            }),
        }
    }

    /// Valeur d'un parametre : chaine, identifiant ou nombre.
    ///
    /// Le texte d'origine est conserve pour les nombres : « 100 » reste
    /// « 100 » et ne devient pas « 100.0 ».
    fn parse_param(&mut self) -> Result<String, ParseError> {
        match self.next() {
            Tok::Str(s) => Ok(s),
            Tok::Ident(s) => Ok(s),
            Tok::Num(_, s) => Ok(s),
            other => Err(ParseError {
                message: format!("valeur attendue, trouvé {other:?}"),
                pos: self.pos(),
            }),
        }
    }

    /// Analyse `regex <champ>="<motif>"`.
    ///
    /// La forme historique `regex <champ> max <motif>` est acceptee, ainsi que
    /// l'option `max=N` de Splunk : elle n'a pas d'effet ici, `regex` filtrant
    /// les evenements au lieu d'extraire les correspondances.
    fn parse_regex(&mut self) -> Result<Command, ParseError> {
        // L'option « max=N » peut preceder le champ.
        if self.mange_ident("max") && self.est_egal(self.idx + 1) {
            self.idx += 2;
            let _ = self.parse_usize()?;
        }
        let field = self.field_name().ok_or_else(|| ParseError {
            message: "champ attendu".into(),
            pos: self.pos(),
        })?;
        // « regex <champ> max <motif> » : la forme historique.
        let historique = self.mange_ident("max") && !self.est_egal(self.idx + 1);
        if historique {
            self.idx += 1;
        } else if matches!(self.peek(), Tok::Op(ref o) if o == "=") {
            // Le motif est colle au champ : « regex status="^2" ».
            self.idx += 1;
        }
        let pattern = self.parse_string()?;
        Ok(Command::Regex { field, pattern })
    }

    /// Analyse `fields <champs>` et `fields - <champs>`.
    ///
    /// Le signe « - » retire les champs au lieu de les garder.
    fn parse_fields(&mut self) -> Result<Command, ParseError> {
        let mut retrait = false;
        if matches!(self.peek(), Tok::Op(ref o) if o == "-") {
            self.idx += 1;
            retrait = true;
        }
        let champs = self.parse_field_list()?;
        if retrait {
            Ok(Command::Fields {
                keep: Vec::new(),
                remove: champs,
            })
        } else {
            Ok(Command::Fields {
                keep: champs,
                remove: Vec::new(),
            })
        }
    }

    fn parse_field_list(&mut self) -> Result<Vec<String>, ParseError> {
        let fields = self.parse_champs();
        if fields.is_empty() {
            return self.err("liste de champs vide");
        }
        Ok(fields)
    }

    /// Lit une liste de champs.
    ///
    /// Les champs peuvent se suivre sans virgule, comme chez Splunk :
    /// `by host source`. La liste s'arrete sur un mot cle qui introduit la
    /// suite de la commande (« where », « span », « limit », « as »).
    fn parse_champs(&mut self) -> Vec<String> {
        let mut champs = Vec::new();
        loop {
            match self.field_name() {
                Some(f) => champs.push(f),
                None => break,
            }
            if matches!(self.peek(), Tok::Comma) {
                self.idx += 1;
                continue;
            }
            if self.est_mot_de_clause() {
                break;
            }
            if matches!(self.peek(), Tok::Ident(_)) {
                continue;
            }
            break;
        }
        champs
    }

    /// Vrai si le jeton situe a l'index donne est l'operateur « = ».
    fn est_egal(&self, index: usize) -> bool {
        match self.toks.get(index).map(|t| &t.tok) {
            Some(Tok::Op(o)) => o == "=",
            _ => false,
        }
    }

    /// Vrai si le jeton courant est un mot cle qui introduit la suite de la
    /// commande.
    fn est_mot_de_clause(&self) -> bool {
        match self.peek() {
            Tok::Ident(s) => matches!(
                s.to_ascii_lowercase().as_str(),
                "where" | "span" | "limit" | "as" | "from"
            ),
            _ => false,
        }
    }

    fn parse_rename(&mut self) -> Result<Vec<(String, String)>, ParseError> {
        let mut out = Vec::new();
        loop {
            let from = match self.field_name() {
                Some(f) => f,
                None => break,
            };
            self.expect_ident("as")?;
            let to = match self.field_name() {
                Some(f) => f,
                None => return self.err("nom de champ cible attendu"),
            };
            out.push((from, to));
            if matches!(self.peek(), Tok::Comma) {
                self.idx += 1;
            } else {
                break;
            }
        }
        Ok(out)
    }

    fn parse_eval(&mut self) -> Result<Vec<(String, Expr)>, ParseError> {
        let mut out = Vec::new();
        loop {
            let name = match self.field_name() {
                Some(f) => f,
                None => break,
            };
            if !matches!(self.peek(), Tok::Op(ref o) if o == "=") {
                return self.err("« = » attendu dans eval");
            }
            self.idx += 1;
            let expr = self.parse_expr()?;
            out.push((name, expr));
            if matches!(self.peek(), Tok::Comma) {
                self.idx += 1;
            } else {
                break;
            }
        }
        Ok(out)
    }

    /// Analyse une liste d agregations separees par des virgules.
    ///
    /// Le champ d une agregation peut etre donne sans parentheses
    /// (`stats sum bytes`, dialecte d origine) ou avec (`stats sum(bytes)`,
    /// syntaxe de Splunk).
    fn parse_agg_list(&mut self) -> Result<Vec<(String, AggOp, Option<String>)>, ParseError> {
        let mut aggs = Vec::new();
        loop {
            // stats count BY x  |  stats avg(y) AS z BY x
            let fname = match self.field_name() {
                Some(f) => f.to_ascii_lowercase(),
                None => break,
            };
            let (op, field) = match fname.as_str() {
                "count" => {
                    // `count` compte les evenements ; `count(champ)` ne compte
                    // que ceux dont le champ est renseigne.
                    let champ = if matches!(self.peek(), Tok::LParen) {
                        Some(self.parse_agg_field()?)
                    } else {
                        None
                    };
                    (AggOp::Count, champ)
                }
                "sum" | "avg" | "min" | "max" | "values" | "distinct" | "dc" => {
                    let arg = self.parse_agg_field()?;
                    let op = match fname.as_str() {
                        "sum" => AggOp::Sum,
                        "avg" => AggOp::Avg,
                        "min" => AggOp::Min,
                        "max" => AggOp::Max,
                        "values" => AggOp::Values,
                        "distinct" => AggOp::Distinct,
                        _ => AggOp::Dc,
                    };
                    (op, Some(arg))
                }
                _ => return self.err(&format!("agrégation inconnue « {fname} »")),
            };
            let mut alias = fname.clone();
            if self.eat_ident("as") {
                alias = self.field_name().ok_or_else(|| ParseError {
                    message: "alias attendu".into(),
                    pos: self.pos(),
                })?;
            }
            aggs.push((alias, op, field));
            if matches!(self.peek(), Tok::Comma) {
                self.idx += 1;
                continue;
            }
            // Une agregation suivante peut etre donnee sans virgule, comme
            // dans `streamstats count sum(duree)`.
            if let Tok::Ident(s) = self.peek() {
                let suivant = s.to_ascii_lowercase();
                if matches!(
                    suivant.as_str(),
                    "count" | "sum" | "avg" | "min" | "max" | "values" | "distinct" | "dc"
                ) {
                    continue;
                }
            }
            break;
        }
        Ok(aggs)
    }

    /// Champ d une agregation : `bytes` ou `(bytes)`.
    fn parse_agg_field(&mut self) -> Result<String, ParseError> {
        if matches!(self.peek(), Tok::LParen) {
            self.idx += 1;
            let champ = match self.next() {
                Tok::Ident(s) => s,
                Tok::Str(s) => s,
                other => {
                    return Err(ParseError {
                        message: format!("champ attendu, trouvé {other:?}"),
                        pos: self.pos(),
                    })
                }
            };
            if !matches!(self.peek(), Tok::RParen) {
                return self.err("« ) » attendu");
            }
            self.idx += 1;
            return Ok(champ);
        }
        match self.next() {
            Tok::Ident(s) => Ok(s),
            Tok::Str(s) => Ok(s),
            other => Err(ParseError {
                message: format!("champ attendu, trouvé {other:?}"),
                pos: self.pos(),
            }),
        }
    }

    fn parse_stats(&mut self) -> Result<Command, ParseError> {
        let aggs = self.parse_agg_list()?;
        if aggs.is_empty() {
            return self.err("stats sans agrégation");
        }
        // La clause WHERE peut se placer avant ou apres le regroupement.
        let mut where_terms = None;
        if self.eat_ident("where") {
            where_terms = Some(self.parse_search_terms()?);
        }
        let mut by = Vec::new();
        if self.eat_ident("by") {
            by = self.parse_champs();
        }
        if where_terms.is_none() && self.eat_ident("where") {
            where_terms = Some(self.parse_search_terms()?);
        }
        Ok(Command::Stats {
            aggs,
            by,
            where_terms,
        })
    }

    fn parse_sort(&mut self) -> Result<Command, ParseError> {
        let mut fields = Vec::new();
        let mut limit = None;
        loop {
            // « sort -champ » : le signe demande un tri decroissant.
            let mut dir = SortDir::Asc;
            let signe = matches!(self.peek(), Tok::Op(ref o) if o == "-");
            if signe {
                self.idx += 1;
                dir = SortDir::Desc;
            }
            let mut name = match self.field_name() {
                Some(f) => f,
                None => {
                    if signe {
                        return self.err("champ de tri attendu");
                    }
                    break;
                }
            };
            if self.eat_ident("desc") {
                dir = SortDir::Desc;
            } else {
                self.eat_ident("asc");
            }
            // "sort by field" : le "by" initial est ignoré
            if name.eq_ignore_ascii_case("by") {
                name = match self.field_name() {
                    Some(f) => f,
                    None => return self.err("champ de tri attendu"),
                };
                if self.eat_ident("desc") {
                    dir = SortDir::Desc;
                } else {
                    self.eat_ident("asc");
                }
            }
            fields.push((name, dir));
            if matches!(self.peek(), Tok::Comma) {
                self.idx += 1;
                continue;
            }
            break;
        }
        if self.eat_ident("limit") {
            limit = Some(self.parse_usize()?);
        }
        Ok(Command::Sort { fields, limit })
    }

    fn parse_search_terms(&mut self) -> Result<Vec<SearchTerm>, ParseError> {
        let mut terms = Vec::new();
        // Un OR ouvre un nouveau groupe : dans un groupe les termes sont
        // cumules (ET), les groupes sont cumules entre eux (OU).
        let mut group = 0usize;
        loop {
            // connective booléen
            if let Tok::Ident(s) = self.peek().clone() {
                let low = s.to_ascii_lowercase();
                if low == "or" {
                    self.idx += 1;
                    group += 1;
                    continue;
                }
                if low == "and" {
                    self.idx += 1;
                    continue;
                }
                // Un mot-clé qui introduit la suite de la commande arrete
                // la liste des termes, sauf s'il est suivi d'un operateur
                // (le champ pourrait s'appeler « by »).
                if matches!(low.as_str(), "by" | "span" | "from" | "where" | "as")
                    && !matches!(
                        self.toks.get(self.idx + 1).map(|t| &t.tok),
                        Some(Tok::Op(_))
                    )
                {
                    break;
                }
            }
            if matches!(self.peek(), Tok::LParen) {
                terms.extend(self.parse_index_list(group)?);
            } else {
                let (field, op, value) = self.parse_term()?;
                terms.push(SearchTerm {
                    field,
                    op,
                    value,
                    group,
                });
            }
            // Un terme suivant (eventuellement precede d'un connective) marque
            // la suite de la recherche ; seul un autre type de jeton l'arrete.
            let is_next_term = matches!(
                self.peek(),
                Tok::Ident(_) | Tok::Num(_, _) | Tok::Str(_) | Tok::LParen
            );
            if !is_next_term {
                break;
            }
        }
        Ok(terms)
    }

    fn parse_term(&mut self) -> Result<(Option<String>, TermOp, String), ParseError> {
        // champ opérateur valeur
        if let Tok::Ident(name) = self.peek().clone() {
            let after = self.toks.get(self.idx + 1).map(|t| t.tok.clone());
            if let Some(Tok::Op(op)) = after {
                let op = match op.as_str() {
                    "=" => Some(TermOp::Eq),
                    "==" => Some(TermOp::Eq),
                    "!=" => Some(TermOp::Ne),
                    "<>" => Some(TermOp::Ne),
                    ">" => Some(TermOp::Gt),
                    ">=" => Some(TermOp::Ge),
                    "<" => Some(TermOp::Lt),
                    "<=" => Some(TermOp::Le),
                    _ => None,
                };
                if let Some(op) = op {
                    self.idx += 2;
                    let value = self.parse_term_value()?;
                    return Ok((Some(name), op, value));
                }
            }
        }
        // terme nu
        let value = self.parse_term_value()?;
        Ok((None, TermOp::Keyword, value))
    }

    /// Analyse la valeur d'un terme de recherche.
    ///
    /// Une valeur peut contenir « / » : c'est le separateur de l'operateur
    /// de division, mais dans une URI, un chemin ou une version il fait
    /// partie de la valeur. On continue donc tant que le jeton suivant est
    /// un « / ».
    ///
    /// Une valeur peut aussi contenir des **jokers** (`*` et `?`) : ils
    /// appartiennent a la valeur, pas a l'operateur. `err*` designe tous
    /// les mots qui commencent par « err ».
    fn parse_term_value(&mut self) -> Result<String, ParseError> {
        let mut out = String::new();
        // Premier morceau : obligatoire.
        match self.next() {
            Tok::Str(s) => out.push_str(&s),
            Tok::Ident(s) => out.push_str(&s),
            Tok::Num(_, texte) => out.push_str(&texte),
            Tok::Op(ref o) if o == "/" => {
                out.push('/');
                // Le separateur est suivi de la piece suivante.
                match self.next() {
                    Tok::Str(s) => out.push_str(&s),
                    Tok::Ident(s) => out.push_str(&s),
                    Tok::Num(_, texte) => out.push_str(&texte),
                    other => {
                        return Err(ParseError {
                            message: format!("valeur attendue, trouvé {other:?}"),
                            pos: self.pos(),
                        })
                    }
                }
            }
            Tok::Op(ref o) if o == "*" || o == "?" => {
                out.push_str(o);
                // Un joker peut etre suivi d'un mot : « *err ».
                if let Tok::Ident(s) = self.peek().clone() {
                    self.idx += 1;
                    out.push_str(&s);
                }
            }
            Tok::Op(ref o) if (o == "-" || o == "+") && out.is_empty() => {
                // Un signe en tete de valeur : une duree relative
                // (« -1h ») ou un epoch negatif.
                out.push_str(o);
                match self.next() {
                    Tok::Str(s) => out.push_str(&s),
                    Tok::Ident(s) => out.push_str(&s),
                    Tok::Num(_, texte) => out.push_str(&texte),
                    other => {
                        return Err(ParseError {
                            message: format!("valeur attendue, trouvé {other:?}"),
                            pos: self.pos(),
                        })
                    }
                }
            }
            other => {
                return Err(ParseError {
                    message: format!("valeur attendue, trouvé {other:?}"),
                    pos: self.pos(),
                })
            }
        }
        // Pieces suivantes : un separateur « / » ou un joker.
        loop {
            match self.peek().clone() {
                Tok::Op(ref o) if o == "/" => {
                    self.idx += 1;
                    out.push('/');
                    match self.next() {
                        Tok::Str(s) => out.push_str(&s),
                        Tok::Ident(s) => out.push_str(&s),
                        Tok::Num(_, texte) => out.push_str(&texte),
                        other => {
                            return Err(ParseError {
                                message: format!("valeur attendue, trouvé {other:?}"),
                                pos: self.pos(),
                            })
                        }
                    }
                }
                Tok::Op(ref o) if o == "*" || o == "?" => {
                    self.idx += 1;
                    out.push_str(o);
                    // Un joker peut etre suivi d'un mot : « err*ur ».
                    if let Tok::Ident(s) = self.peek().clone() {
                        self.idx += 1;
                        out.push_str(&s);
                    }
                }
                _ => break,
            }
        }
        Ok(out)
    }

    // ---- expressions ----

    pub(super) fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_and()?;
        loop {
            if self.eat_ident("or") {
                let right = self.parse_and()?;
                left = Expr::Bin(BinOp::Or, Box::new(left), Box::new(right));
            } else if self.eat_ident("xor") {
                let right = self.parse_and()?;
                left = Expr::Bin(BinOp::Xor, Box::new(left), Box::new(right));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_not()?;
        while self.eat_ident("and") {
            let right = self.parse_not()?;
            left = Expr::Bin(BinOp::And, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, ParseError> {
        if self.eat_ident("not") {
            let inner = self.parse_not()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_add()?;
        // Predicats SPL2 : LIKE, IN, BETWEEN et IS NULL, traduits vers les
        // operateurs et fonctions de l'evaluateur existant.
        loop {
            if self.eat_ident("like") {
                let right = self.parse_add()?;
                left = Expr::Call("like".to_string(), vec![left, right]);
                continue;
            }
            if self.est_ident_a(0, "not") && self.est_ident_a(1, "like") {
                self.idx += 2;
                let right = self.parse_add()?;
                left = Expr::Not(Box::new(Expr::Call("like".to_string(), vec![left, right])));
                continue;
            }
            if self.eat_ident("in") {
                left = self.parse_in_list(left, false)?;
                continue;
            }
            if self.est_ident_a(0, "not") && self.est_ident_a(1, "in") {
                self.idx += 2;
                left = self.parse_in_list(left, true)?;
                continue;
            }
            if self.eat_ident("between") {
                left = self.parse_between(left, false)?;
                continue;
            }
            if self.est_ident_a(0, "not") && self.est_ident_a(1, "between") {
                self.idx += 2;
                left = self.parse_between(left, true)?;
                continue;
            }
            if self.eat_ident("is") {
                let negue = self.eat_ident("not");
                if !self.eat_ident("null") {
                    return self.err("NULL attendu apres IS");
                }
                let appel = Expr::Call("isnull".to_string(), vec![left]);
                left = if negue {
                    Expr::Not(Box::new(appel))
                } else {
                    appel
                };
                continue;
            }
            break;
        }
        let op = match self.peek().clone() {
            Tok::Op(o) => match o.as_str() {
                "=" | "==" => Some(BinOp::Eq),
                "!=" | "<>" => Some(BinOp::Ne),
                ">" => Some(BinOp::Gt),
                ">=" => Some(BinOp::Ge),
                "<" => Some(BinOp::Lt),
                "<=" => Some(BinOp::Le),
                _ => None,
            },
            _ => None,
        };
        match op {
            Some(op) => {
                self.idx += 1;
                let right = self.parse_add()?;
                Ok(Expr::Bin(op, Box::new(left), Box::new(right)))
            }
            None => Ok(left),
        }
    }

    /// Liste de valeurs d'un predicat IN : `x IN (a, b)` devient
    /// `x = a OR x = b` ; NOT IN enveloppe le resultat dans NOT.
    fn parse_in_list(&mut self, left: Expr, negue: bool) -> Result<Expr, ParseError> {
        if !matches!(self.peek(), Tok::LParen) {
            return self.err("« ( » attendu apres IN");
        }
        self.idx += 1;
        if self.est_ident_a(0, "select") {
            return self.err("sous-requete IN non prise en charge");
        }
        let mut combine: Option<Expr> = None;
        if !matches!(self.peek(), Tok::RParen) {
            loop {
                let item = self.parse_add()?;
                let comparaison = Expr::Bin(BinOp::Eq, Box::new(left.clone()), Box::new(item));
                combine = Some(match combine {
                    Some(prev) => Expr::Bin(BinOp::Or, Box::new(prev), Box::new(comparaison)),
                    None => comparaison,
                });
                if matches!(self.peek(), Tok::Comma) {
                    self.idx += 1;
                    continue;
                }
                break;
            }
        }
        if !matches!(self.peek(), Tok::RParen) {
            return self.err("« ) » attendu apres IN");
        }
        self.idx += 1;
        let Some(expr) = combine else {
            return self.err("liste IN vide");
        };
        if negue {
            Ok(Expr::Not(Box::new(expr)))
        } else {
            Ok(expr)
        }
    }

    /// Predicat `x BETWEEN a AND b` : `x >= a AND x <= b`.
    fn parse_between(&mut self, left: Expr, negue: bool) -> Result<Expr, ParseError> {
        let bas = self.parse_add()?;
        if !self.eat_ident("and") {
            return self.err("AND attendu dans BETWEEN");
        }
        let haut = self.parse_add()?;
        let borne_basse = Expr::Bin(BinOp::Ge, Box::new(left.clone()), Box::new(bas));
        let borne_haute = Expr::Bin(BinOp::Le, Box::new(left), Box::new(haut));
        let entre = Expr::Bin(BinOp::And, Box::new(borne_basse), Box::new(borne_haute));
        if negue {
            Ok(Expr::Not(Box::new(entre)))
        } else {
            Ok(entre)
        }
    }

    fn parse_add(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek().clone() {
                Tok::Op(o) if o == "+" => BinOp::Add,
                Tok::Op(o) if o == "-" => BinOp::Sub,
                _ => break,
            };
            self.idx += 1;
            let right = self.parse_mul()?;
            left = Expr::Bin(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek().clone() {
                Tok::Op(o) if o == "*" => BinOp::Mul,
                Tok::Op(o) if o == "/" => BinOp::Div,
                Tok::Op(o) if o == "%" => BinOp::Mod,
                _ => break,
            };
            self.idx += 1;
            let right = self.parse_unary()?;
            left = Expr::Bin(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, ParseError> {
        if let Tok::Op(o) = self.peek().clone() {
            if o == "-" {
                self.idx += 1;
                let inner = self.parse_unary()?;
                return Ok(Expr::Neg(Box::new(inner)));
            }
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, ParseError> {
        match self.peek().clone() {
            Tok::Num(n, _) => {
                self.idx += 1;
                Ok(Expr::Num(n))
            }
            Tok::Str(s) => {
                self.idx += 1;
                Ok(Expr::Str(s))
            }
            Tok::LParen => {
                self.idx += 1;
                let e = self.parse_expr()?;
                if !matches!(self.peek(), Tok::RParen) {
                    return self.err("« ) » attendu");
                }
                self.idx += 1;
                Ok(e)
            }
            Tok::Ident(name) => {
                let low = name.to_ascii_lowercase();
                if low == "true" {
                    self.idx += 1;
                    return Ok(Expr::Bool(true));
                }
                if low == "false" {
                    self.idx += 1;
                    return Ok(Expr::Bool(false));
                }
                if low == "null" {
                    self.idx += 1;
                    return Ok(Expr::Null);
                }
                let next_is_lparen = matches!(
                    self.toks.get(self.idx + 1).map(|t| t.tok.clone()),
                    Some(Tok::LParen)
                );
                // CASE SQL : CASE [base] WHEN cond THEN val ... [ELSE val] END.
                // La fonction SPL case(...) reste reconnue quand « ( » suit.
                if low == "case" && !next_is_lparen {
                    return self.parse_case_sql();
                }
                // appel de fonction si "(" suit
                if next_is_lparen {
                    self.idx += 2;
                    // count(*) : agregation sans champ (utile dans HAVING).
                    if low == "count"
                        && matches!(self.peek(), Tok::Op(o) if o == "*")
                        && matches!(
                            self.toks.get(self.idx + 1).map(|t| &t.tok),
                            Some(Tok::RParen)
                        )
                    {
                        self.idx += 2;
                        return Ok(Expr::Call(low, Vec::new()));
                    }
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Tok::RParen) {
                        loop {
                            args.push(self.parse_expr()?);
                            if matches!(self.peek(), Tok::Comma) {
                                self.idx += 1;
                                continue;
                            }
                            break;
                        }
                    }
                    if !matches!(self.peek(), Tok::RParen) {
                        return self.err("« ) » attendu");
                    }
                    self.idx += 1;
                    return Ok(Expr::Call(low, args));
                }
                self.idx += 1;
                Ok(Expr::Field(name))
            }
            other => Err(ParseError {
                message: format!("expression inattendue {other:?}"),
                pos: self.pos(),
            }),
        }
    }

    /// Forme SQL de CASE : recherchee (`CASE WHEN c THEN v ...`) ou simple
    /// (`CASE expr WHEN v THEN r ...`), traduite en appels `if` imbriques.
    fn parse_case_sql(&mut self) -> Result<Expr, ParseError> {
        // Le jeton courant est le mot-cle CASE.
        self.idx += 1;
        let base = if self.est_ident_a(0, "when") {
            None
        } else {
            Some(self.parse_expr()?)
        };
        let mut branches: Vec<(Expr, Expr)> = Vec::new();
        while self.eat_ident("when") {
            let condition = self.parse_expr()?;
            if !self.eat_ident("then") {
                return self.err("THEN attendu dans CASE");
            }
            let valeur = self.parse_expr()?;
            let condition = match &base {
                Some(base) => Expr::Bin(BinOp::Eq, Box::new(base.clone()), Box::new(condition)),
                None => condition,
            };
            branches.push((condition, valeur));
        }
        if branches.is_empty() {
            return self.err("WHEN attendu dans CASE");
        }
        let defaut = if self.eat_ident("else") {
            self.parse_expr()?
        } else {
            Expr::Null
        };
        if !self.eat_ident("end") {
            return self.err("END attendu dans CASE");
        }
        let mut expr = defaut;
        for (condition, valeur) in branches.into_iter().rev() {
            expr = Expr::Call("if".to_string(), vec![condition, valeur, expr]);
        }
        Ok(expr)
    }
}

/// Parse un pipeline SPL complet.
///
/// Une requete qui commence par `SELECT` est lue comme la forme SQL de SPL2
/// (voir `sql2`) puis traduite en pipeline interne.
pub fn parse(input: &str) -> Result<Pipeline, ParseError> {
    let toks = lex(input).map_err(|message| ParseError { message, pos: 0 })?;
    let commence_select = matches!(
        toks.first().map(|t| &t.tok),
        Some(Tok::Ident(s)) if s.eq_ignore_ascii_case("select")
    );
    if commence_select {
        return super::sql2::parse_select(toks);
    }
    let mut p = Parser::depuis(toks);
    p.parse_pipeline()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_search_and_stats() {
        let p = parse("search index=main error | stats count by host").unwrap();
        assert_eq!(p.commands.len(), 2);
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms.len(), 2);
                assert_eq!(terms[0].field.as_deref(), Some("index"));
            }
            _ => panic!(),
        }
        match &p.commands[1] {
            Command::Stats { by, .. } => assert_eq!(by, &vec!["host".to_string()]),
            _ => panic!(),
        }
    }

    #[test]
    fn un_terme_numerique_suit_un_filtre() {
        let p = parse("search index=main 401").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms.len(), 2, "le filtre et le terme sont lus");
                assert_eq!(terms[0].field.as_deref(), Some("index"));
                assert_eq!(terms[1].value, "401");
                assert!(terms[1].field.is_none());
            }
            _ => panic!(),
        }
    }

    #[test]
    fn parses_eval_with_expression() {
        let p = parse("| eval x = len(status) + 1").unwrap();
        match &p.commands[0] {
            Command::Eval { assignments } => {
                assert_eq!(assignments.len(), 1);
                assert!(matches!(assignments[0].1, Expr::Bin(BinOp::Add, _, _)));
            }
            _ => panic!(),
        }
    }

    #[test]
    fn une_valeur_peut_tenir_un_chemin() {
        let p = crate::spl::parse("search uri=/page2").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms.len(), 1);
                assert_eq!(terms[0].field.as_deref(), Some("uri"));
                assert_eq!(terms[0].value, "/page2");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn une_valeur_peut_tenir_un_chemin_et_un_nom() {
        let p = crate::spl::parse("search agent=Mozilla/5.0").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms[0].value, "Mozilla/5.0");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn parses_bin() {
        let p = parse("search index=main | bin _time span=1h").unwrap();
        match &p.commands[1] {
            Command::Bin { field, span } => {
                assert_eq!(field, "_time");
                assert_eq!(span, "1h");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Le pas numerique est conserve dans son texte d'origine.
        let p = parse("search index=main | bin taille span=100").unwrap();
        match &p.commands[1] {
            Command::Bin { field, span } => {
                assert_eq!(field, "taille");
                assert_eq!(span, "100");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Le pas peut preceder le champ.
        let p = parse("search index=main | bin span=1h _time").unwrap();
        assert!(matches!(p.commands[1], Command::Bin { .. }));
        // Sans span, la commande est incomplete.
        assert!(parse("search index=main | bin taille").is_err());
    }

    #[test]
    fn parses_streamstats_avec_fenetre() {
        let p = parse("search index=main | streamstats window=5 count by host").unwrap();
        match &p.commands[1] {
            Command::StreamStats { aggs, by, window } => {
                assert_eq!(aggs[0].0, "count");
                assert_eq!(by, &["host".to_string()]);
                assert_eq!(*window, Some(Fenetre::Evenements(5)));
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        let p = parse("search index=main | streamstats time_window=1h count").unwrap();
        match &p.commands[1] {
            Command::StreamStats { window, .. } => {
                assert_eq!(*window, Some(Fenetre::Duree(3_600_000)));
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Sans fenetre, le cumul reste global.
        let p = parse("search index=main | streamstats count").unwrap();
        match &p.commands[1] {
            Command::StreamStats { window, .. } => assert!(window.is_none()),
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn parses_les_formes_de_regex() {
        // La forme standard : le motif est colle au champ.
        let p = parse("search x | regex status=\"^2\"").unwrap();
        match &p.commands[1] {
            Command::Regex { field, pattern } => {
                assert_eq!(field, "status");
                assert_eq!(pattern, "^2");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // La forme historique.
        let p = parse("search x | regex status max \"^2\"").unwrap();
        match &p.commands[1] {
            Command::Regex { field, pattern } => {
                assert_eq!(field, "status");
                assert_eq!(pattern, "^2");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // L'option « max=N » est acceptee.
        let p = parse("search x | regex max=10 status=\"^2\"").unwrap();
        match &p.commands[1] {
            Command::Regex { field, pattern } => {
                assert_eq!(field, "status");
                assert_eq!(pattern, "^2");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn plusieurs_champs_se_suivent_sans_virgule() {
        // « by host source » : les deux champs sont regroupes.
        let p = parse("search x | stats count by host source").unwrap();
        match &p.commands[1] {
            Command::Stats { by, .. } => {
                assert_eq!(by, &["host".to_string(), "source".to_string()]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // « fields a b » garde les deux champs.
        let p = parse("search x | fields a b").unwrap();
        match &p.commands[1] {
            Command::Fields { keep, .. } => {
                assert_eq!(keep, &["a".to_string(), "b".to_string()]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Une clause WHERE arrete la liste des champs.
        let p = parse("search x | stats count by host where status=200").unwrap();
        match &p.commands[1] {
            Command::Stats {
                by, where_terms, ..
            } => {
                assert_eq!(by, &["host".to_string()]);
                assert!(where_terms.is_some());
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn parses_les_idiomes_de_tri_et_de_champs() {
        // « fields - champ » retire le champ.
        let p = parse("search x | fields - status uri").unwrap();
        match &p.commands[1] {
            Command::Fields { keep, remove } => {
                assert!(keep.is_empty());
                assert_eq!(remove, &["status".to_string(), "uri".to_string()]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Sans signe, les champs sont gardes.
        let p = parse("search x | fields status").unwrap();
        match &p.commands[1] {
            Command::Fields { keep, remove } => {
                assert_eq!(keep, &["status".to_string()]);
                assert!(remove.is_empty());
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // « sort -champ » trie en decroissant.
        let p = parse("search x | sort -count").unwrap();
        match &p.commands[1] {
            Command::Sort { fields, .. } => {
                assert_eq!(fields.len(), 1);
                assert_eq!(fields[0].0, "count");
                assert_eq!(fields[0].1, SortDir::Desc);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Le sens explicite reste compris.
        let p = parse("search x | sort count desc").unwrap();
        match &p.commands[1] {
            Command::Sort { fields, .. } => assert_eq!(fields[0].1, SortDir::Desc),
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn parses_stats_avec_where() {
        // La clause WHERE peut se placer avant le regroupement.
        let p = parse("search x | stats count WHERE status=200").unwrap();
        match &p.commands[1] {
            Command::Stats {
                aggs,
                by,
                where_terms,
            } => {
                assert_eq!(aggs.len(), 1);
                assert!(by.is_empty());
                let termes = where_terms.as_ref().expect("clause where");
                assert_eq!(termes.len(), 1);
                assert_eq!(termes[0].field.as_deref(), Some("status"));
                assert_eq!(termes[0].value, "200");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Ou apres.
        let p = parse("search x | stats count by host WHERE status=200").unwrap();
        match &p.commands[1] {
            Command::Stats {
                by, where_terms, ..
            } => {
                assert_eq!(by, &["host".to_string()]);
                assert!(where_terms.is_some());
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Sans clause, le regroupement reste intact.
        let p = parse("search x | stats count by host").unwrap();
        match &p.commands[1] {
            Command::Stats {
                by, where_terms, ..
            } => {
                assert_eq!(by, &["host".to_string()]);
                assert!(where_terms.is_none());
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn parses_les_jokers() {
        // Un terme plein texte a joker.
        let p = parse("search err*").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms.len(), 1);
                assert_eq!(terms[0].value, "err*");
                assert!(terms[0].field.is_none());
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Un joker sur un champ.
        let p = parse("search status=2*").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms[0].field.as_deref(), Some("status"));
                assert_eq!(terms[0].value, "2*");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Un joker en debut de valeur, et un joker au milieu d'un mot.
        let p = parse("search *err").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => assert_eq!(terms[0].value, "*err"),
            other => panic!("commande inattendue : {other:?}"),
        }
        let p = parse("search err*ur").unwrap();
        match &p.commands[0] {
            Command::Search { terms } => assert_eq!(terms[0].value, "err*ur"),
            other => panic!("commande inattendue : {other:?}"),
        }
        // La multiplication de `eval` n'est pas un joker.
        let p = parse("search index=main | eval x = 2 * 3").unwrap();
        assert!(matches!(p.commands[1], Command::Eval { .. }));
    }

    #[test]
    fn parses_map() {
        let p = parse("search x | map host over [search y | stats count by host]").unwrap();
        match &p.commands[1] {
            Command::Map { field, pipeline } => {
                assert_eq!(field, "host");
                assert_eq!(pipeline.commands.len(), 2);
            }
            autre => panic!("commande inattendue : {autre:?}"),
        }
        // « over » est obligatoire.
        assert!(parse("search x | map host [search y]").is_err());
    }

    #[test]
    fn parses_gentimes() {
        let p = parse("search x | gentimes start=0 end=7200 span=1h").unwrap();
        match &p.commands[1] {
            Command::GenTimes { start, end, span } => {
                assert_eq!(start.as_deref(), Some("0"));
                assert_eq!(end.as_deref(), Some("7200"));
                assert_eq!(span.as_deref(), Some("1h"));
            }
            autre => panic!("commande inattendue : {autre:?}"),
        }
        // « increment » est un synonyme de « span ».
        let p = parse("search x | gentimes increment=30m").unwrap();
        match &p.commands[1] {
            Command::GenTimes { span, .. } => assert_eq!(span.as_deref(), Some("30m")),
            autre => panic!("commande inattendue : {autre:?}"),
        }
    }

    #[test]
    fn parses_timechart() {
        let p = parse("search index=main | timechart span=1h count by host").unwrap();
        match &p.commands[1] {
            Command::TimeChart {
                aggs,
                by,
                span,
                limit,
                ..
            } => {
                assert_eq!(aggs[0].0, "count");
                assert_eq!(by, &["host".to_string()]);
                assert_eq!(span, "1h");
                assert!(limit.is_none());
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Le nom de colonne reprend celui de Splunk.
        let p = parse("search index=main | timechart span=5m sum(bytes)").unwrap();
        match &p.commands[1] {
            Command::TimeChart { aggs, .. } => assert_eq!(aggs[0].0, "sum(bytes)"),
            other => panic!("commande inattendue : {other:?}"),
        }
        // L agregation est facultative.
        let p = parse("search index=main | timechart span=1h by host").unwrap();
        match &p.commands[1] {
            Command::TimeChart { aggs, by, .. } => {
                assert_eq!(aggs[0].0, "count");
                assert_eq!(by, &["host".to_string()]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        // Sans span, le pas est choisi d apres la periode, comme Splunk.
        let p = parse("search index=main | timechart bins=100 count by host").unwrap();
        match &p.commands[1] {
            Command::TimeChart { span, bins, .. } => {
                assert!(span.is_empty());
                assert_eq!(*bins, Some(100));
            }
            other => panic!("commande inattendue : {other:?}"),
        }
    }

    #[test]
    fn parses_les_formes_splunk_des_clients_web() {
        parse("search (index=demo OR index=podman) | stats count by host").unwrap();
        parse("search x | rex \"for (?<user>\\S+) from\" | top limit=10 user").unwrap();
        let p = parse("| metadata type=hosts index=* | fields host").unwrap();
        assert!(matches!(p.commands[0], Command::Metadata { .. }));
        // Seule une liste d index se met entre parentheses.
        assert!(parse("search (host=a OR host=b)").is_err());
    }

    #[test]
    fn rejects_unknown_command() {
        assert!(parse("| frobnicate x").is_err());
    }

    #[test]
    fn parses_la_forme_sql_spl2() {
        let p = parse(
            "SELECT host, count(*) AS n FROM main WHERE status = '404' GROUP BY host ORDER BY n DESC LIMIT 5",
        )
        .unwrap();
        assert_eq!(p.commands.len(), 6);
        match &p.commands[0] {
            Command::Search { terms } => {
                assert_eq!(terms[0].field.as_deref(), Some("index"));
                assert_eq!(terms[0].value, "main");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        assert!(matches!(p.commands[1], Command::Where(_)));
        match &p.commands[2] {
            Command::Stats { aggs, by, .. } => {
                assert_eq!(aggs, &vec![("n".to_string(), AggOp::Count, None)]);
                assert_eq!(by, &vec!["host".to_string()]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        match &p.commands[3] {
            Command::Sort { fields, .. } => {
                assert_eq!(fields, &vec![("n".to_string(), SortDir::Desc)]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        match &p.commands[4] {
            Command::Fields { keep, .. } => {
                assert_eq!(keep, &vec!["host".to_string(), "n".to_string()]);
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        assert!(matches!(
            p.commands[5],
            Command::Head {
                count: 5,
                offset: 0
            }
        ));
    }

    #[test]
    fn parses_distinct_span_et_offset_sql2() {
        let p = parse("SELECT DISTINCT host FROM main ORDER BY host LIMIT 2 OFFSET 1").unwrap();
        assert!(
            matches!(&p.commands[1], Command::Stats { by, .. } if by == &vec!["host".to_string()])
        );
        assert!(matches!(
            p.commands.last(),
            Some(Command::Head {
                count: 2,
                offset: 1
            })
        ));

        let p = parse("SELECT count(*) AS n FROM main GROUP BY SPAN(_time, 1h)").unwrap();
        match &p.commands[1] {
            Command::Bin { field, span } => {
                assert_eq!(field, "_time");
                assert_eq!(span, "1h");
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        match &p.commands[2] {
            Command::Stats { by, .. } => assert_eq!(by, &vec!["_time".to_string()]),
            other => panic!("commande inattendue : {other:?}"),
        }

        let p = parse("SELECT SUM(bytes) AS total FROM index=main").unwrap();
        match &p.commands[1] {
            Command::Stats { aggs, by, .. } => {
                assert_eq!(
                    aggs[0],
                    ("total".to_string(), AggOp::Sum, Some("bytes".to_string()))
                );
                assert!(by.is_empty());
            }
            other => panic!("commande inattendue : {other:?}"),
        }

        let p = parse("SELECT COUNT(DISTINCT uri) AS n FROM main").unwrap();
        match &p.commands[1] {
            Command::Stats { aggs, .. } => {
                assert_eq!(
                    aggs[0],
                    ("n".to_string(), AggOp::Dc, Some("uri".to_string()))
                );
            }
            other => panic!("commande inattendue : {other:?}"),
        }

        // Un tube SPL prolonge la requete SQL.
        let p = parse("SELECT host FROM main | stats count").unwrap();
        assert!(matches!(p.commands[2], Command::Stats { .. }));
    }

    #[test]
    fn like_not_like_et_xor_sont_analyses() {
        let p = parse("SELECT host FROM main WHERE uri LIKE '/admin/%' AND host NOT LIKE 'web%'")
            .unwrap();
        match &p.commands[1] {
            Command::Where(Expr::Bin(BinOp::And, gauche, droite)) => {
                assert!(matches!(gauche.as_ref(), Expr::Call(nom, _) if nom == "like"));
                assert!(matches!(droite.as_ref(), Expr::Not(_)));
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        let p = parse("SELECT host FROM main WHERE status = '200' XOR host = 'h1'").unwrap();
        assert!(matches!(
            &p.commands[1],
            Command::Where(Expr::Bin(BinOp::Xor, _, _))
        ));
    }

    #[test]
    fn sql2_signale_les_requetes_invalides() {
        assert!(parse("SELECT host, count(*) FROM main").is_err());
        assert!(parse("SELECT sum(bytes * 2) FROM main").is_err());
        assert!(parse("SELECT * FROM main GROUP BY host").is_err());
        assert!(parse("SELECT host FROM main LIMIT").is_err());
        let err = parse("SELECT host, count(*) FROM main").unwrap_err();
        assert!(
            err.message.contains("GROUP BY"),
            "message : {}",
            err.message
        );
    }

    #[test]
    fn predicats_in_between_is_null_case_et_having_sql2() {
        let p = parse(
            "SELECT host FROM main WHERE status IN ('404', '500') AND taille BETWEEN 10 AND 100",
        )
        .unwrap();
        match &p.commands[1] {
            Command::Where(Expr::Bin(BinOp::And, gauche, droite)) => {
                assert!(matches!(gauche.as_ref(), Expr::Bin(BinOp::Or, _, _)));
                assert!(matches!(droite.as_ref(), Expr::Bin(BinOp::And, _, _)));
            }
            other => panic!("commande inattendue : {other:?}"),
        }

        let p =
            parse("SELECT host FROM main WHERE status NOT IN ('200') AND uri IS NOT NULL").unwrap();
        match &p.commands[1] {
            Command::Where(Expr::Bin(BinOp::And, gauche, droite)) => {
                assert!(matches!(gauche.as_ref(), Expr::Not(_)));
                assert!(matches!(droite.as_ref(), Expr::Not(_)));
            }
            other => panic!("commande inattendue : {other:?}"),
        }

        // CASE est traduit en appels if imbriques ; la fonction case(...)
        // reste reconnue.
        let p = parse("SELECT CASE WHEN status = '200' THEN 'ok' ELSE 'erreur' END AS c FROM main")
            .unwrap();
        assert!(p.commands.iter().any(|c| matches!(
            c,
            Command::Eval { assignments }
                if matches!(assignments[0].1, Expr::Call(ref n, _) if n == "if")
        )));
        assert!(parse("search index=main | eval c = case(status='200', 'ok', 'autre')").is_ok());

        // HAVING sur une agregation et ORDER BY numerique.
        let p = parse(
            "SELECT host, count(*) AS n FROM main GROUP BY host HAVING count(*) > 1 ORDER BY 2 DESC",
        )
        .unwrap();
        assert!(p.commands.iter().any(|c| matches!(c, Command::Where(_))));
        let sort = p
            .commands
            .iter()
            .find_map(|c| match c {
                Command::Sort { fields, .. } => Some(fields),
                _ => None,
            })
            .unwrap();
        assert_eq!(sort, &vec![("n".to_string(), SortDir::Desc)]);

        // Une agregation HAVING absente de SELECT devient une colonne cachee.
        let p = parse("SELECT host FROM main GROUP BY host HAVING count(*) > 1").unwrap();
        match &p.commands[1] {
            Command::Stats { aggs, .. } => {
                assert_eq!(aggs.len(), 1);
                assert!(aggs[0].0.starts_with("_agg_"));
            }
            other => panic!("commande inattendue : {other:?}"),
        }

        // Expression d'agregation dans SELECT : alias obligatoire, colonnes
        // cachees ajoutees a stats puis eval.
        let p = parse("SELECT host, sum(taille) / count(*) AS moyenne FROM main GROUP BY host")
            .unwrap();
        match &p.commands[1] {
            Command::Stats { aggs, by, .. } => {
                assert_eq!(by, &vec!["host".to_string()]);
                assert_eq!(aggs.len(), 2);
                assert!(aggs.iter().all(|a| a.0.starts_with("_agg_")));
            }
            other => panic!("commande inattendue : {other:?}"),
        }
        assert!(p.commands.iter().any(|c| matches!(
            c,
            Command::Eval { assignments }
                if assignments.iter().any(|(nom, _)| nom == "moyenne")
        )));
        assert!(parse("SELECT host, sum(taille) / count(*) FROM main GROUP BY host").is_err());
        assert!(parse("SELECT host, sum(taille * 2) AS s FROM main GROUP BY host").is_err());
        assert!(parse("SELECT uri, count(*) AS n FROM main GROUP BY host").is_err());

        assert!(parse("SELECT host FROM main WHERE status IN ()").is_err());
        assert!(parse("SELECT host FROM main WHERE status IN (SELECT host FROM main)").is_err());
        assert!(parse("SELECT host FROM main WHERE taille BETWEEN 10").is_err());
        assert!(parse("SELECT CASE WHEN status = '200' THEN 'ok' FROM main").is_err());
        assert!(parse("SELECT host FROM main HAVING count(*) > 1").is_err());
        assert!(parse("SELECT host, count(*) FROM main GROUP BY host ORDER BY 3").is_err());
        assert!(parse("SELECT host FROM main ORDER BY 0").is_err());
    }
}

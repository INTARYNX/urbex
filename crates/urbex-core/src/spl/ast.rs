//! Arbre syntaxique de SPL.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    And,
    Or,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
    /// Référence à un champ de l'événement.
    Field(String),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    /// Appel de fonction : len(x), if(c,a,b), …
    Call(String, Vec<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDir {
    Asc,
    Desc,
}

/// Opérateur d'une contrainte de recherche.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TermOp {
    /// field=valeur
    Eq,
    /// field!=valeur
    Ne,
    /// field>valeur (numérique ou lexicographique)
    Gt,
    Ge,
    Lt,
    Le,
    /// terme nu : recherche plein texte
    Keyword,
}

/// Contrainte de recherche de tête de pipeline.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchTerm {
    pub field: Option<String>,
    pub op: TermOp,
    pub value: String,
    /// Numero de groupe : les termes d'un meme groupe sont cumules (ET), les
    /// groupes sont cumules entre eux (OU). Le AND lie plus fort que le OR.
    pub group: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggOp {
    Count,
    Sum,
    Avg,
    Min,
    Max,
    Values,
    Distinct,
    /// dc(field) — comptage de valeurs distinctes
    Dc,
}

#[derive(Debug, Clone)]
pub enum Command {
    Search {
        terms: Vec<SearchTerm>,
    },
    Where(Expr),
    Fields {
        keep: Vec<String>,
    },
    Rename {
        mapping: Vec<(String, String)>,
    },
    Eval {
        assignments: Vec<(String, Expr)>,
    },
    Stats {
        aggs: Vec<(String, AggOp, Option<String>)>,
        by: Vec<String>,
    },
    Sort {
        fields: Vec<(String, SortDir)>,
        limit: Option<usize>,
    },
    Head(usize),
    Tail(usize),
    Regex {
        field: String,
        pattern: String,
    },
    Dedup {
        fields: Vec<String>,
        keep_last: bool,
    },
    Table {
        fields: Vec<String>,
    },
    /// Remplit les champs absents d'une valeur.
    FillNull {
        value: Expr,
        fields: Vec<String>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct Pipeline {
    pub commands: Vec<Command>,
}

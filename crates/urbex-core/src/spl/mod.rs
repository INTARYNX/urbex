//! Moteur SPL : analyse lexicale, AST, parsing et exécution.
//!
//! SPL est un langage de tubes : chaque commande consomme le flux de la
//! commande précédente. Les commandes se répartissent en deux familles :
//! *streaming* (filtrent ou transforment événement par événement, donc
//! distribuables) et *transforming* (agrègent, donc exécutées d'un bloc).

pub mod ast;
pub mod exec;
pub mod lexer;
pub mod parser;
mod sql2;

pub use ast::{AggOp, Command, Expr, Pipeline, SearchTerm};
pub use exec::{execute, Backend, SearchRequest};
pub use parser::{parse, ParseError};

//! SQL query under construction. The user's text is its source; conditions and
//! computations are added around it, without changing it.

use super::dialecte::Dialecte;
use super::{Base, Colonne};
use anyhow::Result;

#[derive(Clone)]
pub struct Source {
    texte: String,
    pub dialecte: &'static dyn Dialecte,
    pub colonnes: Vec<Colonne>,
    conditions: Vec<String>,
    /// The query sorts its rows, and the database would forget that order.
    pub triee: bool,
    /// Already bounded: it can no longer be by completing it.
    bornee: bool,
}

/// Replaces each `?` outside texts, names and comments.
pub fn parametres(sql: &str, valeurs: &[String], d: &dyn Dialecte) -> Option<String> {
    let mut valeurs = valeurs.iter();
    let mut out = String::new();
    let mut r = sql;
    while let Some(c) = r.chars().next() {
        let fin = |ferme: &str, de: usize| r[de..].find(ferme).map(|i| de + i + ferme.len());
        let bloc = match c {
            '\'' => fin("'", 1),
            '"' => fin("\"", 1),
            '-' if r.starts_with("--") => fin("\n", 2),
            '/' if r.starts_with("/*") => fin("*/", 2),
            '?' => {
                out += &d.parametre(valeurs.next()?);
                r = &r[1..];
                continue;
            }
            _ => Some(c.len_utf8()),
        };
        let (pris, reste) = r.split_at(bloc.unwrap_or(r.len()));
        out += pris;
        r = reste;
    }
    valeurs.next().is_none().then_some(out)
}

impl Source {
    /// Describes the user's query.
    pub fn new(texte: &str, base: &mut dyn Base) -> Result<Source> {
        let texte = texte.trim().trim_end_matches(';').trim_end().to_string();
        let dialecte = base.dialecte();
        let mots = texte.to_lowercase();
        let mots: Vec<&str> = mots.split_whitespace().collect();
        let trie = mots.windows(2).any(|m| m == ["order", "by"]);
        Ok(Source {
            colonnes: base.decrire(&texte)?,
            triee: trie && dialecte.perd_l_ordre(),
            texte,
            dialecte,
            conditions: Vec::new(),
            bornee: false,
        })
    }

    /// True if each column is designated without ambiguity.
    pub fn colonnes_distinctes(&self) -> bool {
        let mut noms: Vec<&str> = self.colonnes.iter().map(|c| c.nom.as_str()).collect();
        noms.sort_unstable();
        noms.windows(2).all(|p| p[0] != p[1]) && noms.iter().all(|n| !n.is_empty())
    }

    /// Puts the query in a form others can surround. False if the database accepts
    /// none.
    pub fn entourer(&mut self, base: &mut dyn Base) -> bool {
        if !self.colonnes_distinctes() {
            return false;
        }
        let formes = self.dialecte.sources(&self.texte);
        if formes.is_empty() || self.bornee {
            return true;
        }
        for f in formes {
            if base
                .decrire(&format!("SELECT * FROM ({f}\n){}", self.dialecte.alias()))
                .is_ok()
            {
                self.texte = f;
                return true;
            }
        }
        false
    }

    /// The same source, with one more computed column, or in place of the one of the
    /// same name.
    pub fn avec_colonne(&self, expression: &str, colonne: Colonne) -> Source {
        let nom = self.dialecte.nom(&colonne.nom);
        let mut s = self.clone();
        let gardees = if s.colonne(&colonne.nom).is_some() {
            s.colonnes.retain(|c| c.nom != colonne.nom);
            let l = s.colonnes.iter();
            let l = l.map(|c| format!("q.{}", self.dialecte.nom(&c.nom)));
            l.collect::<Vec<_>>().join(", ")
        } else {
            "q.*".to_string()
        };
        // The line break closes a final comment.
        s.texte = format!(
            "SELECT {gardees}, {expression} AS {nom} FROM ({}\n){}",
            s.texte,
            self.dialecte.alias()
        );
        s.colonnes.push(colonne);
        s
    }

    /// A column; `None` if the query does not return it.
    pub fn colonne(&self, champ: &str) -> Option<&Colonne> {
        self.colonnes.iter().find(|c| c.nom == champ)
    }

    pub fn filtrer(&mut self, condition: String) {
        self.conditions.push(condition);
    }

    /// Keeps only the first `n` rows; the following conditions only bear on them.
    /// False if the database would no longer know which.
    pub fn limiter(&mut self, n: usize) -> bool {
        if self.triee {
            if self.bornee || !self.conditions.is_empty() || n == 0 {
                return false;
            }
            self.texte = self.dialecte.premieres_triees(&self.texte, n);
            self.bornee = true;
        } else {
            self.texte = self.dialecte.premieres(&self.de(), n);
            self.conditions.clear();
        }
        true
    }

    fn de(&self) -> String {
        // The line break closes a final comment.
        let mut s = format!("({}\n){}", self.texte, self.dialecte.alias());
        if !self.conditions.is_empty() {
            s += &format!(" WHERE {}", self.conditions.join(" AND "));
        }
        s
    }

    /// `SELECT <choix>` over the rows kept; `suite`: `GROUP BY`.
    pub fn choisir(&self, choix: &str, suite: &str) -> String {
        format!("SELECT {choix} FROM {}{suite}", self.de())
    }

    /// Query that returns the rows kept.
    pub fn lignes(&self) -> String {
        if self.conditions.is_empty() {
            self.texte.clone()
        } else {
            self.choisir("*", "")
        }
    }
}

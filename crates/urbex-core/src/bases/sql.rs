//! Requete SQL en construction. Le texte de l'utilisateur en est la source ;
//! les conditions et les calculs s'y ajoutent autour, sans le modifier.

use super::{Classe, Colonne};

#[derive(Debug, Clone)]
pub struct Source {
    texte: String,
    pub colonnes: Vec<Colonne>,
    conditions: Vec<String>,
}

/// Nom entre guillemets.
pub fn nom(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Texte entre apostrophes. Le caractere nul n'existe pas dans PostgreSQL.
pub fn litteral(s: &str) -> String {
    format!("'{}'", s.replace('\0', "").replace('\'', "''"))
}

/// Remplace chaque `?` hors des textes, des noms et des commentaires.
pub fn parametres(sql: &str, valeurs: &[String]) -> Option<String> {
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
                out += &litteral(valeurs.next()?);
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
    pub fn new(texte: &str, colonnes: Vec<Colonne>) -> Source {
        Source {
            texte: texte.trim().trim_end_matches(';').trim_end().to_string(),
            colonnes,
            conditions: Vec::new(),
        }
    }

    /// Vrai si chaque colonne se designe sans ambiguite.
    pub fn traduisible(&self) -> bool {
        let mut noms: Vec<&str> = self.colonnes.iter().map(|c| c.nom.as_str()).collect();
        noms.sort_unstable();
        noms.windows(2).all(|p| p[0] != p[1]) && noms.iter().all(|n| !n.is_empty())
    }

    /// Classe d'une colonne ; `None` si la requete ne la rend pas.
    pub fn classe(&self, champ: &str) -> Option<Classe> {
        let c = self.colonnes.iter().find(|c| c.nom == champ)?;
        Some(c.classe)
    }

    pub fn filtrer(&mut self, condition: String) {
        self.conditions.push(condition);
    }

    /// Ne garde que les `n` premieres lignes ; les conditions suivantes ne
    /// portent que sur elles.
    pub fn limiter(&mut self, n: usize) {
        self.texte = self.choisir("*", &format!(" LIMIT {n}"));
        self.conditions.clear();
    }

    /// `SELECT <choix>` sur les lignes retenues ; `suite` : `GROUP BY`.
    pub fn choisir(&self, choix: &str, suite: &str) -> String {
        // Le saut de ligne ferme un commentaire final.
        let mut s = format!("SELECT {choix} FROM ({}\n) AS q", self.texte);
        if !self.conditions.is_empty() {
            s += &format!(" WHERE {}", self.conditions.join(" AND "));
        }
        s + suite
    }

    /// Requete qui rend les lignes retenues.
    pub fn lignes(&self) -> String {
        if self.conditions.is_empty() {
            self.texte.clone()
        } else {
            self.choisir("*", "")
        }
    }
}

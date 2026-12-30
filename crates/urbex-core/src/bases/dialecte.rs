//! What changes from one database to another in the SQL urbex writes.
//!
//! Each method returns `None` when the database would not give exactly the
//! answer urbex computes on the rows read.

use super::{Classe, Colonne};
use crate::langage::Nb;

/// Computation asked on the values of a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mesure {
    /// Valeurs presentes.
    Compte,
    Distinctes,
    /// Values that are finite numbers.
    Nombres,
    Somme,
    /// Largest number of decimals written.
    Decimales,
    Carres,
    Min,
    Max,
}

/// Expression of a `GROUP BY`.
pub struct Cle {
    pub sql: String,
    /// A constant is not grouped.
    pub constante: bool,
}

pub trait Dialecte: Sync {
    /// Column name between quotes.
    fn nom(&self, s: &str) -> String;

    /// Table or schema name, given without quotes.
    fn table(&self, s: &str) -> String {
        self.nom(s)
    }

    /// Text between apostrophes.
    fn litteral(&self, s: &str) -> String;

    /// Text of a date and time in UTC, to compare with a column that carries its
    /// time zone.
    fn instant(&self, utc: &str) -> String {
        self.litteral(utc)
    }

    /// Value put in place of a `?`.
    fn parametre(&self, v: &str) -> String {
        self.litteral(v)
    }

    /// Query that only serves to try the connection.
    fn essai(&self) -> &'static str {
        "SELECT 1 AS n"
    }

    /// Date and time to compare by `>=` or `<` with this column; in UTC if it
    /// carries its time zone, otherwise in that of the database.
    fn moment(&self, c: &Colonne, t: &str) -> String {
        match c.situee {
            true => self.instant(t),
            false => self.litteral(t),
        }
    }

    /// Follows a query between parentheses, to name it `q`.
    fn alias(&self) -> &'static str {
        " AS q"
    }

    /// Follows the table where a key is looked for before adding it.
    fn verrou(&self) -> &'static str {
        ""
    }

    /// Column converted to text, to compare it with texts.
    fn en_texte(&self, c: &Colonne) -> Option<String>;

    fn vrai(&self) -> &'static str;
    fn faux(&self) -> &'static str;

    /// True if the condition is false or unknown.
    fn non(&self, condition: &str) -> String;

    /// Condition true if the column has a non-empty value.
    fn presente(&self, c: &Colonne) -> Option<String>;

    /// Comparison with a number. `strict`: a value that is not a finite number
    /// satisfies nothing, as in `where`.
    fn nombre(&self, c: &Colonne, op: &str, n: &Nb, strict: bool) -> Option<String>;

    /// Comparison of `search` with a lowercase ASCII text, without wildcard.
    fn sans_casse(&self, c: &Colonne, op: &str, v: &str) -> Option<String>;

    /// `=` or `!=` of `search` with a `*` pattern, ASCII and lowercase.
    fn motif(&self, c: &Colonne, egal: bool, motif: &str) -> Option<String>;

    /// Comparison of `where` with a text, case included.
    fn exacte(&self, c: &Colonne, op: &str, v: &str) -> Option<String>;

    /// Key of a grouping by this column.
    fn cle(&self, c: &Colonne) -> Option<String>;
    fn cle_absente(&self) -> &'static str;
    /// Value of the column, from the key returned.
    fn relire(&self, c: &Colonne, cle: String) -> String {
        let _ = c;
        cle
    }

    fn mesure(&self, m: Mesure, c: &Colonne) -> Option<String>;

    /// Text of the column, `sinon` if it is null or empty or if there is none.
    fn texte_ou(&self, c: Option<&Colonne>, sinon: &str) -> String;

    /// Seconds since 1970 of a date, to the millisecond below.
    /// `decalage`: minutes of lead of dates that do not carry their time zone.
    fn epoque(&self, c: &Colonne, decalage: i32) -> Option<String>;

    /// Condition that discards the values of a date that are not dates.
    fn finie(&self, c: &Colonne) -> Option<String> {
        let _ = c;
        None
    }

    /// Start of the interval of `pas` seconds that contains a date.
    fn intervalle(&self, c: &Colonne, pas: f64) -> Option<String>;

    fn regrouper(&self, cles: &[Cle]) -> String {
        let l: Vec<&str> = cles
            .iter()
            .filter(|c| !c.constante)
            .map(|c| c.sql.as_str())
            .collect();
        if l.is_empty() {
            String::new()
        } else {
            format!(" GROUP BY {}", l.join(", "))
        }
    }

    /// Queries of which the given query becomes the source, tried in this order
    /// until the database accepts one; none if all pass.
    fn sources(&self, sql: &str) -> Vec<String> {
        let _ = sql;
        Vec::new()
    }

    /// True if the order of rows is lost in a query that surrounds it.
    fn perd_l_ordre(&self) -> bool {
        false
    }

    /// The first `n` rows of an already sorted query.
    fn premieres_triees(&self, sql: &str, n: usize) -> String;

    /// `SELECT * FROM <source>` borne a `n` lignes.
    fn premieres(&self, de: &str, n: usize) -> String;
}

/// Whole day `2026-01-05`, without its dashes.
pub fn jour(v: &str) -> Option<String> {
    let d = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").ok()?;
    (v.len() == 10).then(|| d.format("%Y%m%d").to_string())
}

/// SQL writing of a number. An integer keeps all its digits.
pub fn nombre(n: &Nb) -> String {
    let brut = n.txt.as_deref().unwrap_or_default();
    let corps = brut.strip_prefix('-').unwrap_or(brut);
    if !corps.is_empty() && corps.bytes().all(|c| c.is_ascii_digit()) {
        brut.to_string()
    } else {
        n.court()
    }
}

/// `*` pattern translated for `LIKE`, where `speciaux` are escaped.
pub fn like(motif: &str, speciaux: &str) -> String {
    let mut out = String::new();
    for c in motif.chars() {
        if c == '\\' || speciaux.contains(c) {
            out.push('\\');
        }
        out.push(if c == '*' { '%' } else { c });
    }
    out
}

pub struct Postgres;

/// Text of a column, as urbex reads it; an empty value is absent there.
fn texte(c: &Colonne) -> Option<String> {
    let nom = Postgres.nom(&c.nom);
    Some(match c.classe {
        Classe::Texte => format!("nullif({nom}::text, '')"),
        Classe::Autre | Classe::Convertie => return None,
        _ => format!("{nom}::text"),
    })
}

/// True if the column carries a finite number.
fn fini(c: &Colonne) -> String {
    let nom = Postgres.nom(&c.nom);
    if c.classe == Classe::Decimal {
        // Without converting to text: the scale of `NaN` and infinity is null.
        return format!("scale({nom}) IS NOT NULL");
    }
    format!("{nom}::text NOT IN ('NaN', 'Infinity', '-Infinity')")
}

impl Postgres {
    /// Comparison of a date with a text: that of texts. `>=` and `<` a whole day
    /// hold as well on the date, where an index can serve.
    fn date(&self, c: &Colonne, op: &str, v: &str) -> String {
        let (nom, l) = (self.nom(&c.nom), self.litteral(v));
        if jour(v).is_some() && matches!(op, ">=" | "<") {
            return format!("{nom} {op} {l}");
        }
        format!("{nom}::text COLLATE \"C\" {op} {l}")
    }
}

impl Dialecte for Postgres {
    fn nom(&self, s: &str) -> String {
        format!("\"{}\"", s.replace('"', "\"\""))
    }

    /// The null character does not exist in PostgreSQL.
    fn litteral(&self, s: &str) -> String {
        format!("'{}'", s.replace('\0', "").replace('\'', "''"))
    }

    fn en_texte(&self, c: &Colonne) -> Option<String> {
        (c.classe != Classe::Convertie).then(|| format!("{}::text", self.nom(&c.nom)))
    }

    fn vrai(&self) -> &'static str {
        "TRUE"
    }

    fn faux(&self) -> &'static str {
        "FALSE"
    }

    fn non(&self, condition: &str) -> String {
        format!("({condition}) IS NOT TRUE")
    }

    fn presente(&self, c: &Colonne) -> Option<String> {
        Some(format!("{} IS NOT NULL", texte(c)?))
    }

    fn nombre(&self, c: &Colonne, op: &str, n: &Nb, strict: bool) -> Option<String> {
        let nom = self.nom(&c.nom);
        let v = match c.classe {
            // 0.1 on 4 bytes is not 0.1: urbex compares its writing.
            Classe::Simple => format!("{nom}::text::float8"),
            _ => nom,
        };
        let t = format!("{v} {op} {}", nombre(n));
        Some(if !strict || c.classe == Classe::Entier || op == "=" {
            t
        } else {
            format!("({t} AND {})", fini(c))
        })
    }

    fn sans_casse(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        match c.classe {
            Classe::Date | Classe::Instant => Some(self.date(c, op, v)),
            Classe::Texte | Classe::Booleen if matches!(op, "=" | "<>") => Some(format!(
                "lower({} COLLATE \"C\") {op} {}",
                texte(c)?,
                self.litteral(v)
            )),
            _ => None,
        }
    }

    fn motif(&self, c: &Colonne, egal: bool, motif: &str) -> Option<String> {
        let non = if egal { "" } else { "NOT " };
        let l = self.litteral(&like(motif, "%_"));
        Some(format!("lower({} COLLATE \"C\") {non}LIKE {l}", texte(c)?))
    }

    fn exacte(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let l = self.litteral(v);
        match c.classe {
            Classe::Date | Classe::Instant => Some(self.date(c, op, v)),
            // Without a function around the column, an index can serve.
            Classe::Texte if op == "=" && !v.is_empty() => {
                Some(format!("{}::text = {l}", self.nom(&c.nom)))
            }
            Classe::Texte | Classe::Booleen => {
                Some(format!("{} COLLATE \"C\" {op} {l}", texte(c)?))
            }
            _ => None,
        }
    }

    fn cle(&self, c: &Colonne) -> Option<String> {
        texte(c)
    }

    fn cle_absente(&self) -> &'static str {
        "NULL::text"
    }

    fn mesure(&self, m: Mesure, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match m {
            Mesure::Compte if c.classe == Classe::Texte => {
                return Some(format!("count({})", texte(c)?))
            }
            Mesure::Compte => return Some(format!("count({nom})")),
            Mesure::Distinctes => return Some(format!("count(DISTINCT {})", texte(c)?)),
            Mesure::Min | Mesure::Max if matches!(c.classe, Classe::Date | Classe::Instant) => {
                let f = if m == Mesure::Min { "min" } else { "max" };
                return Some(format!("{f}({nom}::text COLLATE \"C\")"));
            }
            _ if !c.classe.numerique() => return None,
            _ => {}
        }
        // `NaN` and infinity are texts for urbex: they do not count.
        let (v, filtre) = match c.classe {
            Classe::Entier => (format!("{nom}::numeric"), String::new()),
            Classe::Decimal => (nom.clone(), format!(" FILTER (WHERE {})", fini(c))),
            _ => (
                format!("{nom}::text::numeric"),
                format!(" FILTER (WHERE {})", fini(c)),
            ),
        };
        Some(match m {
            Mesure::Nombres => format!("count({nom}){filtre}"),
            Mesure::Somme => format!("sum({v}){filtre}"),
            Mesure::Decimales if c.classe == Classe::Entier => "0".into(),
            Mesure::Decimales => format!("max(scale({v})){filtre}"),
            Mesure::Carres => format!("sum({v} * {v}){filtre}"),
            Mesure::Min => format!("(min({nom}){filtre})::text"),
            _ => format!("(max({nom}){filtre})::text"),
        })
    }

    fn texte_ou(&self, c: Option<&Colonne>, sinon: &str) -> String {
        let sinon = self.litteral(sinon);
        match c {
            Some(c) => format!("coalesce(nullif({}::text, ''), {sinon})", self.nom(&c.nom)),
            None => format!("{sinon}::text"),
        }
    }

    fn epoque(&self, c: &Colonne, decalage: i32) -> Option<String> {
        let nom = self.nom(&c.nom);
        let (secondes, decalage) = match c.classe {
            _ if c.classe.numerique() => (nom, 0),
            Classe::Instant if c.situee => (format!("extract(epoch from {nom})"), 0),
            Classe::Instant | Classe::Date | Classe::Convertie => {
                (format!("extract(epoch from {nom})"), decalage)
            }
            _ => return None,
        };
        let secondes = format!("(floor({secondes}::numeric * 1000) / 1000)::float8");
        Some(match decalage {
            0 => secondes,
            m => format!("{secondes} - {}", i64::from(m) * 60),
        })
    }

    fn finie(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            Classe::Instant | Classe::Date | Classe::Convertie => Some(format!("isfinite({nom})")),
            Classe::Double | Classe::Simple | Classe::Decimal => Some(format!(
                "{nom}::text NOT IN ('NaN', 'Infinity', '-Infinity')"
            )),
            _ => None,
        }
    }

    fn intervalle(&self, c: &Colonne, pas: f64) -> Option<String> {
        let nom = self.nom(&c.nom);
        let t = match c.classe {
            Classe::Simple => format!("{nom}::text::float8"),
            _ => format!("{nom}::float8"),
        };
        Some(format!("floor({t} / {pas} + 1e-9) * {pas}"))
    }

    fn premieres_triees(&self, sql: &str, n: usize) -> String {
        format!("{sql}\nLIMIT {n}")
    }

    fn premieres(&self, de: &str, n: usize) -> String {
        format!("SELECT * FROM {de} LIMIT {n}")
    }
}

/// SQL Server. Its text comparisons ignore case, depending on the database, and
/// always trailing spaces: urbex compares byte by byte, with a dot added at the
/// end.
pub struct SqlServer;

impl SqlServer {
    /// Text followed by a dot; null if the value is empty.
    fn pointe(&self, c: &Colonne) -> Option<String> {
        if c.classe != Classe::Texte {
            return None;
        }
        let nom = self.nom(&c.nom);
        // A bounded text would be cut by adding the dot.
        let t = if c.long {
            format!("CAST({nom} AS nvarchar(max))")
        } else {
            nom
        };
        Some(format!(
            "NULLIF({t} COLLATE Latin1_General_100_BIN2 + N'.', N'.')"
        ))
    }

    /// A date is compared with a whole day. A time only has the same place in both
    /// orders, that of texts and that of time, for `>=` and `<`.
    fn date(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let permis = c.classe == Classe::Date || matches!(op, ">=" | "<");
        let j = jour(v).filter(|_| permis)?;
        Some(format!("{} {op} '{j}'", self.nom(&c.nom)))
    }

    /// `= true` and its variants.
    fn booleen(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let nom = self.nom(&c.nom);
        Some(match (op, v) {
            ("=", "true") | ("<>", "false") => format!("{nom} = 1"),
            ("=", "false") | ("<>", "true") => format!("{nom} = 0"),
            ("=", _) => self.faux().into(),
            ("<>", _) => format!("{nom} IS NOT NULL"),
            _ => return None,
        })
    }
}

impl Dialecte for SqlServer {
    fn nom(&self, s: &str) -> String {
        format!("[{}]", s.replace(']', "]]"))
    }

    fn litteral(&self, s: &str) -> String {
        let n = if s.is_ascii() { "" } else { "N" };
        format!("{n}'{}'", s.replace('\'', "''"))
    }

    /// Another write cannot add the same key in the meantime.
    fn verrou(&self) -> &'static str {
        " WITH (UPDLOCK, HOLDLOCK)"
    }

    /// A comparison already converts; the index of a text can serve.
    fn en_texte(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            Classe::Texte => Some(nom),
            // The database writes them differently from urbex.
            Classe::Double
            | Classe::Simple
            | Classe::Instant
            | Classe::Convertie
            | Classe::Booleen => None,
            _ => Some(format!("CAST({nom} AS nvarchar(max))")),
        }
    }

    fn vrai(&self) -> &'static str {
        "1 = 1"
    }

    fn faux(&self) -> &'static str {
        "1 = 0"
    }

    fn non(&self, condition: &str) -> String {
        format!("CASE WHEN {condition} THEN 0 ELSE 1 END = 1")
    }

    fn presente(&self, c: &Colonne) -> Option<String> {
        Some(match c.classe {
            Classe::Autre => return None,
            Classe::Texte => format!("{} IS NOT NULL", self.pointe(c)?),
            _ => format!("{} IS NOT NULL", self.nom(&c.nom)),
        })
    }

    fn nombre(&self, c: &Colonne, op: &str, n: &Nb, _: bool) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            // Without an exponent, the number would be a decimal, converted afterwards.
            Classe::Double => Some(format!("{nom} {op} {:e}", n.v)),
            Classe::Entier | Classe::Decimal => {
                let t = nombre(n);
                (t.len() <= 30).then(|| format!("{nom} {op} {t}"))
            }
            _ => None,
        }
    }

    fn sans_casse(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        match c.classe {
            Classe::Date | Classe::Instant => self.date(c, op, v),
            Classe::Booleen => self.booleen(c, op, v),
            Classe::Texte if matches!(op, "=" | "<>") => Some(format!(
                "LOWER({}) {op} {}",
                self.pointe(c)?,
                self.litteral(&format!("{v}."))
            )),
            _ => None,
        }
    }

    fn motif(&self, c: &Colonne, egal: bool, motif: &str) -> Option<String> {
        let non = if egal { "" } else { "NOT " };
        let l = self.litteral(&format!("{}.", like(motif, "%_[")));
        Some(format!(
            "LOWER({}) {non}LIKE {l} ESCAPE '\\'",
            self.pointe(c)?
        ))
    }

    fn exacte(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let l = self.litteral(&format!("{v}."));
        match c.classe {
            Classe::Date | Classe::Instant => self.date(c, op, v),
            Classe::Booleen => self.booleen(c, op, v),
            // The first condition, wider, lets an index serve.
            Classe::Texte if op == "=" && !v.is_empty() => Some(format!(
                "({} = {} AND {} = {l})",
                self.nom(&c.nom),
                self.litteral(v),
                self.pointe(c)?
            )),
            Classe::Texte if op == "<>" => Some(format!("{} <> {l}", self.pointe(c)?)),
            _ => None,
        }
    }

    fn cle(&self, c: &Colonne) -> Option<String> {
        match c.classe {
            Classe::Autre | Classe::Convertie => None,
            Classe::Texte => self.pointe(c),
            _ => Some(self.nom(&c.nom)),
        }
    }

    fn cle_absente(&self) -> &'static str {
        "CAST(NULL AS nvarchar(1))"
    }

    fn relire(&self, c: &Colonne, mut cle: String) -> String {
        if c.classe == Classe::Texte {
            cle.pop();
        }
        cle
    }

    fn mesure(&self, m: Mesure, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        // An integer would overflow its size, `money` would lose its decimals.
        let v = match c.classe {
            Classe::Entier => format!("CAST({nom} AS decimal(38, 0))"),
            _ => nom.clone(),
        };
        let approche = c.classe == Classe::Simple;
        Some(match m {
            Mesure::Compte if c.classe == Classe::Texte => {
                format!("COUNT_BIG({})", self.pointe(c)?)
            }
            Mesure::Compte => format!("COUNT_BIG(CASE WHEN {nom} IS NOT NULL THEN 1 END)"),
            Mesure::Distinctes => format!("COUNT_BIG(DISTINCT {})", self.cle(c)?),
            Mesure::Min | Mesure::Max if matches!(c.classe, Classe::Date | Classe::Instant) => {
                format!("{}({nom})", if m == Mesure::Min { "MIN" } else { "MAX" })
            }
            _ if !c.classe.numerique() => return None,
            Mesure::Nombres => format!("COUNT_BIG({nom})"),
            // A float has no number of decimals known to the database.
            Mesure::Decimales => match c.classe {
                Classe::Entier => "0".into(),
                Classe::Decimal => c.echelle.to_string(),
                _ => return None,
            },
            _ if approche => return None,
            Mesure::Somme => format!("SUM({v})"),
            Mesure::Carres => format!("SUM(CAST({nom} AS float) * CAST({nom} AS float))"),
            Mesure::Min => format!("MIN({nom})"),
            Mesure::Max => format!("MAX({nom})"),
        })
    }

    fn texte_ou(&self, c: Option<&Colonne>, sinon: &str) -> String {
        let sinon = format!("CAST({} AS nvarchar(max))", self.litteral(sinon));
        match c {
            // `= N''` would take spaces for empty.
            Some(c) => {
                let nom = self.nom(&c.nom);
                format!("CASE WHEN DATALENGTH({nom}) > 0 THEN CAST({nom} AS nvarchar(max)) ELSE {sinon} END")
            }
            None => sinon,
        }
    }

    fn epoque(&self, c: &Colonne, decalage: i32) -> Option<String> {
        let nom = self.nom(&c.nom);
        if c.classe.numerique() {
            return Some(format!("FLOOR(CAST({nom} AS float) * 1000) / 1000"));
        }
        let (origine, decalage) = match c.classe {
            Classe::Instant if c.situee => {
                ("CAST('1970-01-01T00:00:00+00:00' AS datetimeoffset)", 0)
            }
            Classe::Instant | Classe::Date | Classe::Convertie => {
                ("CAST('19700101' AS datetime2)", decalage)
            }
            _ => return None,
        };
        let secondes = format!("CAST(DATEDIFF_BIG(millisecond, {origine}, {nom}) AS float) / 1000");
        Some(match decalage {
            0 => secondes,
            m => format!("{secondes} - {}", i64::from(m) * 60),
        })
    }

    fn intervalle(&self, c: &Colonne, pas: f64) -> Option<String> {
        if c.classe == Classe::Simple {
            return None;
        }
        let nom = self.nom(&c.nom);
        Some(format!(
            "FLOOR(CAST({nom} AS float) / {pas:e} + 1e-9) * {pas:e}"
        ))
    }

    fn sources(&self, sql: &str) -> Vec<String> {
        vec![sql.to_string(), format!("{sql}\nOFFSET 0 ROWS")]
    }

    fn perd_l_ordre(&self) -> bool {
        true
    }

    fn premieres_triees(&self, sql: &str, n: usize) -> String {
        format!("{sql}\nOFFSET 0 ROWS FETCH NEXT {n} ROWS ONLY")
    }

    fn premieres(&self, de: &str, n: usize) -> String {
        format!("SELECT TOP ({n}) * FROM {de}")
    }
}

//! Ce qui change d'une base a l'autre dans le SQL qu'ecrit urbex.
//!
//! Chaque methode rend `None` quand la base ne donnerait pas exactement la
//! reponse qu'urbex calcule sur les lignes lues.

use super::{Classe, Colonne};
use crate::langage::Nb;

/// Calcul demande sur les valeurs d'une colonne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mesure {
    /// Valeurs presentes.
    Compte,
    Distinctes,
    /// Valeurs qui sont des nombres finis.
    Nombres,
    Somme,
    /// Plus grand nombre de decimales ecrites.
    Decimales,
    Carres,
    Min,
    Max,
}

/// Expression d'un `GROUP BY`.
pub struct Cle {
    pub sql: String,
    /// Une constante ne se regroupe pas.
    pub constante: bool,
}

pub trait Dialecte: Sync {
    /// Nom de colonne entre guillemets.
    fn nom(&self, s: &str) -> String;

    /// Nom de table, ou de schema, donne sans guillemets.
    fn table(&self, s: &str) -> String {
        self.nom(s)
    }

    /// Texte entre apostrophes.
    fn litteral(&self, s: &str) -> String;

    /// Texte d'une date et heure en UTC, a comparer a une colonne qui porte son
    /// fuseau.
    fn instant(&self, utc: &str) -> String {
        self.litteral(utc)
    }

    /// Valeur mise a la place d'un `?`.
    fn parametre(&self, v: &str) -> String {
        self.litteral(v)
    }

    /// Requete qui ne sert qu'a eprouver la connexion.
    fn essai(&self) -> &'static str {
        "SELECT 1 AS n"
    }

    /// Date et heure a comparer par `>=` ou `<` a cette colonne ; en UTC si elle
    /// porte son fuseau, sinon dans celui de la base.
    fn moment(&self, c: &Colonne, t: &str) -> String {
        match c.situee {
            true => self.instant(t),
            false => self.litteral(t),
        }
    }

    /// Suit une requete entre parentheses, pour la nommer `q`.
    fn alias(&self) -> &'static str {
        " AS q"
    }

    /// Suit la table ou l'on cherche une cle avant de l'ajouter.
    fn verrou(&self) -> &'static str {
        ""
    }

    /// Colonne convertie en texte, pour la comparer a des textes.
    fn en_texte(&self, c: &Colonne) -> Option<String>;

    fn vrai(&self) -> &'static str;
    fn faux(&self) -> &'static str;

    /// Vrai si la condition est fausse ou inconnue.
    fn non(&self, condition: &str) -> String;

    /// Condition vraie si la colonne a une valeur non vide.
    fn presente(&self, c: &Colonne) -> Option<String>;

    /// Comparaison a un nombre. `strict` : une valeur qui n'est pas un nombre
    /// fini ne verifie rien, comme dans `where`.
    fn nombre(&self, c: &Colonne, op: &str, n: &Nb, strict: bool) -> Option<String>;

    /// Comparaison de `search` a un texte ASCII en minuscules, sans joker.
    fn sans_casse(&self, c: &Colonne, op: &str, v: &str) -> Option<String>;

    /// `=` ou `!=` de `search` a un motif `*`, ASCII et en minuscules.
    fn motif(&self, c: &Colonne, egal: bool, motif: &str) -> Option<String>;

    /// Comparaison de `where` a un texte, casse comprise.
    fn exacte(&self, c: &Colonne, op: &str, v: &str) -> Option<String>;

    /// Cle d'un regroupement par cette colonne.
    fn cle(&self, c: &Colonne) -> Option<String>;
    fn cle_absente(&self) -> &'static str;
    /// Valeur de la colonne, d'apres la cle rendue.
    fn relire(&self, c: &Colonne, cle: String) -> String {
        let _ = c;
        cle
    }

    fn mesure(&self, m: Mesure, c: &Colonne) -> Option<String>;

    /// Texte de la colonne, `sinon` si elle est nulle ou vide ou s'il n'y en a
    /// pas.
    fn texte_ou(&self, c: Option<&Colonne>, sinon: &str) -> String;

    /// Secondes depuis 1970 d'une date, a la milliseconde inferieure.
    /// `decalage` : minutes d'avance des dates qui ne portent pas leur fuseau.
    fn epoque(&self, c: &Colonne, decalage: i32) -> Option<String>;

    /// Condition qui ecarte les valeurs d'une date qui n'en sont pas.
    fn finie(&self, c: &Colonne) -> Option<String> {
        let _ = c;
        None
    }

    /// Debut de l'intervalle de `pas` secondes qui contient une date.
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

    /// Requete dont la requete donnee devient la source, essayees dans cet
    /// ordre jusqu'a ce que la base en accepte une ; aucune si toutes passent.
    fn sources(&self, sql: &str) -> Vec<String> {
        let _ = sql;
        Vec::new()
    }

    /// Vrai si l'ordre des lignes se perd dans une requete qui l'entoure.
    fn perd_l_ordre(&self) -> bool {
        false
    }

    /// Les `n` premieres lignes d'une requete deja triee.
    fn premieres_triees(&self, sql: &str, n: usize) -> String;

    /// `SELECT * FROM <source>` borne a `n` lignes.
    fn premieres(&self, de: &str, n: usize) -> String;
}

/// Jour entier `2026-01-05`, sans ses tirets.
pub fn jour(v: &str) -> Option<String> {
    let d = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").ok()?;
    (v.len() == 10).then(|| d.format("%Y%m%d").to_string())
}

/// Ecriture SQL d'un nombre. Un entier garde tous ses chiffres.
pub fn nombre(n: &Nb) -> String {
    let brut = n.txt.as_deref().unwrap_or_default();
    let corps = brut.strip_prefix('-').unwrap_or(brut);
    if !corps.is_empty() && corps.bytes().all(|c| c.is_ascii_digit()) {
        brut.to_string()
    } else {
        n.court()
    }
}

/// Motif `*` traduit pour `LIKE`, ou `speciaux` se protegent.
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

/// Texte d'une colonne, tel qu'urbex le lit ; une valeur vide y est absente.
fn texte(c: &Colonne) -> Option<String> {
    let nom = Postgres.nom(&c.nom);
    Some(match c.classe {
        Classe::Texte => format!("nullif({nom}::text, '')"),
        Classe::Autre | Classe::Convertie => return None,
        _ => format!("{nom}::text"),
    })
}

/// Vrai si la colonne porte un nombre fini.
fn fini(c: &Colonne) -> String {
    let nom = Postgres.nom(&c.nom);
    if c.classe == Classe::Decimal {
        // Sans convertir en texte : l'echelle de `NaN` et de l'infini est nulle.
        return format!("scale({nom}) IS NOT NULL");
    }
    format!("{nom}::text NOT IN ('NaN', 'Infinity', '-Infinity')")
}

impl Postgres {
    /// Comparaison d'une date a un texte : celle des textes. `>=` et `<` a un
    /// jour entier valent autant sur la date, ou un index peut servir.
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

    /// Le caractere nul n'existe pas dans PostgreSQL.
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
            // 0.1 sur 4 octets n'est pas 0.1 : urbex compare son ecriture.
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
            // Sans fonction autour de la colonne, un index peut servir.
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
        // `NaN` et l'infini sont des textes pour urbex : ils ne comptent pas.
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

/// SQL Server. Ses comparaisons de textes ignorent la casse, selon la base, et
/// toujours les espaces de fin : urbex compare octet par octet, avec un point
/// ajoute a la fin.
pub struct SqlServer;

impl SqlServer {
    /// Texte suivi d'un point ; nul si la valeur est vide.
    fn pointe(&self, c: &Colonne) -> Option<String> {
        if c.classe != Classe::Texte {
            return None;
        }
        let nom = self.nom(&c.nom);
        // Un texte borne serait coupe par l'ajout du point.
        let t = if c.long {
            format!("CAST({nom} AS nvarchar(max))")
        } else {
            nom
        };
        Some(format!(
            "NULLIF({t} COLLATE Latin1_General_100_BIN2 + N'.', N'.')"
        ))
    }

    /// Une date se compare a un jour entier. Une heure n'a la meme place dans
    /// les deux ordres, celui des textes et celui du temps, que pour `>=` et `<`.
    fn date(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let permis = c.classe == Classe::Date || matches!(op, ">=" | "<");
        let j = jour(v).filter(|_| permis)?;
        Some(format!("{} {op} '{j}'", self.nom(&c.nom)))
    }

    /// `= true` et ses variantes.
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

    /// Une autre ecriture ne peut pas ajouter la meme cle entre-temps.
    fn verrou(&self) -> &'static str {
        " WITH (UPDLOCK, HOLDLOCK)"
    }

    /// Une comparaison convertit deja ; l'index d'un texte peut servir.
    fn en_texte(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            Classe::Texte => Some(nom),
            // La base les ecrit autrement qu'urbex.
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
            // Sans exposant, le nombre serait un decimal, converti ensuite.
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
            // La premiere condition, plus large, laisse servir un index.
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
        // Un entier deborderait de sa taille, `money` perdrait ses decimales.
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
            // Un flottant n'a pas de nombre de decimales connu de la base.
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
            // `= N''` tiendrait des espaces pour vides.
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

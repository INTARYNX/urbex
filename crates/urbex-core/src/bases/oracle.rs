//! Oracle, par son pilote tout en Rust. Une requete de l'utilisateur se joue dans
//! une transaction en lecture seule ; ce qu'ecrit urbex passe par des variables.

use super::dialecte::{jour, like, nombre, Dialecte, Mesure};
use super::objets::Sortie;
use super::{Base, Classe, Colonne, Connexion, Rangee};
use crate::langage::Nb;
use anyhow::{anyhow, bail, Context, Result};
use chrono::{NaiveDateTime, Timelike};
use oracledb::{
    BindParameters, JsonValue, Metadata, OracleIntervalDS, OracleIntervalYM, OracleNumber,
    OracleTimestamp, Row, Statement, ToDbValue,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Lignes echangees d'un coup avec le serveur.
const LOT: usize = 1_000;
/// Octets d'un texte ecrit dans une requete.
const TEXTE: usize = 4_000;
/// Ecriture des dates, dans les deux sens.
const FORME: &str = "YYYY-MM-DD HH24:MI:SS.FF";

pub struct Oracle {
    c: oracledb::Connection,
}

fn dire(e: oracledb::Error) -> anyhow::Error {
    let mut t = e.to_string();
    // `stream operation failed` ne dit rien sans sa cause.
    if let Some(cause) = std::error::Error::source(&e).map(ToString::to_string) {
        if !t.contains(&cause) {
            t += &format!(": {cause}");
        }
    }
    // Le serveur ajoute l'adresse de sa documentation.
    let l = t.lines().filter(|l| !l.trim_start().starts_with("Help:"));
    anyhow!("{}", l.collect::<Vec<_>>().join("\n").trim_end())
}

/// Le dossier que veut le pilote pour une autorite. Il n'y a que des certificats.
struct Portefeuille(PathBuf);

impl Portefeuille {
    fn new(autorite: &Path) -> Result<Portefeuille> {
        const FIN: &str = "-----END CERTIFICATE-----";
        let lu = std::fs::read_to_string(autorite);
        let lu = lu.with_context(|| format!("lecture de {}", autorite.display()))?;
        let mut pem = String::new();
        for bloc in lu.split_inclusive(FIN) {
            if let Some(i) = bloc.find("-----BEGIN CERTIFICATE-----") {
                pem += &bloc[i..];
                pem.push('\n');
            }
        }
        let mut hasard = [0u8; 16];
        getrandom::fill(&mut hasard).map_err(|e| anyhow!("{e}"))?;
        let nom = format!("urbex-{:032x}", u128::from_be_bytes(hasard));
        let dossier = std::env::temp_dir().join(nom);
        std::fs::create_dir(&dossier)?;
        let p = Portefeuille(dossier);
        std::fs::write(p.0.join("ewallet.pem"), pem)?;
        Ok(p)
    }
}

impl Drop for Portefeuille {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ce qui designe la base, pour le pilote. `cle` : `SID` ou `SERVICE_NAME`.
fn adresse(c: &Connexion, cle: &str) -> Result<String> {
    let propre = |v: &str| {
        let permis = |c: char| c.is_alphanumeric() || "._-:$#".contains(c);
        !v.is_empty() && v.chars().all(permis)
    };
    // Le pilote ne supporte pas un nom que TLS refuse.
    let nomme = !c.ssl || rustls::pki_types::ServerName::try_from(c.hote.as_str()).is_ok();
    if !propre(&c.hote) || !nomme {
        bail!("'{}' is not a valid host name.", c.hote);
    }
    if !propre(&c.base) {
        bail!("'{}' is not a valid SID or service name.", c.base);
    }
    let (protocole, port) = if c.ssl { ("tcps", 2484) } else { ("tcp", 1521) };
    Ok(format!(
        "(DESCRIPTION=(ADDRESS=(PROTOCOL={protocole})(HOST={})(PORT={}))(CONNECT_DATA=({cle}={})))",
        c.hote,
        c.port.unwrap_or(port),
        c.base
    ))
}

/// La requete sans ses textes, ses noms entre guillemets ni ses commentaires.
fn mots(sql: &str) -> String {
    let mut out = String::new();
    let mut r = sql;
    while let Some(c) = r.chars().next() {
        let suite = |ferme: &str, de: usize| {
            let i = r.get(de..).and_then(|t| t.find(ferme));
            i.map_or(r.len(), |i| de + i + ferme.len())
        };
        let n = match c {
            '\'' => suite("'", 1),
            '"' => suite("\"", 1),
            '-' if r.starts_with("--") => suite("\n", 2),
            '/' if r.starts_with("/*") => suite("*/", 2),
            c => {
                out.push(c);
                r = &r[c.len_utf8()..];
                continue;
            }
        };
        out.push(' ');
        r = &r[n..];
    }
    out
}

/// Vrai si la requete porte son propre PL/SQL, qui pourrait ecrire dans une
/// transaction a lui.
fn porte_du_plsql(sql: &str) -> bool {
    let mots = mots(sql).to_lowercase();
    let mots: Vec<&str> = mots.split_whitespace().collect();
    mots.windows(2)
        .any(|m| m[0].ends_with("with") && matches!(m[1], "function" | "procedure"))
        || mots.contains(&"autonomous_transaction")
}

fn colonne(m: &Metadata) -> Result<Colonne> {
    let genre = m.db_type();
    let nationale = genre == oracledb::DB_TYPE_NVARCHAR || genre == oracledb::DB_TYPE_NCHAR;
    let bourree = genre == oracledb::DB_TYPE_CHAR || genre == oracledb::DB_TYPE_NCHAR;
    let date = genre == oracledb::DB_TYPE_DATE;
    let situee =
        genre == oracledb::DB_TYPE_TIMESTAMP_TZ || genre == oracledb::DB_TYPE_TIMESTAMP_LTZ;
    let classe = if nationale || bourree || genre == oracledb::DB_TYPE_VARCHAR {
        Classe::Texte
    } else if genre == oracledb::DB_TYPE_NUMBER {
        match m.precision() > 0 && (-84..=0).contains(&m.scale()) {
            true => Classe::Entier,
            false => Classe::Decimal,
        }
    } else if genre == oracledb::DB_TYPE_BINARY_DOUBLE {
        Classe::Double
    } else if genre == oracledb::DB_TYPE_BINARY_FLOAT {
        Classe::Simple
    } else if date || situee || genre == oracledb::DB_TYPE_TIMESTAMP {
        Classe::Instant
    } else if genre == oracledb::DB_TYPE_BOOLEAN {
        Classe::Booleen
    } else if [
        oracledb::DB_TYPE_LONG,
        oracledb::DB_TYPE_LONG_NVARCHAR,
        oracledb::DB_TYPE_LONG_RAW,
        oracledb::DB_TYPE_RAW,
        oracledb::DB_TYPE_ROWID,
        oracledb::DB_TYPE_UROWID,
        oracledb::DB_TYPE_JSON,
        oracledb::DB_TYPE_INTERVAL_DS,
        oracledb::DB_TYPE_INTERVAL_YM,
    ]
    .contains(&genre)
    {
        Classe::Autre
    } else {
        bail!(
            "The type {} of the column '{}' is not supported: convert it to text in the query.",
            m.data_type(),
            m.name()
        );
    };
    Ok(Colonne {
        // Un DATE s'arrete a la seconde.
        echelle: u32::from(classe == Classe::Instant && !date),
        situee,
        bourree,
        nationale,
        ..Colonne::new(m.name(), classe)
    })
}

/// `2026-01-05 10:00:00.5`, sans zero final ; `+00` si l'instant est en UTC.
fn date(t: &OracleTimestamp) -> String {
    let mut out = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    if t.nanoseconds() > 0 {
        out += format!(".{:09}", t.nanoseconds()).trim_end_matches('0');
    }
    if t.is_utc() {
        out += "+00";
    }
    out
}

/// `1 2:3:4.5` et `1-2`, comme le pilote JDBC.
fn jours(i: &OracleIntervalDS) -> String {
    let negatif = i.days() < 0
        || [i.hours(), i.minutes(), i.seconds()].iter().any(|v| *v < 0)
        || i.nanoseconds() < 0;
    let fraction = format!("{:09}", i.nanoseconds().unsigned_abs());
    let fraction = match fraction.trim_end_matches('0') {
        "" => "0",
        f => f,
    };
    format!(
        "{}{} {}:{}:{}.{fraction}",
        if negatif { "-" } else { "" },
        i.days().unsigned_abs(),
        i.hours().unsigned_abs(),
        i.minutes().unsigned_abs(),
        i.seconds().unsigned_abs()
    )
}

fn mois(i: &OracleIntervalYM) -> String {
    let signe = if i.years() < 0 || i.months() < 0 {
        "-"
    } else {
        ""
    };
    let (a, m) = (i.years().unsigned_abs(), i.months().unsigned_abs());
    format!("{signe}{a}-{m}")
}

fn hexa(v: &[u8]) -> String {
    v.iter().fold(String::new(), |s, o| s + &format!("{o:02X}"))
}

fn flottant(v: f64, ecrit: String) -> String {
    match v {
        v if v.is_nan() => "NaN".into(),
        v if v.is_infinite() && v > 0.0 => "Infinity".into(),
        v if v.is_infinite() => "-Infinity".into(),
        _ => ecrit,
    }
}

fn json(v: &JsonValue) -> serde_json::Value {
    use serde_json::Value as V;
    match v {
        JsonValue::BinaryDouble(v) => serde_json::json!(v),
        JsonValue::BinaryFloat(v) => serde_json::json!(v),
        JsonValue::Boolean(v) => V::Bool(*v),
        JsonValue::IntervalDS(v) => V::String(jours(v)),
        JsonValue::IntervalYM(v) => V::String(mois(v)),
        JsonValue::JsonArray(l) => V::Array(l.iter().map(json).collect()),
        JsonValue::JsonId(v) | JsonValue::Raw(v) => V::String(hexa(v)),
        JsonValue::JsonObject(o) => {
            V::Object(o.iter().map(|(k, v)| (k.clone(), json(v))).collect())
        }
        JsonValue::Null | JsonValue::Vector(_) => V::Null,
        JsonValue::Number(n) => serde_json::from_str(&n.to_string()).unwrap_or(V::Null),
        JsonValue::String(v) => V::String(v.clone()),
        JsonValue::Timestamp(t) => V::String(date(t)),
    }
}

/// Texte d'une valeur, tel qu'urbex la garde.
fn texte(r: &Row, i: usize) -> Result<Option<String>> {
    let genre = r.columns()[i].db_type();
    macro_rules! lu {
        ($t:ty, $f:expr) => {
            r.get::<Option<$t>>(i).map_err(dire)?.map($f)
        };
    }
    let v = if genre == oracledb::DB_TYPE_NUMBER {
        lu!(OracleNumber, |v| v.to_string())
    } else if genre == oracledb::DB_TYPE_BINARY_DOUBLE {
        lu!(f64, |v| flottant(v, v.to_string()))
    } else if genre == oracledb::DB_TYPE_BINARY_FLOAT {
        lu!(f32, |v| flottant(v.into(), v.to_string()))
    } else if genre == oracledb::DB_TYPE_BOOLEAN {
        lu!(bool, |v| v.to_string())
    } else if genre == oracledb::DB_TYPE_RAW || genre == oracledb::DB_TYPE_LONG_RAW {
        lu!(Vec<u8>, |v| hexa(&v))
    } else if genre == oracledb::DB_TYPE_JSON {
        lu!(JsonValue, |v| json(&v).to_string())
    } else if genre == oracledb::DB_TYPE_INTERVAL_DS {
        lu!(OracleIntervalDS, |v| jours(&v))
    } else if genre == oracledb::DB_TYPE_INTERVAL_YM {
        lu!(OracleIntervalYM, |v| mois(&v))
    } else if [
        oracledb::DB_TYPE_DATE,
        oracledb::DB_TYPE_TIMESTAMP,
        oracledb::DB_TYPE_TIMESTAMP_TZ,
        oracledb::DB_TYPE_TIMESTAMP_LTZ,
    ]
    .contains(&genre)
    {
        lu!(OracleTimestamp, |v| date(&v))
    } else {
        lu!(String, |v| v)
    };
    // Un CLOB vide n'est pas nul, les autres textes vides le sont.
    Ok(v.filter(|v| !v.is_empty()))
}

impl Oracle {
    pub fn ouvrir(
        c: &Connexion,
        mot_de_passe: &str,
        autorite: Option<&Path>,
        delai: u64,
    ) -> Result<Oracle> {
        crate::tls::installer_fournisseur();
        let portefeuille = match autorite.filter(|_| c.ssl) {
            Some(f) => Some(Portefeuille::new(f)?),
            None => None,
        };
        let joindre = |cle: &str| -> Result<oracledb::Connection> {
            let mut config = oracledb::Config::default()
                .set_credentials(&c.utilisateur, mot_de_passe)
                .set_transport_connect_timeout(Some(Duration::from_secs(10)))
                .set_program("urbex")
                .and_then(|x| x.set_connect_string(&adresse(c, cle).unwrap_or_default()))
                .map_err(dire)?;
            if let Some(p) = &portefeuille {
                config = config.set_wallet_location(p.0.display().to_string());
            }
            oracledb::connect(config).map_err(dire)
        };
        adresse(c, "SID")?;
        let c = match c.genre.as_str() {
            // Comme `jdbc:oracle:thin:@hote:port:SID` ; une base rattachee n'a
            // qu'un nom de service.
            "oracle" => joindre("SID").or_else(|e| match joindre("SERVICE_NAME") {
                Ok(c) => Ok(c),
                Err(autre) if e.to_string().contains("12505") => Err(autre),
                Err(_) => Err(e),
            }),
            _ => joindre("SERVICE_NAME"),
        }?;
        let mut o = Oracle { c };
        // Un nombre et une date ecrits ne dependent pas de la langue du compte.
        o.jouer(&format!(
            "ALTER SESSION SET NLS_LANGUAGE = 'AMERICAN' NLS_TERRITORY = 'AMERICA' \
             NLS_NUMERIC_CHARACTERS = '.,' NLS_COMP = 'BINARY' NLS_SORT = 'BINARY' \
             NLS_DATE_FORMAT = 'YYYY-MM-DD HH24:MI:SS' NLS_TIMESTAMP_FORMAT = '{FORME}' \
             NLS_TIMESTAMP_TZ_FORMAT = '{FORME}TZH:TZM' TIME_ZONE = '+00:00'"
        ))?;
        let delai = (delai > 0).then(|| Duration::from_secs(delai));
        o.c.set_call_timeout(delai).map_err(dire)?;
        Ok(o)
    }

    fn jouer(&mut self, sql: &str) -> Result<()> {
        self.c.execute(sql, &[]).map(|_| ()).map_err(dire)
    }

    /// Prepare une requete, sans rien envoyer au serveur.
    fn preparer(&self, sql: &str, lot: usize) -> Result<Statement> {
        if porte_du_plsql(sql) {
            bail!("PL/SQL is not allowed in the query.");
        }
        let q = self.c.statement(sql).map_err(dire)?;
        // Le pilote (26.0.0-beta.7) joue mal une requete decrite puis reprise de
        // son cache, si elle rend un CLOB : ORA-01002.
        let q = q.exclude_from_cache();
        let q = q.fetch_array_size(lot as u32).prefetch_rows(lot as u32);
        let q = q.build().map_err(dire)?;
        // Le serveur execute certaines instructions des leur analyse.
        if !q.is_query() {
            bail!("Only one SELECT statement is allowed.");
        }
        Ok(q)
    }

    fn parcourir(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        let q = self.preparer(sql, max.clamp(1, LOT))?;
        let mut out = Vec::new();
        for r in q.query(&[]).map_err(dire)?.take(max) {
            let r = r.map_err(dire)?;
            let l: Result<Rangee> = (0..r.columns().len()).map(|i| texte(&r, i)).collect();
            out.push(l?);
        }
        Ok(out)
    }

    /// Joue une suite d'ecritures : tout, ou rien.
    fn valider(&mut self, faire: impl FnOnce(&mut Oracle) -> Result<()>) -> Result<()> {
        let r = faire(self).and_then(|_| self.c.commit().map_err(dire));
        if r.is_err() {
            // Liaison rompue : le serveur annule de lui-meme.
            let _ = self.c.rollback();
        }
        r
    }
}

impl Base for Oracle {
    fn dialecte(&self) -> &'static dyn Dialecte {
        &Langue
    }

    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>> {
        let mut q = self.preparer(sql, LOT)?;
        q.ensure_fully_parsed().map_err(dire)?;
        q.out_metadata().iter().map(colonne).collect()
    }

    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        let mut essais = 0;
        loop {
            self.jouer("SET TRANSACTION READ ONLY")?;
            let out = self.parcourir(sql, max);
            let fin = self.c.rollback().map_err(dire);
            match out {
                // La table vient d'etre creee ou changee, a l'instant.
                Err(e) if essais < 5 && e.to_string().contains("ORA-01466") => {
                    essais += 1;
                    std::thread::sleep(Duration::from_secs(1));
                }
                out => return out.and_then(|l| fin.map(|_| l)),
            }
        }
    }

    fn ecrire(&mut self, textes: &[String]) -> Result<()> {
        self.valider(|o| textes.iter().try_for_each(|t| o.jouer(t)))
    }

    fn inscrire(&mut self, s: &Sortie, colonnes: &[Colonne], lignes: &[Rangee]) -> Result<()> {
        let (sql, ordre) = inscription(s, colonnes);
        self.valider(|o| {
            for l in lignes.chunks(LOT) {
                let l: Vec<Vec<&dyn ToDbValue>> = l
                    .iter()
                    .map(|l| ordre.iter().map(|i| &l[*i] as &dyn ToDbValue).collect())
                    .collect();
                let l: Vec<&[&dyn ToDbValue]> = l.iter().map(Vec::as_slice).collect();
                o.c.execute_batch(&sql, BindParameters::Slice(&l))
                    .map_err(dire)?;
            }
            Ok(())
        })
    }
}

/// Le texte qui ecrit une ligne, et la colonne de chacune de ses variables.
fn inscription(s: &Sortie, colonnes: &[Colonne]) -> (String, Vec<usize>) {
    let table = &s.table;
    let noms: Vec<String> = s.colonnes.iter().map(|c| Langue.nom(&c.1)).collect();
    let valeur = |i: usize| {
        let (v, c) = (format!(":{}", i + 1), &colonnes[i]);
        match c.classe {
            Classe::Instant if c.situee => format!("TO_TIMESTAMP_TZ({v}, '{FORME}TZH:TZM')"),
            Classe::Instant if c.echelle == 0 => {
                format!("CAST(TO_TIMESTAMP({v}, '{FORME}') AS DATE)")
            }
            Classe::Instant => format!("TO_TIMESTAMP({v}, '{FORME}')"),
            Classe::Booleen => format!("TO_BOOLEAN({v})"),
            _ => v,
        }
    };
    let toutes: Vec<String> = (0..noms.len()).map(valeur).collect();
    let ajout = format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        noms.join(", "),
        toutes.join(", ")
    );
    let rang = |c: &String| s.colonnes.iter().position(|x| x.1 == *c);
    let Some(k) = s.cle.as_ref().and_then(rang) else {
        return (ajout, (0..noms.len()).collect());
    };
    // Une cle de type CHAR se compare sans ses espaces de fin.
    let cle = match (colonnes[k].bourree, colonnes[k].nationale) {
        (true, true) => format!("CAST({} AS NCHAR(1000))", toutes[k]),
        (true, false) => format!("CAST({} AS CHAR(2000))", toutes[k]),
        _ => toutes[k].clone(),
    };
    let meme = format!("{} = {cle}", noms[k]);
    let mut ordre: Vec<usize> = (0..noms.len()).filter(|i| *i != k).collect();
    // Sans supposer d'index unique : remplacer, puis ajouter si la cle manque.
    let remplacer = match ordre.is_empty() {
        true => format!(
            "DECLARE n NUMBER; BEGIN SELECT COUNT(*) INTO n FROM {table} WHERE {meme}; IF n = 0"
        ),
        false => {
            let l: Vec<String> = ordre
                .iter()
                .map(|i| format!("{} = {}", noms[*i], toutes[*i]))
                .collect();
            let l = l.join(", ");
            format!("BEGIN UPDATE {table} SET {l} WHERE {meme}; IF SQL%ROWCOUNT = 0")
        }
    };
    ordre.push(k);
    (format!("{remplacer} THEN {ajout}; END IF; END;"), ordre)
}

/// Un texte vide y est nul. Une comparaison d'une colonne CHAR ignore les espaces
/// de fin : urbex la convertit d'abord.
pub struct Langue;

impl Langue {
    /// Colonne de texte, telle qu'urbex la lit.
    fn texte(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match (c.classe, c.bourree, c.nationale) {
            (Classe::Texte, true, true) => Some(format!("TO_NCHAR({nom})")),
            (Classe::Texte, true, false) => Some(format!("TO_CHAR({nom})")),
            (Classe::Texte, ..) => Some(nom),
            _ => None,
        }
    }

    /// Une heure n'a la meme place dans les deux ordres, celui des textes et celui
    /// du temps, que pour `>=` et `<` a un jour entier.
    fn date(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        jour(v).filter(|_| matches!(op, ">=" | "<"))?;
        Some(format!("{} {op} DATE '{v}'", self.nom(&c.nom)))
    }

    fn booleen(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let nom = self.nom(&c.nom);
        Some(match (op, v) {
            ("=", "true") | ("<>", "false") => format!("{nom} = TRUE"),
            ("=", "false") | ("<>", "true") => format!("{nom} = FALSE"),
            ("=", _) => self.faux().into(),
            ("<>", _) => format!("{nom} IS NOT NULL"),
            _ => return None,
        })
    }

    /// Vrai si le flottant est un nombre fini ; les autres types le sont toujours.
    fn fini(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        matches!(c.classe, Classe::Double | Classe::Simple)
            .then(|| format!("{nom} IS NOT NAN AND {nom} IS NOT INFINITE"))
    }

    /// Nombre de decimales ecrites.
    fn decimales(&self, nom: &str) -> String {
        let t = format!("TO_CHAR({nom}, 'TM9')");
        format!("CASE WHEN INSTR({t}, '.') > 0 THEN LENGTH({t}) - INSTR({t}, '.') ELSE 0 END")
    }
}

impl Dialecte for Langue {
    fn nom(&self, s: &str) -> String {
        // Un guillemet n'est permis dans aucun nom.
        format!("\"{}\"", s.replace(['"', '\0'], ""))
    }

    /// En majuscules, comme Oracle, sauf entre guillemets.
    fn table(&self, s: &str) -> String {
        match s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            Some(exact) => self.nom(exact),
            None => self.nom(&s.to_uppercase()),
        }
    }

    fn litteral(&self, s: &str) -> String {
        let cite = |t: &str| format!("'{}'", t.replace('\'', "''"));
        if s.len() <= TEXTE {
            return cite(s);
        }
        let mut l = Vec::new();
        let mut r = s;
        while !r.is_empty() {
            let mut n = r.len().min(TEXTE);
            while !r.is_char_boundary(n) {
                n -= 1;
            }
            l.push(format!("TO_CLOB({})", cite(&r[..n])));
            r = &r[n..];
        }
        l.join(" || ")
    }

    /// Un instant tel qu'urbex le rend reste un instant : Oracle ne lirait pas le
    /// fuseau de ce texte pour toutes ses colonnes.
    fn parametre(&self, v: &str) -> String {
        let lu = v.strip_suffix(":00").unwrap_or(v).strip_suffix("+00");
        let lu = lu.filter(|t| NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S%.f").is_ok());
        match lu {
            Some(t) => format!("TIMESTAMP '{t} +00:00'"),
            None => self.litteral(v),
        }
    }

    fn essai(&self) -> &'static str {
        "SELECT 1 AS n FROM dual"
    }

    /// Comparer un DATE a un DATE laisse servir son index. Il s'arrete a la
    /// seconde : `>=` et `<` valent autant sur la seconde suivante.
    fn moment(&self, c: &Colonne, t: &str) -> String {
        if c.situee {
            return format!("TIMESTAMP '{t} +00:00'");
        }
        let lu = NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S%.f").ok();
        let Some(d) = lu.filter(|_| c.echelle == 0) else {
            return format!("TIMESTAMP '{t}'");
        };
        let d = match d.nanosecond() {
            0 => d,
            n => d + chrono::Duration::nanoseconds(1_000_000_000 - i64::from(n)),
        };
        format!(
            "TO_DATE('{}', 'YYYY-MM-DD HH24:MI:SS')",
            d.format("%Y-%m-%d %H:%M:%S")
        )
    }

    fn en_texte(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            Classe::Texte => self.texte(c),
            Classe::Entier => Some(format!("TO_CHAR({nom})")),
            // La base n'ecrit pas le zero de `0.5`.
            Classe::Decimal => Some(format!(
                "REGEXP_REPLACE(TO_CHAR({nom}, 'TM9'), '^(-?)\\.', '\\10.')"
            )),
            _ => None,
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
        (c.classe != Classe::Autre).then(|| format!("{} IS NOT NULL", self.nom(&c.nom)))
    }

    fn nombre(&self, c: &Colonne, op: &str, n: &Nb, strict: bool) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            // NaN y est plus grand que tout nombre.
            Classe::Double => {
                let t = format!("{nom} {op} {:e}d", n.v);
                Some(match self.fini(c).filter(|_| strict && op != "=") {
                    Some(f) => format!("({t} AND {f})"),
                    None => t,
                })
            }
            Classe::Entier | Classe::Decimal => {
                let t = nombre(n);
                (t.len() <= 38).then(|| format!("{nom} {op} {t}"))
            }
            _ => None,
        }
    }

    fn sans_casse(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        match c.classe {
            Classe::Instant => self.date(c, op, v),
            Classe::Booleen => self.booleen(c, op, v),
            Classe::Texte if matches!(op, "=" | "<>") => Some(format!(
                "LOWER({}) {op} {}",
                self.texte(c)?,
                self.litteral(v)
            )),
            _ => None,
        }
    }

    fn motif(&self, c: &Colonne, egal: bool, motif: &str) -> Option<String> {
        let non = if egal { "" } else { "NOT " };
        let l = self.litteral(&like(motif, "%_"));
        Some(format!(
            "LOWER({}) {non}LIKE {l} ESCAPE '\\'",
            self.texte(c)?
        ))
    }

    fn exacte(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        match c.classe {
            Classe::Instant => self.date(c, op, v),
            Classe::Booleen => self.booleen(c, op, v),
            Classe::Texte if matches!(op, "=" | "<>") && (1..=TEXTE).contains(&v.len()) => {
                Some(format!("{} {op} {}", self.texte(c)?, self.litteral(v)))
            }
            _ => None,
        }
    }

    fn cle(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            Classe::Autre | Classe::Convertie => None,
            Classe::Texte => self.texte(c),
            // Le meme instant peut etre garde dans deux fuseaux.
            Classe::Instant if c.situee => {
                Some(format!("FROM_TZ(SYS_EXTRACT_UTC({nom}), '+00:00')"))
            }
            _ => Some(nom),
        }
    }

    fn cle_absente(&self) -> &'static str {
        "CAST(NULL AS VARCHAR2(1))"
    }

    fn mesure(&self, m: Mesure, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        if c.classe == Classe::Autre {
            return None;
        }
        // NaN et l'infini sont des textes pour urbex : ils ne comptent pas.
        let v = match self.fini(c) {
            Some(f) => format!("CASE WHEN {f} THEN {nom} END"),
            None => nom.clone(),
        };
        Some(match m {
            Mesure::Compte => format!("COUNT({nom})"),
            Mesure::Distinctes => format!("COUNT(DISTINCT {})", self.cle(c)?),
            Mesure::Min if c.classe == Classe::Instant => format!("MIN({nom})"),
            Mesure::Max if c.classe == Classe::Instant => format!("MAX({nom})"),
            _ if !c.classe.numerique() => return None,
            Mesure::Nombres => format!("COUNT({v})"),
            // Un flottant n'a pas de nombre de decimales connu de la base.
            Mesure::Decimales => match c.classe {
                Classe::Entier => "0".into(),
                Classe::Decimal => format!("MAX({})", self.decimales(&nom)),
                _ => return None,
            },
            _ if c.classe == Classe::Simple => return None,
            Mesure::Somme => format!("SUM({v})"),
            Mesure::Carres => format!("SUM({v} * {v})"),
            Mesure::Min => format!("MIN({v})"),
            Mesure::Max => format!("MAX({v})"),
        })
    }

    fn texte_ou(&self, c: Option<&Colonne>, sinon: &str) -> String {
        let sinon = self.litteral(sinon);
        match c {
            Some(c) if c.nationale => {
                format!(
                    "COALESCE(TO_NCHAR({}), TO_NCHAR({sinon}))",
                    self.nom(&c.nom)
                )
            }
            Some(c) => format!("COALESCE(TO_CHAR({}), TO_CHAR({sinon}))", self.nom(&c.nom)),
            None => format!("TO_CHAR({sinon})"),
        }
    }

    fn epoque(&self, c: &Colonne, decalage: i32) -> Option<String> {
        let nom = self.nom(&c.nom);
        let (secondes, decalage) = match c.classe {
            // En flottant, comme urbex : l'arrondi est le meme.
            _ if c.classe.numerique() => (format!("TO_BINARY_DOUBLE({nom})"), 0),
            Classe::Instant | Classe::Convertie => {
                let (t, d) = match c.situee {
                    true => (format!("SYS_EXTRACT_UTC({nom})"), 0),
                    false => (nom, decalage),
                };
                let s = format!(
                    "(ROUND((TRUNC({t}, 'MI') - DATE '1970-01-01') * 1440) * 60 \
                     + EXTRACT(SECOND FROM CAST({t} AS TIMESTAMP)))"
                );
                (s, d)
            }
            _ => return None,
        };
        let secondes = format!("FLOOR({secondes} * 1000) / 1000");
        Some(match decalage {
            0 => secondes,
            m => format!("{secondes} - {}", i64::from(m) * 60),
        })
    }

    fn finie(&self, c: &Colonne) -> Option<String> {
        self.fini(c)
    }

    fn intervalle(&self, c: &Colonne, pas: f64) -> Option<String> {
        if c.classe == Classe::Simple {
            return None;
        }
        let nom = self.nom(&c.nom);
        Some(format!(
            "FLOOR(TO_BINARY_DOUBLE({nom}) / {pas:e}d + 1e-9d) * {pas:e}d"
        ))
    }

    fn alias(&self) -> &'static str {
        " q"
    }

    /// Une requete seule n'est pas toujours une source : noms trop longs, `FOR
    /// UPDATE`.
    fn sources(&self, sql: &str) -> Vec<String> {
        vec![sql.to_string()]
    }

    fn perd_l_ordre(&self) -> bool {
        true
    }

    fn premieres_triees(&self, sql: &str, n: usize) -> String {
        format!("SELECT * FROM ({sql}\n) WHERE ROWNUM <= {n}")
    }

    fn premieres(&self, de: &str, n: usize) -> String {
        format!("SELECT * FROM (SELECT * FROM {de}) WHERE ROWNUM <= {n}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_plsql_d_une_requete_est_reconnu() {
        for q in [
            "WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; SELECT f FROM dual",
            "with /* x */ procedure p is begin null; end; select 1 from dual",
            "SELECT * FROM (WITH\nFUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; SELECT 1 a FROM dual)",
        ] {
            assert!(porte_du_plsql(q), "{q}");
        }
        for q in [
            "WITH d AS (SELECT 1 a FROM dual) SELECT * FROM d",
            "SELECT 'with function' a, 1 \"with function\" -- with function\n FROM dual",
        ] {
            assert!(!porte_du_plsql(q), "{q}");
        }
    }

    #[test]
    fn les_valeurs_ont_une_seule_ecriture() {
        let t = |ns| OracleTimestamp::new_timestamp(2026, 1, 5, 10, 0, 0, ns).unwrap();
        assert_eq!(date(&t(0)), "2026-01-05 10:00:00");
        assert_eq!(date(&t(500_000_000)), "2026-01-05 10:00:00.5");
        let t = OracleTimestamp::new_utc_timestamp(2026, 1, 5, 10, 0, 0, 0).unwrap();
        assert_eq!(date(&t), "2026-01-05 10:00:00+00");
        let i = OracleIntervalDS::new(-1, -2, -3, -4, -500_000_000);
        assert_eq!(jours(&i), "-1 2:3:4.5");
        assert_eq!(mois(&OracleIntervalYM::new(1, 2)), "1-2");
        assert_eq!(hexa(&[0, 255]), "00FF");
        assert_eq!(flottant(f64::INFINITY, "inf".into()), "Infinity");
    }

    #[test]
    fn un_date_se_borne_a_la_seconde() {
        let mut c = Colonne::new("D", Classe::Instant);
        let borne = |c: &Colonne, t: &str| Langue.moment(c, t);
        let seconde = |t: &str| format!("TO_DATE('{t}', 'YYYY-MM-DD HH24:MI:SS')");
        assert_eq!(
            borne(&c, "2025-12-31 23:59:59.001"),
            seconde("2026-01-01 00:00:00")
        );
        assert_eq!(
            borne(&c, "2026-01-01 00:00:00.000"),
            seconde("2026-01-01 00:00:00")
        );
        c.echelle = 1;
        assert_eq!(
            borne(&c, "2026-01-01 00:00:00.500"),
            "TIMESTAMP '2026-01-01 00:00:00.500'"
        );
    }

    #[test]
    fn un_long_texte_se_coupe_sans_couper_un_caractere() {
        let t = Langue.litteral(&"é'".repeat(1500));
        assert_eq!(t.matches("TO_CLOB(").count(), 2);
        assert_eq!(t.matches('é').count(), 1500);
        assert_eq!(Langue.litteral("l'x"), "'l''x'");
        let p = |v: &str| Langue.parametre(v);
        assert_eq!(
            p("2026-01-05 10:00:00.5+00"),
            "TIMESTAMP '2026-01-05 10:00:00.5 +00:00'"
        );
        assert_eq!(
            p("2026-01-05 10:00:00+00:00"),
            "TIMESTAMP '2026-01-05 10:00:00 +00:00'"
        );
        assert_eq!(p("2026-01-05 10:00:00"), "'2026-01-05 10:00:00'");
        assert_eq!(p("x+00"), "'x+00'");
    }

    #[test]
    fn un_nom_de_table_suit_la_regle_d_oracle() {
        assert_eq!(Langue.table("ventes"), "\"VENTES\"");
        assert_eq!(Langue.table("\"Ventes\""), "\"Ventes\"");
        assert_eq!(Langue.nom("ville"), "\"ville\"");
    }

    #[test]
    fn une_adresse_ne_porte_que_des_noms() {
        let mut c = Connexion {
            hote: "h".into(),
            base: "XE".into(),
            ..Default::default()
        };
        assert_eq!(
            adresse(&c, "SID").unwrap(),
            "(DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=h)(PORT=1521))(CONNECT_DATA=(SID=XE)))"
        );
        c.base = "XE)(X=1".into();
        assert!(adresse(&c, "SID").is_err());
        c.base = "XE".into();
        c.hote = "a b".into();
        assert!(adresse(&c, "SID").is_err());
    }

    #[test]
    fn une_cle_remplace_puis_ajoute() {
        let mut s = Sortie {
            table: "t".into(),
            colonnes: vec![("a".into(), "ID".into()), ("b".into(), "D".into())],
            ..Default::default()
        };
        let mut l = [
            Colonne::new("ID", Classe::Entier),
            Colonne::new("D", Classe::Texte),
        ];
        let (sql, ordre) = inscription(&s, &l);
        assert_eq!(sql, "INSERT INTO t (\"ID\", \"D\") VALUES (:1, :2)");
        assert_eq!(ordre, [0, 1]);
        s.cle = Some("ID".into());
        let (sql, ordre) = inscription(&s, &l);
        assert_eq!(
            sql,
            "BEGIN UPDATE t SET \"D\" = :2 WHERE \"ID\" = :1; IF SQL%ROWCOUNT = 0 THEN \
             INSERT INTO t (\"ID\", \"D\") VALUES (:1, :2); END IF; END;"
        );
        assert_eq!(ordre, [1, 0]);
        l[0].bourree = true;
        assert!(inscription(&s, &l).0.contains("= CAST(:1 AS CHAR(2000))"));
    }
}

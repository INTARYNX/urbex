//! SQL Server. It has no read-only transaction: a user's query goes through an API
//! cursor, which accepts only a single `SELECT`, in a transaction that is always
//! rolled back.

use super::dialecte::{Dialecte, SqlServer as Langue};
use super::{Base, Classe, Colonne, Connexion, Rangee};
use anyhow::{anyhow, bail, Context, Result};
use chrono::{Duration, NaiveDate, NaiveDateTime};
use std::path::Path;
use std::time::Duration as Delai;
use tiberius::{AuthMethod, Client, ColumnData, ColumnType, Config, EncryptionLevel, Row, ToSql};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

const LOT: usize = 10_000;

pub struct SqlServer {
    fil: tokio::runtime::Runtime,
    client: Client<Compat<TcpStream>>,
    decrite: Option<Decrite>,
}

/// The last query described. Describing costs the server more than reading a
/// management view: a query run again on the same link is described only once.
struct Decrite {
    sql: String,
    colonnes: Vec<Colonne>,
    /// Columns received at the first read; others afterwards are an error.
    recues: Option<Vec<(String, ColumnType)>>,
}

fn dire(e: tiberius::error::Error) -> anyhow::Error {
    match &e {
        tiberius::error::Error::Server(t) => anyhow!("{}", t.message()),
        _ => {
            // The driver adds advice for whoever writes Rust.
            let t = e.to_string();
            anyhow!("{}", t.split(" To connect anyway").next().unwrap_or(&t))
        }
    }
}

/// Class of a type described as `decimal(10,2)`.
fn classe(genre: &str) -> Classe {
    match genre.split('(').next().unwrap_or_default() {
        "tinyint" | "smallint" | "int" | "bigint" => Classe::Entier,
        "decimal" | "numeric" | "money" | "smallmoney" => Classe::Decimal,
        "float" => Classe::Double,
        "real" => Classe::Simple,
        "varchar" | "nvarchar" | "char" | "nchar" => Classe::Texte,
        "date" => Classe::Date,
        "datetime" | "datetime2" | "smalldatetime" | "datetimeoffset" => Classe::Instant,
        "bit" => Classe::Booleen,
        _ => Classe::Autre,
    }
}

/// `2026-01-05 10:00:00.5`, without a final zero.
fn instant(d: NaiveDateTime) -> String {
    let t = d.format("%Y-%m-%d %H:%M:%S%.9f").to_string();
    t.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Instant at `jours` from a date, plus nanoseconds.
fn depuis(annee: i32, jours: i64, nanos: i64) -> Option<NaiveDateTime> {
    NaiveDate::from_ymd_opt(annee, 1, 1)?
        .and_hms_opt(0, 0, 0)?
        .checked_add_signed(Duration::days(jours))?
        .checked_add_signed(Duration::nanoseconds(nanos))
}

fn nanos(t: tiberius::time::Time) -> i64 {
    t.increments() as i64 * 10i64.pow(9 - u32::from(t.scale().min(7)))
}

/// Text of a value, as urbex keeps it.
fn texte(v: ColumnData) -> Option<String> {
    use ColumnData as C;
    Some(match v {
        C::U8(v) => v?.to_string(),
        C::I16(v) => v?.to_string(),
        C::I32(v) => v?.to_string(),
        C::I64(v) => v?.to_string(),
        C::F32(v) => format!("{}", v?),
        C::F64(v) => format!("{}", v?),
        C::Bit(v) => v?.to_string(),
        C::String(v) => v?.into_owned(),
        C::Guid(v) => v?.to_string().to_uppercase(),
        C::Binary(v) => v?
            .iter()
            .fold("0x".to_string(), |s, o| s + &format!("{o:02X}")),
        C::Numeric(v) => {
            let v = v?;
            let e = usize::from(v.scale());
            let signe = if v.value() < 0 { "-" } else { "" };
            let t = format!("{:0>1$}", v.value().unsigned_abs(), e + 1);
            let (ent, dec) = t.split_at(t.len() - e);
            match dec {
                "" => format!("{signe}{ent}"),
                _ => format!("{signe}{ent}.{dec}"),
            }
        }
        C::Xml(v) => v?.to_string(),
        C::DateTime(v) => {
            // In three hundredths of a second, rounded to the millisecond.
            let v = v?;
            let ms = (i64::from(v.seconds_fragments()) * 10 + 1) / 3;
            instant(depuis(1900, v.days().into(), ms * 1_000_000)?)
        }
        C::SmallDateTime(v) => {
            let v = v?;
            let minutes = i64::from(v.seconds_fragments());
            instant(depuis(1900, v.days().into(), minutes * 60_000_000_000)?)
        }
        C::Date(v) => depuis(1, v?.days().into(), 0)?.date().to_string(),
        C::Time(v) => {
            let t = instant(depuis(1, 0, nanos(v?))?);
            t.split_once(' ')?.1.to_string()
        }
        C::DateTime2(v) => {
            let v = v?;
            instant(depuis(1, v.date().days().into(), nanos(v.time()))?)
        }
        // Transmitted in UTC; the offset is only a display.
        C::DateTimeOffset(v) => {
            let v = v?.datetime2();
            instant(depuis(1, v.date().days().into(), nanos(v.time()))?) + "+00"
        }
    })
}

impl SqlServer {
    pub fn ouvrir(
        c: &Connexion,
        mot_de_passe: &str,
        autorite: Option<&Path>,
        delai: u64,
        ecriture: bool,
    ) -> Result<SqlServer> {
        crate::tls::installer_fournisseur();
        let mut config = Config::new();
        config.host(&c.hote);
        config.port(c.port.unwrap_or(1433));
        config.database(&c.base);
        config.application_name("urbex");
        config.authentication(AuthMethod::sql_server(&c.utilisateur, mot_de_passe));
        // An availability group sends reads to a replica.
        config.readonly(!ecriture);
        config.command_timeout((delai > 0).then(|| Delai::from_secs(delai)));
        if c.ssl {
            config.encryption(EncryptionLevel::Required);
            config.trust_webpki_roots();
            if let Some(f) = autorite {
                let pem =
                    std::fs::read(f).with_context(|| format!("lecture de {}", f.display()))?;
                config.trust_cert_ca_bundle(pem);
            }
        } else {
            // The password stays encrypted, without checking the certificate.
            config.encryption(EncryptionLevel::Off);
            config.trust_cert();
        }
        let fil = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let ouvrir = async {
            let tcp = TcpStream::connect(config.get_addr()).await?;
            tcp.set_nodelay(true)?;
            let mut client = Client::connect(config, tcp.compat_write())
                .await
                .map_err(dire)?;
            // A written date does not depend on the account's language.
            client
                .simple_query("SET LANGUAGE us_english; SET TEXTSIZE 2147483647; SET XACT_ABORT ON")
                .await
                .map_err(dire)?
                .into_results()
                .await
                .map_err(dire)?;
            anyhow::Ok(client)
        };
        let client = fil
            .block_on(async { tokio::time::timeout(Delai::from_secs(10), ouvrir).await })
            .map_err(|_| anyhow!("no answer after 10 seconds"))??;
        Ok(SqlServer {
            fil,
            client,
            decrite: None,
        })
    }

    /// Runs a text of urbex's, and returns its last results.
    fn demander(&mut self, sql: &str, p: &[&dyn ToSql]) -> Result<Vec<Row>> {
        let client = &mut self.client;
        self.fil.block_on(async {
            let l = client.query(sql, p).await.map_err(dire)?;
            let mut l = l.into_results().await.map_err(dire)?;
            Ok(l.pop().unwrap_or_default())
        })
    }

    fn parcourir(&mut self, sql: &str, max: usize, largeur: usize) -> Result<Vec<Rangee>> {
        // 16 and 1: forward-only cursor, read only.
        let ouvert = self.demander(
            "DECLARE @c int, @s int = 16, @l int = 1, @n int = 0; \
             EXEC sp_cursoropen @c OUTPUT, @P1, @s OUTPUT, @l OUTPUT, @n OUTPUT; SELECT @c",
            &[&sql],
        )?;
        let curseur: i32 = ouvert
            .first()
            .and_then(|r| r.try_get(0).ok().flatten())
            .ok_or_else(|| anyhow!("Only one SELECT statement is allowed."))?;
        let mut out: Vec<Rangee> = Vec::new();
        while out.len() < max {
            let n = LOT.min(max - out.len());
            // 2: the next rows.
            let l = self.demander(
                "EXEC sp_cursorfetch @P1, 2, 0, @P2",
                &[&curseur, &(n as i32)],
            )?;
            let recues = l.len();
            if let Some(ligne) = l.first() {
                let vues = ligne.columns().iter();
                let vues: Vec<_> = vues
                    .map(|c| (c.name().to_string(), c.column_type()))
                    .collect();
                let d = self.decrite.as_mut().filter(|d| d.sql == sql);
                if let Some(d) = d {
                    if d.recues.get_or_insert_with(|| vues.clone()) != &vues {
                        self.decrite = None;
                        bail!("The columns of the query have changed.");
                    }
                }
            }
            let rangee = |r: Row| r.into_iter().take(largeur).map(texte).collect();
            out.extend(l.into_iter().map(rangee));
            if recues < n {
                break;
            }
        }
        self.demander("EXEC sp_cursorclose @P1", &[&curseur])?;
        Ok(out)
    }

    pub(crate) fn lot(&mut self, sql: &str) -> Result<()> {
        let client = &mut self.client;
        self.fil.block_on(async {
            let r = client.simple_query(sql).await.map_err(dire)?;
            r.into_results().await.map_err(dire)?;
            Ok(())
        })
    }
}

impl Base for SqlServer {
    fn dialecte(&self) -> &'static dyn Dialecte {
        &Langue
    }

    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>> {
        if let Some(d) = self.decrite.as_ref().filter(|d| d.sql == sql) {
            return Ok(d.colonnes.clone());
        }
        let l = self.demander(
            "SELECT name, system_type_name, CAST(max_length AS int), CAST(scale AS int), \
             error_message FROM sys.dm_exec_describe_first_result_set(@P1, NULL, 0) \
             WHERE is_hidden = 0 OR error_number IS NOT NULL ORDER BY column_ordinal",
            &[&sql],
        )?;
        if l.is_empty() {
            bail!("Only one SELECT statement is allowed.");
        }
        let colonnes: Vec<Colonne> = l
            .iter()
            .map(|r| {
                let t = |i: usize| r.try_get::<&str, _>(i).ok().flatten().unwrap_or_default();
                let n = |i: usize| r.try_get::<i32, _>(i).ok().flatten().unwrap_or_default();
                if !t(4).is_empty() {
                    bail!("{}", t(4));
                }
                let genre = t(1);
                // One more character would exceed 4000, the limit of a bounded nvarchar, which
                // takes two bytes per character. -1: `max`.
                let limite = if genre.starts_with('n') { 8000 } else { 4000 };
                let long = n(2) < 0 || n(2) >= limite;
                Ok(Colonne {
                    echelle: if genre.contains("money") {
                        4
                    } else {
                        n(3) as u32
                    },
                    long,
                    situee: genre.starts_with("datetimeoffset"),
                    ..Colonne::new(t(0), classe(genre))
                })
            })
            .collect::<Result<_>>()?;
        self.decrite = Some(Decrite {
            sql: sql.to_string(),
            colonnes: colonnes.clone(),
            recues: None,
        });
        Ok(colonnes)
    }

    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        let largeur = self.decrire(sql)?.len();
        self.lot("BEGIN TRANSACTION")?;
        let out = self.parcourir(sql, max, largeur);
        let fin = self.lot("IF @@TRANCOUNT > 0 ROLLBACK");
        let out = out?;
        fin?;
        Ok(out)
    }

    fn ecrire(&mut self, textes: &[String]) -> Result<()> {
        self.lot("BEGIN TRANSACTION")?;
        let r = textes.iter().try_for_each(|t| self.lot(t));
        let r = r.and_then(|_| self.lot("COMMIT"));
        if r.is_err() {
            // Broken link: the server rolls back by itself.
            let _ = self.lot("IF @@TRANCOUNT > 0 ROLLBACK");
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tiberius::numeric::Numeric;
    use tiberius::time::{Date, DateTime, DateTime2, Time};

    #[test]
    fn les_valeurs_ont_une_seule_ecriture() {
        let n = |v, e| texte(ColumnData::Numeric(Some(Numeric::new_with_scale(v, e)))).unwrap();
        assert_eq!(n(-50, 2), "-0.50");
        assert_eq!(n(123456, 2), "1234.56");
        assert_eq!(n(7, 0), "7");
        let d = DateTime2::new(Date::new(739_620), Time::new(36_000_500, 3));
        assert_eq!(
            texte(ColumnData::DateTime2(Some(d))).unwrap(),
            "2026-01-05 10:00:00.5"
        );
        // 1/300 s s'ecrit .003, 2/300 s .007.
        let d = |f| texte(ColumnData::DateTime(Some(DateTime::new(0, f)))).unwrap();
        assert_eq!(d(1), "1900-01-01 00:00:00.003");
        assert_eq!(d(2), "1900-01-01 00:00:00.007");
        assert_eq!(d(300), "1900-01-01 00:00:01");
        assert_eq!(texte(ColumnData::I32(None)), None);
    }
}

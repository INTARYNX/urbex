//! La traduction s'eprouve sur un vrai PostgreSQL : chaque recherche se joue
//! traduite, puis calculee ici sur les lignes lues, et doit rendre la meme
//! reponse. `URBEX_TEST_POSTGRES`, `URBEX_TEST_SQLSERVER`, `URBEX_TEST_ORACLE` et
//! `URBEX_TEST_CLICKHOUSE`, de la forme `hote:port:compte:mot_de_passe:base`,
//! designent les serveurs ; sans elles, ces tests ne font rien.

use super::*;
use crate::backend::{Backend, SearchRequest};
use crate::bases::clickhouse::ClickHouse;
use crate::bases::dialecte::{Dialecte, Postgres as LanguePostgres, SqlServer as LangueSqlServer};
use crate::bases::federation::Federe;
use crate::bases::objets::{Consultation, Sortie};
use crate::bases::oracle::Oracle;
use crate::bases::postgres::Postgres;
use crate::bases::sqlserver::SqlServer;
use crate::bases::{Colonne, Connexion, Convertie};
use crate::config::parse_conf;
use crate::context::Contexte;
use crate::event::Event;
use crate::langage::{executer, Periode, Resultat};
use crate::time::Fuseau;
use std::sync::Mutex;

const TOUJOURS: Periode = Periode {
    earliest: None,
    latest: None,
};

/// Une base qui note ce qu'on lui demande et rend toujours les memes lignes.
struct Notes {
    rangees: Vec<Rangee>,
    demandes: std::sync::Arc<Mutex<Vec<String>>>,
    sql_server: bool,
}

impl Base for Notes {
    fn dialecte(&self) -> &'static dyn Dialecte {
        match self.sql_server {
            true => &LangueSqlServer,
            false => &LanguePostgres,
        }
    }

    fn decrire(&mut self, _: &str) -> Result<Vec<Colonne>> {
        Ok(vec![
            Colonne::new("ville", Classe::Texte),
            Colonne {
                echelle: 2,
                ..Colonne::new("montant", Classe::Decimal)
            },
            Colonne::new("jour", Classe::Date),
        ])
    }

    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        self.demandes.lock().unwrap().push(sql.into());
        Ok(self.rangees.iter().take(max).cloned().collect())
    }

    fn ecrire(&mut self, textes: &[String]) -> Result<()> {
        self.demandes.lock().unwrap().push(textes.join("|"));
        Ok(())
    }
}

#[derive(Default)]
struct Serveur {
    reelle: Option<Partagee>,
    sql_server: bool,
    traduit: bool,
    rangees: Vec<Rangee>,
    demandes: std::sync::Arc<Mutex<Vec<String>>>,
    avis: Mutex<Vec<String>>,
    /// `db_outputs.conf` et `db_lookups.conf`.
    objets: String,
    /// Fuseau de la base, dont les dates sont alors converties.
    fuseau: Option<Fuseau>,
    /// L'index `federated:v`.
    federe: Option<Federe>,
    /// `props.conf` et `transforms.conf`.
    regles: Option<std::sync::Arc<Contexte>>,
}

/// Une vraie base, dont la traduction peut etre coupee.
struct Reelle(Partagee, bool);

type Partagee = std::sync::Arc<Mutex<Box<dyn Base + Send>>>;

impl Base for Reelle {
    fn dialecte(&self) -> &'static dyn Dialecte {
        self.0.lock().unwrap().dialecte()
    }
    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>> {
        self.0.lock().unwrap().decrire(sql)
    }
    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        self.0.lock().unwrap().lire(sql, max)
    }
    fn ecrire(&mut self, textes: &[String]) -> Result<()> {
        self.0.lock().unwrap().ecrire(textes)
    }
    fn inscrire(&mut self, s: &Sortie, colonnes: &[Colonne], lignes: &[Rangee]) -> Result<()> {
        self.0.lock().unwrap().inscrire(s, colonnes, lignes)
    }
    fn traduit(&self) -> bool {
        self.1
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Sorte {
    Postgres,
    SqlServer,
    ClickHouse,
    Oracle,
}

/// Ouvre la base decrite par `hote:port:compte:mot_de_passe:base`.
fn joindre_base(p: &[String], sorte: Sorte, delai: u64) -> Result<Box<dyn Base + Send>> {
    let mut c = Connexion::default();
    c.hote = p[0].clone();
    c.port = p[1].parse().ok();
    c.utilisateur = p[2].clone();
    c.base = p[4].clone();
    Ok(match sorte {
        Sorte::SqlServer => Box::new(SqlServer::ouvrir(&c, &p[3], None, delai, true)?),
        Sorte::Postgres => Box::new(Postgres::ouvrir(&c, &p[3], None, delai)?),
        Sorte::ClickHouse => Box::new(ClickHouse::ouvrir(&c, &p[3], None, delai)?),
        Sorte::Oracle => Box::new(Oracle::ouvrir(&c, &p[3], None, delai)?),
    })
}

impl Backend for Serveur {
    fn search(&self, _: &SearchRequest) -> Result<Vec<Event>> {
        Ok(Vec::new())
    }
    fn base(&self, _: &str, _: u64) -> Result<Box<dyn Base>> {
        Ok(match &self.reelle {
            Some(p) => {
                let base = Box::new(Reelle(p.clone(), self.traduit));
                match self.fuseau {
                    Some(f) => Box::new(Convertie::new(base, f)),
                    None => base,
                }
            }
            None => Box::new(Notes {
                rangees: self.rangees.clone(),
                demandes: self.demandes.clone(),
                sql_server: self.sql_server,
            }),
        })
    }
    fn context(&self) -> Option<std::sync::Arc<Contexte>> {
        self.regles.clone()
    }
    fn federe(&self, nom: &str) -> Option<Federe> {
        self.federe.clone().filter(|_| nom == "v")
    }
    fn sortie_de_base(&self, nom: &str) -> Result<(Sortie, Box<dyn Base>)> {
        let mut s = Sortie::lire(&parse_conf(&self.objets), nom)?;
        s.fuseau = self.fuseau;
        // On ecrit dans la base elle-meme, sans conversion.
        let base = match &self.reelle {
            Some(p) => Box::new(Reelle(p.clone(), self.traduit)),
            None => self.base(nom, 1)?,
        };
        Ok((s, base))
    }
    fn consultation(&self, nom: &str) -> Result<Consultation> {
        Consultation::lire(&parse_conf(&self.objets), nom)
    }
    fn informer(&self, texte: String) {
        if self.reelle.is_some() {
            self.demandes.lock().unwrap().push(texte);
        }
    }
    fn avertir(&self, texte: String) {
        self.avis.lock().unwrap().push(texte);
    }
}

fn jouer(s: &Serveur, suite: &str) -> Result<Resultat> {
    jouer_sur(s, suite, "ventes")
}

/// `ENTIERE ` : la suite acheve d'abord le texte SQL.
fn jouer_sur(s: &Serveur, suite: &str, table: &str) -> Result<Resultat> {
    let q = match suite.strip_prefix("ENTIERE ") {
        Some(suite) => format!("\"SELECT * FROM {table} {suite}"),
        None => format!(
            "\"SELECT * FROM {table}\" {}",
            suite.replace("ventes", table)
        ),
    };
    let q = format!("| dbxquery connection=c query={q}");
    executer(s, &q, TOUJOURS, 1_000_000)
}

/// Le SQL envoye pour une suite de commandes.
fn sql(suite: &str) -> Vec<String> {
    sql_de(suite, false)
}

fn sql_de(suite: &str, sql_server: bool) -> Vec<String> {
    let s = Serveur {
        sql_server,
        ..Default::default()
    };
    jouer(&s, suite).unwrap();
    let l = s.demandes.lock().unwrap().clone();
    let source = "(SELECT * FROM ventes\n) AS q";
    l.iter().map(|l| l.replace(source, "ventes")).collect()
}

fn ecrit(q: &str, sql_server: bool) -> (Result<Resultat>, Serveur) {
    let s = Serveur {
        sql_server,
        objets: "[s]\nconnection = c\ntable_name = ventes\n\
                 customized_mappings = v:ville:12,m:montant:3,_time:jour:91\n\
                 [k]\nconnection = c\ntable_name = ventes\nusing_upsert = 1\nunique_key = ville\n\
                 customized_mappings = v:ville:12,m:montant:3,d:jour:91\n"
            .into(),
        ..Default::default()
    };
    (executer(&s, q, TOUJOURS, 1000), s)
}

#[test]
fn dbxoutput_ecrit_les_champs_de_sa_sortie() {
    let q = "| makeresults count=3 | streamstats count as n | eval _time=if(n=3,null(),86400), \
             v=if(n=1,\"L'Isle\",null()), m=if(n=2,1.5,null())";
    let (r, s) = ecrit(&format!("{q} | dbxoutput output=\"s\""), false);
    assert_eq!(r.unwrap().lignes.len(), 3);
    assert_eq!(
        *s.demandes.lock().unwrap(),
        [concat!(
            r#"INSERT INTO ventes ("ville", "montant", "jour") VALUES "#,
            "('L''Isle', NULL, '1970-01-02'), (NULL, '1.5', '1970-01-02')"
        )]
    );
    assert!(s.avis.lock().unwrap()[0].contains("1 rows have none"));

    let (_, s) = ecrit(
        "| makeresults | eval v=\"a\", m=1 | dbxoutput output=k",
        true,
    );
    assert_eq!(
        *s.demandes.lock().unwrap(),
        [concat!(
            "UPDATE ventes SET [montant] = '1', [jour] = NULL WHERE [ville] = 'a';\n",
            "INSERT INTO ventes ([ville], [montant], [jour]) SELECT 'a', '1', NULL WHERE NOT EXISTS ",
            "(SELECT 1 FROM ventes WITH (UPDLOCK, HOLDLOCK) WHERE [ville] = 'a');\n"
        )]
    );

    // Rien a ecrire : la base n'est pas sollicitee.
    let (r, s) = ecrit("| makeresults | where 1=2 | dbxoutput output=s", false);
    r.unwrap();
    assert!(s.demandes.lock().unwrap().is_empty());
    for (q, dit) in [
        ("dbxoutput", "'output' argument is required"),
        ("dbxoutput output=s ventes", "Invalid argument"),
        ("dbxlookup lookup=k id", "only the 'chunksize'"),
    ] {
        let e = format!(
            "{:#}",
            ecrit(&format!("| makeresults | {q}"), false).0.unwrap_err()
        );
        assert!(e.contains(dit), "{e}");
    }
}

#[test]
fn les_filtres_et_les_calculs_partent_dans_la_requete() {
    assert_eq!(sql(""), ["SELECT * FROM ventes"]);
    assert_eq!(
        sql("| where ville=\"L'Isle\" AND montant>=10.50"),
        [
            r#"SELECT * FROM ventes WHERE ("ville"::text = 'L''Isle' AND ("montant" >= 10.5 AND scale("montant") IS NOT NULL))"#
        ]
    );
    assert_eq!(
        sql("| search jour>=2026-01-01 | stats count by ville"),
        [concat!(
            r#"SELECT nullif("ville"::text, ''), count(*) FROM ventes "#,
            r#"WHERE "jour" >= '2026-01-01' GROUP BY nullif("ville"::text, '')"#
        )]
    );
    // `head` fige les lignes avant les commandes suivantes.
    assert_eq!(
        sql("| head 5 | stats count"),
        ["SELECT count(*) FROM (SELECT * FROM ventes LIMIT 5\n) AS q"]
    );
    // La partie qui ne se traduit pas se calcule ici.
    assert_eq!(
        sql("| search montant>5 ville=é | stats count"),
        [r#"SELECT * FROM ventes WHERE "montant" > 5"#]
    );
    assert_eq!(
        sql("| eval x=1 | stats count by ville"),
        ["SELECT * FROM ventes"]
    );
}

#[test]
fn sql_server_compare_octet_par_octet() {
    let s = |suite: &str| sql_de(suite, true);
    let ville = "NULLIF([ville] COLLATE Latin1_General_100_BIN2 + N'.', N'.')";
    assert_eq!(
        s("| where ville=\"L'Isle\" AND montant>10.5"),
        [format!(
            "SELECT * FROM ventes WHERE (([ville] = 'L''Isle' AND {ville} = 'L''Isle.') AND [montant] > 10.5)"
        )]
    );
    assert_eq!(
        s("| search NOT ville=a_b* | head 3"),
        [format!(
            "SELECT TOP (3) * FROM ventes WHERE CASE WHEN LOWER({ville}) LIKE 'a\\_b%.' ESCAPE '\\' THEN 0 ELSE 1 END = 1"
        )]
    );
    assert_eq!(
        s("| stats sum(montant) by ville"),
        [format!(
            "SELECT {ville}, COUNT_BIG(CASE WHEN [montant] IS NOT NULL THEN 1 END), \
             COUNT_BIG([montant]), 2, SUM([montant]), count(*) FROM ventes GROUP BY {ville}"
        )]
    );
    // Une requete triee garde son ordre : elle se lit sans etre entouree.
    let triee = |suite: &str| {
        let s = Serveur {
            sql_server: true,
            ..Default::default()
        };
        let q = "| dbxquery connection=c query=\"SELECT * FROM t ORDER BY jour\" ";
        executer(&s, &(q.to_string() + suite), TOUJOURS, 1_000).unwrap();
        let l = s.demandes.lock().unwrap().clone();
        l
    };
    assert_eq!(
        triee("| search montant>5"),
        ["SELECT * FROM t ORDER BY jour"]
    );
    assert_eq!(
        triee("| head 5"),
        ["SELECT * FROM t ORDER BY jour\nOFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY"]
    );
}

#[test]
fn les_agregats_rendus_se_relisent() {
    let l = |v: &[&str]| v.iter().map(|v| Some(v.to_string())).collect::<Rangee>();
    let mut nulle = l(&["", "7", "7", "99.00", "2", "7"]);
    nulle[0] = None;
    let s = Serveur {
        rangees: vec![l(&["Paris", "2", "2", "30.5", "2", "2"]), nulle],
        ..Default::default()
    };
    let r = jouer(&s, "| stats avg(montant) sum(montant) as s by ville").unwrap();
    assert_eq!(r.champs, ["ville", "avg(montant)", "s"]);
    // Le groupe sans ville disparait ; la somme garde deux decimales.
    assert_eq!(r.lignes.len(), 1);
    assert_eq!(r.lignes[0]["avg(montant)"].texte(), "15.25");
    assert_eq!(r.lignes[0]["s"].texte(), "30.50");
}

#[test]
fn les_arguments_sont_verifies() {
    let e = |args: &str| {
        executer(
            &Serveur::default(),
            &format!("| dbxquery {args}"),
            TOUJOURS,
            10,
        )
        .unwrap_err()
        .to_string()
    };
    assert!(e("query=\"SELECT 1\"").contains("'connection' argument is required"));
    assert!(e("connection=c").contains("'query' argument is required"));
    assert!(e("connection=c procedure=\"{call x}\"").contains("not supported"));
    assert!(e("connection=c query=\"SELECT ?\" params=\"1,2\"").contains("does not match"));
    assert_eq!(decoder("SELECT%20'%C3%A9'"), "SELECT 'é'");
    assert_eq!(decoder("SELECT '%20'"), "SELECT '%20'");
    let v = valeurs("a,\"b, c\", d");
    assert_eq!(v, ["a", "b, c", " d"]);
    assert_eq!(
        parametres(
            "a=? -- ?\n AND b='?' AND c=?",
            &["1".into(), "l'x".into()],
            &LanguePostgres
        )
        .unwrap(),
        "a='1' -- ?\n AND b='?' AND c='l''x'"
    );
}

const DONNEES: &str = r#"
CREATE TYPE couleur AS ENUM ('Rouge', 'bleu');
CREATE TABLE ventes (id int, ville text, code text, montant numeric(10,2), libre numeric,
  double float8, simple float4, grand bigint, jour date, heure timestamp, heure_tz timestamptz,
  actif boolean, teinte couleur, fixe char(6), extra jsonb, "Nom Etrange" text, _time float8);
INSERT INTO ventes
SELECT i,
  (ARRAY['Paris','PARIS','paris','Lyon','L''Isle','100%','a_b','é','É','',NULL,'back\slash','x"y','12','axb','axbc','a_bc'])[1 + i % 17],
  (ARRAY['200','200.0','2e2','abc','ABC','010',NULL,'','-5','10.0.0.1'])[1 + i % 10],
  CASE WHEN i % 11 = 0 THEN NULL ELSE (i * 37 % 1000) / 7.0 - 20 END,
  (ARRAY[1, 1.5, 2.25, NULL, 100, -3, 0.001])[1 + i % 7],
  (ARRAY[0.1, 0.25, 1e-5, 'NaN', NULL, 1e20, -7, 'Infinity', 3])[1 + i % 9]::float8,
  (ARRAY[0.1, 0.25, NULL, 3, 1.1])[1 + i % 5]::float4,
  9007199254740990 + i % 5,
  CASE WHEN i % 13 = 0 THEN NULL ELSE DATE '2025-12-28' + i % 12 END,
  TIMESTAMP '2026-01-01 00:00:00' + (i % 50) * INTERVAL '37 minutes 1.5 seconds',
  TIMESTAMPTZ '2026-01-01 00:00:00+02' + (i % 40) * INTERVAL '1 hour',
  (ARRAY[true, false, NULL])[1 + i % 3],
  (ARRAY['Rouge','bleu',NULL])[1 + i % 3]::couleur,
  (ARRAY['ab','cd'])[1 + i % 2], jsonb_build_object('n', i % 3), 'n' || i % 4,
  1766188800 + i * 5003.25
FROM generate_series(1, 700) AS i;
"#;

const DONNEES_SQL_SERVER: &str = r#"
CREATE TABLE ventes (id int, ville nvarchar(30) COLLATE Latin1_General_CI_AS, code varchar(20),
  montant numeric(10,2), libre money, [double] float, simple real, grand bigint, jour date,
  heure datetime, heure_tz datetimeoffset, actif bit, teinte nvarchar(max), fixe char(6),
  extra uniqueidentifier, [Nom Etrange] nvarchar(4000), _time float);
INSERT INTO ventes
SELECT i,
  CHOOSE(1 + i % 20, N'Paris', N'PARIS', N'paris', N'Lyon', N'L''Isle', N'100%', N'a_b', N'é', N'É', N'', NULL,
    N'back\slash', N'x"y', N'12', N'Paris ', N'[a]', N'axb', N'a_bc', N'axbc', N'a'),
  CHOOSE(1 + i % 10, '200', '200.0', '2e2', 'abc', 'ABC', '010', NULL, '', '-5', '10.0.0.1'),
  CASE WHEN i % 11 = 0 THEN NULL ELSE (i * 37 % 1000) / 7.0 - 20 END,
  CHOOSE(1 + i % 7, 1, 1.5, 2.25, NULL, 100, -3, 0.001),
  CHOOSE(1 + i % 9, 1E-1, 2.5E-1, 1E-5, 12E0, NULL, 1E20, -7E0, 0E0, 3E0),
  CAST(CHOOSE(1 + i % 5, 1E-1, 2.5E-1, NULL, 3E0, 1.1E0) AS real),
  9007199254740990 + i % 5,
  CASE WHEN i % 13 = 0 THEN NULL ELSE DATEADD(day, i % 12, CAST('20251228' AS date)) END,
  DATEADD(millisecond, 1503 * (i % 50) + 2220000 * (i % 50), CAST('20260101' AS datetime)),
  DATEADD(hour, i % 40, CAST('2026-01-01T00:00:00+02:00' AS datetimeoffset)),
  CHOOSE(1 + i % 3, CAST(1 AS bit), CAST(0 AS bit), NULL),
  CHOOSE(1 + i % 3, N'Rouge', N'bleu', NULL),
  CHOOSE(1 + i % 2, 'ab', 'cd'), CAST(CAST(i % 3 AS binary(16)) AS uniqueidentifier),
  CONCAT('n', i % 4), 1766188800 + i * 5003.25
FROM (SELECT TOP 700 ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_columns) AS s;
"#;

const SORTIES: &str = "
[ajout]
connection = c
table_name = TABLE
customized_mappings = id:id:4,nom:nom:12,montant:montant:3,_time:quand:93,_time:mur:93,_time:jour:91,ok:ok:16,Le Champ:Le Nom:12
[lots]
connection = c
table_name = TABLE
batch_size = 2
customized_mappings = id:id:4,montant:montant:3
[cle]
connection = c
table_name = TABLE
using_upsert = 1
unique_key = id
customized_mappings = id:id:4,nom:nom:12,montant:montant:3
[noms]
connection = c
lookupSQL = SELECT * FROM TABLE
input_column_map = [{\"name\":\"client\",\"alias\":\"id\"}]
output_column_map = [{\"name\":\"nom\",\"alias\":\"nom_client\"}]
";

/// `dbxoutput` et `dbxlookup lookup=` sur une vraie base.
fn deux(sql_server: bool) -> Sorte {
    match sql_server {
        true => Sorte::SqlServer,
        false => Sorte::Postgres,
    }
}

fn ecrire_et_relire(ici: &[String], table: &str, sql_server: bool) {
    let base = std::sync::Arc::new(Mutex::new(joindre_base(ici, deux(sql_server), 60).unwrap()));
    let genres = match sql_server {
        true => {
            "nvarchar(100), montant decimal(10,2), quand datetime, mur datetime, jour date, ok bit"
        }
        false => {
            "text, montant numeric(10,2), quand timestamptz, mur timestamp, jour date, ok boolean"
        }
    };
    let creer = format!(
        "CREATE TABLE {table} (id int NOT NULL, nom {genres}, \"Le Nom\" varchar(20), CHECK (montant < 5000))"
    );
    base.lock().unwrap().ecrire(&[creer]).unwrap();
    let s = Serveur {
        reelle: Some(base.clone()),
        traduit: true,
        objets: SORTIES.replace("TABLE", table),
        ..Default::default()
    };
    let jouer = |q: &str| executer(&s, q, TOUJOURS, 1_000_000);
    let lire = |colonnes: &str| {
        let q = format!("SELECT {colonnes} FROM {table} ORDER BY id, montant");
        let l = base.lock().unwrap().lire(&q, 1_000_000).unwrap();
        let l = l.into_iter().map(|l| {
            let l: Vec<String> = l.into_iter().map(|v| v.unwrap_or("-".into())).collect();
            l.join(",")
        });
        l.collect::<Vec<_>>()
    };
    let vider = || {
        let q = format!("DELETE FROM {table}");
        base.lock().unwrap().ecrire(&[q]).unwrap()
    };

    // Les valeurs restent des valeurs, et les lignes continuent.
    let r = jouer(
        "| makeresults count=2 | streamstats count as id | eval _time=1766188800.5+id, \
         nom=if(id=1, \"L'Isle'); DELETE FROM x; -- é中\\\\\", null()), montant=id*1.25, \
         ok=if(id=1,\"true\",\"false\"), \"Le Champ\"=\"x\" | dbxoutput output=ajout | stats count",
    )
    .unwrap();
    assert_eq!(lignes(&r), [[("count".to_string(), "2".to_string())]]);
    let quand = match sql_server {
        true => ["2025-12-20 00:00:01.5", "2025-12-20 00:00:02.5"],
        false => ["2025-12-20 00:00:01.5+00", "2025-12-20 00:00:02.5+00"],
    };
    assert_eq!(
        lire("id, nom, montant, quand, jour, ok, \"Le Nom\""),
        [
            format!(
                "1,L'Isle'); DELETE FROM x; -- é中\\,1.25,{},2025-12-20,true,x",
                quand[0]
            ),
            format!("2,-,2.50,{},2025-12-20,false,x", quand[1]),
        ]
    );

    // A l'heure de la base, et de retour a celle du serveur.
    vider();
    let paris = Serveur {
        reelle: Some(base.clone()),
        traduit: true,
        objets: SORTIES.replace("TABLE", table),
        fuseau: Fuseau::lire("Europe/Paris"),
        ..Default::default()
    };
    let jouer_a_paris = |q: &str| executer(&paris, q, TOUJOURS, 1000).unwrap();
    jouer_a_paris("| makeresults | eval id=1, _time=1766185200.5 | dbxoutput output=ajout");
    assert_eq!(lire("mur, jour"), ["2025-12-20 00:00:00.5,2025-12-20"]);
    let r = jouer_a_paris(&format!(
        "| dbxquery connection=c query=\"SELECT mur, jour FROM {table}\" | search mur=\"2025-12-19 23*\""
    ));
    let paire = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(
        lignes(&r),
        [[
            paire("jour", "2025-12-20"),
            paire("mur", "2025-12-19 23:00:00.5")
        ]]
    );
    vider();
    jouer("| makeresults | eval id=1, montant=1 | dbxoutput output=cle").unwrap();

    // La derniere valeur d'une cle l'emporte ; une cle absente s'ajoute.
    let suite = "| makeresults count=4 | streamstats count as n | eval id=if(n>2, n, 2), \
                 nom=\"n\".n, montant=n | dbxoutput output=cle";
    jouer(suite).unwrap();
    let attendu = ["2,n2,2.00", "3,n3,3.00", "4,n4,4.00"];
    assert_eq!(lire("id, nom, montant")[1..], attendu);
    jouer(suite).unwrap();
    assert_eq!(lire("id, nom, montant")[1..], attendu);

    let r = jouer(
        "| makeresults count=3 | streamstats count as n | eval client=n+2 \
         | dbxlookup lookup=noms | table client nom_client nom",
    )
    .unwrap();
    let noms: Vec<_> = lignes(&r).into_iter().flatten().collect();
    let noms: Vec<_> = noms.iter().filter(|p| p.0 != "client").collect();
    assert_eq!(noms.len(), 2, "{noms:?}");
    assert!(noms.iter().all(|p| p.0 == "nom_client"));

    // Une ligne refusee annule sa transaction, pas les precedentes.
    vider();
    let faux = "| makeresults count=5 | streamstats count as id | eval montant=if(id=4, 9999, id)";
    let e = jouer(&format!("{faux} | dbxoutput output=ajout")).unwrap_err();
    assert!(format!("{e:#}").contains("Nothing was written"), "{e:#}");
    assert!(lire("id").is_empty());
    let e = jouer(&format!("{faux} | dbxoutput output=lots")).unwrap_err();
    assert!(format!("{e:#}").contains("Only the first 2 rows"), "{e:#}");
    assert_eq!(lire("id"), ["1", "2"]);

    // Beaucoup de lignes.
    vider();
    let q = "| makeresults count=20000 | streamstats count as id | eval montant=1, nom=\"abc\"";
    for sortie in ["ajout", "cle"] {
        let t = std::time::Instant::now();
        jouer(&format!("{q} | dbxoutput output={sortie}")).unwrap();
        println!("{sortie} : 20 000 lignes en {:?}", t.elapsed());
        assert_eq!(lire("id").len(), 20_000);
        let sql = match sql_server {
            true => format!("CREATE INDEX i_{table} ON {table} (id)"),
            false => format!("CREATE INDEX ON {table} (id)"),
        };
        if sortie == "ajout" {
            base.lock().unwrap().ecrire(&[sql]).unwrap();
        }
    }
    let q = format!("DROP TABLE {table}");
    base.lock().unwrap().ecrire(&[q]).unwrap();
}

/// Serveur d'essai donne par une variable d'environnement.
fn acces(variable: &str) -> Option<Vec<String>> {
    let v = std::env::var(variable).ok()?;
    Some(v.split(':').map(String::from).collect())
}

#[test]
fn postgres_rend_ce_que_rendent_ses_lignes() {
    let Some(p) = acces("URBEX_TEST_POSTGRES") else {
        return;
    };
    let joindre = |base: &str| {
        let acces = format!(
            "host={} port={} user={} password={} dbname={base}",
            p[0], p[1], p[2], p[3]
        );
        postgres::Client::connect(&acces, postgres::NoTls).unwrap()
    };
    // Une base a soi : rien d'existant n'est touche.
    let base = format!("urbex_test_{}", std::process::id());
    let mut admin = joindre(&p[4]);
    admin
        .batch_execute(&format!("CREATE DATABASE {base}"))
        .unwrap();
    let mut c = joindre(&base);
    c.batch_execute(DONNEES).unwrap();
    let mut ici = p.clone();
    ici[4] = base.clone();
    let faux = comparer(&ici, "ventes", Sorte::Postgres);
    // `host` et `sourcetype` lus dans des colonnes, avec des valeurs absentes.
    c.batch_execute(
        "CREATE VIEW ventes_hotes AS SELECT id, code AS host, ville, teinte, montant, heure_tz \
         FROM ventes",
    )
    .unwrap();
    // La meme table sans sa colonne `_time`, qui retiendrait les calculs dans
    // le temps.
    c.batch_execute(
        "CREATE VIEW ventes_datees AS SELECT id, ville, code, montant, libre, double, simple, \
         grand, jour, heure, heure_tz, actif, teinte, fixe, extra, \"Nom Etrange\" FROM ventes",
    )
    .unwrap();
    comparer_federes(&ici, "public.ventes", Sorte::Postgres);
    ecrire_et_relire(&ici, "sorties", false);
    let n: i64 = c
        .query_one("SELECT count(*) FROM ventes", &[])
        .unwrap()
        .get(0);
    drop(c);
    admin
        .batch_execute(&format!("DROP DATABASE {base} WITH (FORCE)"))
        .unwrap();
    assert_eq!(n, 700);
    juger(faux);
}

#[test]
fn sql_server_rend_ce_que_rendent_ses_lignes() {
    let Some(p) = acces("URBEX_TEST_SQLSERVER") else {
        return;
    };
    // Une table a soi, dans la base designee.
    let table = format!("urbex_test_{}", std::process::id());
    let joindre = || {
        let mut c = Connexion::default();
        c.hote = p[0].clone();
        c.port = p[1].parse().ok();
        c.utilisateur = p[2].clone();
        c.base = p[4].clone();
        SqlServer::ouvrir(&c, &p[3], None, 60, true).unwrap()
    };
    let mut c = joindre();
    c.lot(&DONNEES_SQL_SERVER.replace("ventes", &table))
        .unwrap();
    let faux = comparer(&p, &table, Sorte::SqlServer);
    let hotes = format!(
        "CREATE VIEW {table}_hotes AS SELECT id, code AS host, ville, teinte, montant, heure_tz \
         FROM {table}"
    );
    let datees = format!(
        "CREATE VIEW {table}_datees AS SELECT id, ville, code, montant, libre, [double], simple, \
         grand, jour, heure, heure_tz, actif, teinte, fixe, extra, [Nom Etrange] FROM {table}"
    );
    // Une vue se cree seule dans son lot.
    c.lot(&hotes).unwrap();
    c.lot(&datees).unwrap();
    comparer_federes(&p, &format!("dbo.{table}"), Sorte::SqlServer);
    c.lot(&format!("DROP VIEW {table}_hotes, {table}_datees"))
        .unwrap();
    ecrire_et_relire(&p, &format!("{table}_sorties"), true);
    let n = c.lire(&format!("SELECT count(*) FROM {table}"), 1).unwrap();
    c.lot(&format!("DROP TABLE {table}")).unwrap();
    assert_eq!(n[0][0].as_deref(), Some("700"));
    des_colonnes_changees_se_voient(&mut c, &format!("{table}_colonnes"));
    juger(faux);
}

#[test]
fn sql_server_voit_changer_les_colonnes_d_une_requete_rejouee() {
    let Some(p) = acces("URBEX_TEST_SQLSERVER") else {
        return;
    };
    let mut c = Connexion::default();
    c.hote = p[0].clone();
    c.port = p[1].parse().ok();
    c.utilisateur = p[2].clone();
    c.base = p[4].clone();
    let mut c = SqlServer::ouvrir(&c, &p[3], None, 60, true).unwrap();
    des_colonnes_changees_se_voient(&mut c, &format!("urbex_colonnes_{}", std::process::id()));
}

/// La requete n'est decrite qu'une fois ; ses colonnes ne doivent pas changer
/// de nom en silence.
fn des_colonnes_changees_se_voient(c: &mut SqlServer, table: &str) {
    c.lot(&format!(
        "CREATE TABLE {table} (a int, b int); INSERT {table} VALUES (1, 2)"
    ))
    .unwrap();
    let sql = format!("SELECT * FROM {table}");
    let deux = vec![vec![Some("1".to_string()), Some("2".to_string())]];
    assert_eq!(c.lire(&sql, 9).unwrap(), deux);
    assert_eq!(c.lire(&sql, 9).unwrap(), deux);
    c.lot(&format!("EXEC sp_rename '{table}.b', 'z', 'COLUMN'"))
        .unwrap();
    let e = c.lire(&sql, 9).unwrap_err().to_string();
    assert!(e.contains("have changed"), "{e}");
    let noms = c.decrire(&sql).unwrap();
    assert_eq!(noms[1].nom, "z");
    assert_eq!(c.lire(&sql, 9).unwrap(), deux);
    c.lot(&format!("DROP TABLE {table}")).unwrap();
}

const DONNEES_CLICKHOUSE: &[&str] = &[
    "CREATE TABLE ventes (id Int32, ville Nullable(String), code Nullable(String), \
     montant Nullable(Decimal(10, 2)), libre Nullable(Decimal(18, 4)), double Nullable(Float64), \
     simple Nullable(Float32), grand Int64, jour Nullable(Date), heure DateTime64(3), \
     heure_tz DateTime64(3, 'Europe/Paris'), actif Nullable(Bool), \
     teinte Nullable(Enum8('Rouge' = 1, 'bleu' = 2)), fixe FixedString(6), extra UUID, \
     `Nom Etrange` String, _time Float64) ENGINE = MergeTree ORDER BY id",
    r#"INSERT INTO ventes SELECT i,
      ['Paris','PARIS','paris','Lyon','L\'Isle','100%','a_b','é','É','',NULL,'back\\slash','x"y','12','axb','axbc','a_bc'][1 + i % 17],
      ['200','200.0','2e2','abc','ABC','010',NULL,'','-5','10.0.0.1'][1 + i % 10],
      if(i % 11 = 0, NULL, toDecimal64((i * 37 % 1000) / 7.0 - 20, 2)),
      toDecimal64([1, 1.5, 2.25, NULL, 100, -3, 0.001][1 + i % 7], 4),
      [0.1, 0.25, 1e-5, nan, NULL, 1e20, -7, inf, 3][1 + i % 9],
      CAST([0.1, 0.25, NULL, 3, 1.1][1 + i % 5] AS Nullable(Float32)),
      9007199254740990 + i % 5,
      if(i % 13 = 0, NULL, toDate('2025-12-28') + i % 12),
      toDateTime64('2026-01-01 00:00:00', 3, 'UTC') + toIntervalMillisecond((i % 50) * 2221500),
      toDateTime64('2025-12-31 22:00:00', 3, 'UTC') + toIntervalHour(i % 40),
      [true, false, NULL][1 + i % 3],
      ['Rouge', 'bleu', NULL][1 + i % 3],
      ['ab', 'cd'][1 + i % 2],
      toUUID(concat('00000000-0000-0000-0000-00000000000', toString(i % 3))),
      concat('n', toString(i % 4)),
      1766188800 + i * 5003.25
    FROM (SELECT toInt64(number + 1) AS i FROM numbers(700))"#,
    "CREATE VIEW ventes_hotes AS SELECT id, code AS host, ville, teinte, montant, heure_tz \
     FROM ventes",
    "CREATE VIEW ventes_datees AS SELECT id, ville, code, montant, libre, double, simple, grand, \
     jour, heure, heure_tz, actif, teinte, fixe, extra, `Nom Etrange` FROM ventes",
];

#[test]
fn clickhouse_rend_ce_que_rendent_ses_lignes() {
    let Some(p) = acces("URBEX_TEST_CLICKHOUSE") else {
        return;
    };
    let joindre = |base: &str| {
        let mut c = Connexion::default();
        c.hote = p[0].clone();
        c.port = p[1].parse().ok();
        c.utilisateur = p[2].clone();
        c.base = base.to_string();
        ClickHouse::ouvrir(&c, &p[3], None, 60).unwrap()
    };
    // Une base a soi : rien d'existant n'est touche.
    let base = format!("urbex_test_{}", std::process::id());
    let mut admin = joindre(&p[4]);
    admin.lot(&format!("CREATE DATABASE {base}")).unwrap();
    let mut c = joindre(&base);
    for q in DONNEES_CLICKHOUSE {
        c.lot(q).unwrap();
    }
    let mut ici = p.clone();
    ici[4] = base.clone();
    let faux = comparer(&ici, "ventes", Sorte::ClickHouse);
    comparer_federes(&ici, &format!("{base}.ventes"), Sorte::ClickHouse);
    let n = c.lire("SELECT count(*) FROM ventes", 1).unwrap();
    admin.lot(&format!("DROP DATABASE {base}")).unwrap();
    assert_eq!(n[0][0].as_deref(), Some("700"));
    juger(faux);
}

const DONNEES_ORACLE: &str = r#"
INSERT INTO ventes SELECT i,
  DECODE(MOD(i, 19), 0, 'Paris', 1, 'PARIS', 2, 'paris', 3, 'Lyon', 4, 'L''Isle', 5, '100%', 6, 'a_b',
    7, 'é', 8, 'É', 9, NULL, 10, 'back\slash', 11, 'x"y', 12, '12', 13, 'Paris ', 14, 'axb', 15, 'a_bc',
    16, 'axbc', 17, 'a', '[a]'),
  DECODE(MOD(i, 9), 0, N'200', 1, N'200.0', 2, N'2e2', 3, N'abc', 4, N'ABC', 5, N'010', 6, NULL,
    7, N'-5', N'10.0.0.1'),
  CASE WHEN MOD(i, 11) = 0 THEN NULL ELSE MOD(i * 37, 1000) / 7 - 20 END,
  DECODE(MOD(i, 7), 0, 1, 1, 1.5, 2, 2.25, 3, NULL, 4, 100, 5, -3, 0.001),
  CASE MOD(i, 9) WHEN 0 THEN 0.1d WHEN 1 THEN 0.25d WHEN 2 THEN 1e-5d WHEN 3 THEN BINARY_DOUBLE_NAN
    WHEN 4 THEN NULL WHEN 5 THEN 1e20d WHEN 6 THEN -7d WHEN 7 THEN BINARY_DOUBLE_INFINITY ELSE 3d END,
  CASE MOD(i, 5) WHEN 0 THEN 0.1f WHEN 1 THEN 0.25f WHEN 2 THEN NULL WHEN 3 THEN 3f ELSE 1.1f END,
  9007199254740990 + MOD(i, 5),
  CASE WHEN MOD(i, 13) = 0 THEN NULL ELSE DATE '2025-12-28' + MOD(i, 12) + MOD(i, 3) / 4 END,
  TIMESTAMP '2026-01-01 00:00:00' + MOD(i, 50) * INTERVAL '0 00:37:01.5' DAY TO SECOND,
  TIMESTAMP '2026-01-01 00:00:00 +02:00' + MOD(i, 40) * INTERVAL '1' HOUR,
  CASE MOD(i, 3) WHEN 0 THEN TRUE WHEN 1 THEN FALSE END,
  DECODE(MOD(i, 3), 0, 'Rouge', 1, 'bleu', NULL),
  DECODE(MOD(i, 2), 0, 'ab', 'cd'), HEXTORAW('0' || MOD(i, 3)), 'n' || MOD(i, 4),
  1766188800 + i * 5003.25
FROM (SELECT LEVEL AS i FROM dual CONNECT BY LEVEL <= 700)
"#;

#[test]
fn oracle_rend_ce_que_rendent_ses_lignes() {
    let Some(p) = acces("URBEX_TEST_ORACLE") else {
        return;
    };
    // Des tables a soi, dans le schema du compte.
    let table = format!("urbex_test_{}", std::process::id());
    let mut c = joindre_base(&p, Sorte::Oracle, 60).unwrap();
    let booleens = oracle_a_des_booleens(&mut *c);
    let mut lot = |q: &str| {
        let q = match booleens {
            true => q.to_string(),
            false => sans_booleen(q),
        };
        c.ecrire(&[q.replace("ventes", &table)]).unwrap()
    };
    lot(
        "CREATE TABLE ventes (\"id\" NUMBER(9), \"ville\" VARCHAR2(30), \"code\" NVARCHAR2(20), \
         \"montant\" NUMBER(10,2), \"libre\" NUMBER, \"double\" BINARY_DOUBLE, \"simple\" BINARY_FLOAT, \
         \"grand\" NUMBER(19), \"jour\" DATE, \"heure\" TIMESTAMP(3), \
         \"heure_tz\" TIMESTAMP WITH TIME ZONE, \"actif\" BOOLEAN, \"teinte\" VARCHAR2(4000), \
         \"fixe\" CHAR(6), \"extra\" RAW(16), \"Nom Etrange\" VARCHAR2(100), \"_time\" NUMBER)",
    );
    lot(DONNEES_ORACLE);
    let faux = comparer(&p, &table, Sorte::Oracle);
    lot(
        "CREATE VIEW ventes_hotes AS SELECT \"id\", \"code\" AS \"host\", \"ville\", \"teinte\", \
         \"montant\", \"heure_tz\" FROM ventes",
    );
    lot(
        "CREATE VIEW ventes_datees AS SELECT \"id\", \"ville\", \"code\", \"montant\", \"libre\", \
         \"double\", \"simple\", \"grand\", \"jour\", \"heure\", \"heure_tz\", \"actif\", \"teinte\", \
         \"fixe\", \"extra\", \"Nom Etrange\" FROM ventes",
    );
    comparer_federes(&p, &table, Sorte::Oracle);
    lot("DROP VIEW ventes_hotes");
    lot("DROP VIEW ventes_datees");
    let n = c.lire(&format!("SELECT count(*) FROM {table}"), 1).unwrap();
    c.ecrire(&[format!("DROP TABLE {table} PURGE")]).unwrap();
    assert_eq!(n[0][0].as_deref(), Some("700"));
    juger(faux);
}

/// Oracle n'en a que depuis la version 23.
fn oracle_a_des_booleens(c: &mut dyn Base) -> bool {
    c.decrire("SELECT TRUE AS a FROM dual").is_ok()
}

fn sans_booleen(q: &str) -> String {
    q.replace("BOOLEAN", "VARCHAR2(5)")
        .replace("THEN TRUE", "THEN 'true'")
        .replace("THEN FALSE", "THEN 'false'")
}

/// Les types propres a Oracle, `dbxoutput` et `dbxlookup lookup=`.
#[test]
fn oracle_garde_ce_qu_on_y_ecrit() {
    let Some(p) = acces("URBEX_TEST_ORACLE") else {
        return;
    };
    let table = &format!("urbex_test_{}_sorties", std::process::id());
    let base = joindre_base(&p, Sorte::Oracle, 60).unwrap();
    let base = std::sync::Arc::new(Mutex::new(base));
    let booleens = oracle_a_des_booleens(&mut **base.lock().unwrap());
    let lot = |q: String| {
        let q = match booleens {
            true => q,
            false => sans_booleen(&q),
        };
        base.lock().unwrap().ecrire(&[q]).unwrap()
    };
    let lire = |q: &str| -> Vec<String> {
        let l = base.lock().unwrap().lire(q, 1_000_000).unwrap();
        let l = l.into_iter().map(|l| {
            let l: Vec<String> = l.into_iter().map(|v| v.unwrap_or("-".into())).collect();
            l.join(",")
        });
        l.collect()
    };
    let types = "SELECT DATE '2026-01-05' AS a, 0.50 AS b, -1200 AS c, INTERVAL '1 02:03:04.5' DAY TO SECOND AS d, \
                 INTERVAL '1-2' YEAR TO MONTH AS e, TO_CLOB('é') AS f, HEXTORAW('00FF') AS g, '' AS h, \
                 JSON('{\"x\":[1.5,\"é\",null]}') AS i, TO_BLOB(HEXTORAW('0A')) AS j, EMPTY_CLOB() AS k, \
                 1e-130 AS m, TIMESTAMP '2026-07-01 00:00:00 Europe/Paris' AS n \
                 FROM dual";
    assert_eq!(
        lire(types),
        [format!(
            "2026-01-05 00:00:00,0.5,-1200,1 2:3:4.5,1-2,é,00FF,-,{{\"x\":[1.5,\"é\",null]}},0A,-,\
             0.{}1,2026-06-30 22:00:00+00",
            "0".repeat(129)
        )]
    );
    let xml = "SELECT XMLTYPE('<a>1</a>') AS l FROM dual";
    let e = base.lock().unwrap().decrire(xml).unwrap_err().to_string();
    assert!(e.contains("XMLTYPE of the column 'L'"), "{e}");
    lot(format!(
        "CREATE TABLE {table} (\"id\" NUMBER(9) NOT NULL, \"nom\" VARCHAR2(4000), \"montant\" NUMBER(10,2), \
         \"quand\" TIMESTAMP WITH TIME ZONE, \"mur\" TIMESTAMP, \"jour\" DATE, \"ok\" BOOLEAN, \
         \"Le Nom\" NVARCHAR2(20), \"long\" CLOB, \"fixe\" CHAR(6), CHECK (\"montant\" < 5000))"
    ));
    let objets = format!(
        "{SORTIES}\n[longs]\nconnection = c\ntable_name = TABLE\ncustomized_mappings = id:id:4,t:long:12\n\
         [fixes]\nconnection = c\ntable_name = TABLE\nusing_upsert = 1\nunique_key = fixe\n\
         customized_mappings = id:id:4,f:fixe:1,t:long:12\n\
         [seule]\nconnection = c\ntable_name = TABLE\nusing_upsert = 1\nunique_key = id\n\
         customized_mappings = id:id:4\n"
    );
    let s = Serveur {
        reelle: Some(base.clone()),
        traduit: true,
        objets: objets.replace("TABLE", table),
        ..Default::default()
    };
    let jouer = |q: &str| executer(&s, q, TOUJOURS, 1_000_000);
    let colonnes = |l: &str| {
        let l: Vec<String> = l.split(", ").map(|c| format!("\"{c}\"")).collect();
        lire(&format!(
            "SELECT {} FROM {table} ORDER BY \"id\", \"montant\"",
            l.join(", ")
        ))
    };
    let vider = || lot(format!("DELETE FROM {table}"));

    jouer(
        "| makeresults count=2 | streamstats count as id | eval _time=1766188800.5+id, \
         nom=if(id=1, \"L'Isle'); DELETE FROM x; -- é中\\\\\", null()), montant=id*1.25, \
         ok=if(id=1,\"true\",\"false\"), \"Le Champ\"=\"中\" | dbxoutput output=ajout",
    )
    .unwrap();
    // Un DATE garde l'heure, sans ses fractions.
    assert_eq!(
        colonnes("id, nom, montant, quand, mur, jour, ok, Le Nom"),
        [
            "1,L'Isle'); DELETE FROM x; -- é中\\,1.25,2025-12-20 00:00:01.5+00,2025-12-20 00:00:01.5,\
             2025-12-20 00:00:01,true,中",
            "2,-,2.5,2025-12-20 00:00:02.5+00,2025-12-20 00:00:02.5,2025-12-20 00:00:02,false,中",
        ]
    );

    vider();
    let paris = Serveur {
        reelle: Some(base.clone()),
        traduit: true,
        objets: s.objets.clone(),
        fuseau: Fuseau::lire("Europe/Paris"),
        ..Default::default()
    };
    let q = "| makeresults | eval id=1, _time=1766185200.5 | dbxoutput output=ajout";
    executer(&paris, q, TOUJOURS, 1000).unwrap();
    assert_eq!(colonnes("mur"), ["2025-12-20 00:00:00.5"]);

    // La derniere valeur d'une cle l'emporte ; une cle absente s'ajoute.
    vider();
    jouer("| makeresults | eval id=1, montant=1 | dbxoutput output=cle").unwrap();
    let suite = "| makeresults count=4 | streamstats count as n | eval id=if(n>2, n, 2), \
                 nom=\"n\".n, montant=n | dbxoutput output=cle";
    for _ in 0..2 {
        jouer(suite).unwrap();
        let attendu = ["1,-,1", "2,n2,2", "3,n3,3", "4,n4,4"];
        assert_eq!(colonnes("id, nom, montant"), attendu);
    }
    let r = jouer(
        "| makeresults count=3 | streamstats count as n | eval client=n+2 \
         | dbxlookup lookup=noms | table client nom_client",
    )
    .unwrap();
    let noms: Vec<_> = lignes(&r).into_iter().flatten().collect();
    assert_eq!(noms.iter().filter(|p| p.0 == "nom_client").count(), 2);
    let suite = "| makeresults count=3 | eval id=9 | dbxoutput output=seule";
    jouer(suite).unwrap();
    assert_eq!(colonnes("id").iter().filter(|v| *v == "9").count(), 1);

    // Une ligne refusee annule sa transaction, pas les precedentes.
    vider();
    let faux = "| makeresults count=5 | streamstats count as id | eval montant=if(id=4, 9999, id)";
    for sortie in ["ajout", "cle"] {
        let e = jouer(&format!("{faux} | dbxoutput output={sortie}")).unwrap_err();
        assert!(format!("{e:#}").contains("Nothing was written"), "{e:#}");
        assert!(colonnes("id").is_empty());
    }
    let e = jouer(&format!("{faux} | dbxoutput output=lots")).unwrap_err();
    assert!(format!("{e:#}").contains("Only the first 2 rows"), "{e:#}");
    assert_eq!(colonnes("id"), ["1", "2"]);

    // Une cle CHAR, et de longs textes.
    vider();
    for (sortie, taille) in [("longs", 200_000), ("fixes", 1_000), ("fixes", 5_000)] {
        let t = "é".repeat(taille / 2);
        let q =
            format!("| makeresults | eval id=1, f=\"ab\", t=\"{t}\" | dbxoutput output={sortie}");
        jouer(&q).unwrap();
        let l = colonnes("long");
        assert!(
            l.contains(&t),
            "{sortie} {taille} : {:?}",
            l.iter().map(String::len)
        );
    }
    assert_eq!(
        colonnes("fixe").iter().filter(|v| *v == "ab    ").count(),
        1
    );

    vider();
    let q = "| makeresults count=20000 | streamstats count as id | eval montant=1, nom=\"abc\"";
    for sortie in ["ajout", "cle"] {
        let t = std::time::Instant::now();
        jouer(&format!("{q} | dbxoutput output={sortie}")).unwrap();
        println!("{sortie} : 20 000 lignes en {:?}", t.elapsed());
        assert_eq!(colonnes("id").len(), 20_000);
        if sortie == "ajout" {
            lot(format!("CREATE INDEX i_{table} ON {table} (\"id\")"));
        }
    }
    lot(format!("DROP TABLE {table} PURGE"));
}

fn juger((faux, total): (Vec<String>, usize)) {
    assert!(
        faux.is_empty(),
        "{} sur {total} :\n{}",
        faux.len(),
        faux[..faux.len().min(25)].join("\n")
    );
}

/// Joue chaque recherche traduite, puis calculee ici. Rend celles qui
/// different, et le nombre de recherches.
fn comparer(ici: &[String], table: &str, sorte: Sorte) -> (Vec<String>, usize) {
    let serveur = |traduit, fuseau| Serveur {
        fuseau,
        reelle: Some(std::sync::Arc::new(Mutex::new(
            joindre_base(ici, sorte, 60).unwrap(),
        ))),
        traduit,
        ..Default::default()
    };
    let mut suites: Vec<String> = Vec::new();
    let champs = [
        "id", "ville", "code", "montant", "libre", "double", "simple", "grand", "jour", "heure",
        "heure_tz", "actif", "teinte", "fixe", "extra", "absent",
    ];
    let valeurs = [
        "paris",
        "PAR*",
        "200",
        "abc",
        "0.1",
        "1.10",
        "-7",
        "9007199254740993",
        "2026-01-01",
        "true",
        "rouge",
        "*",
        "a_b",
        "a_b*",
        "[a*",
        "100%",
        "2026-01-01*",
    ];
    for c in champs {
        for v in valeurs {
            for op in ["=", "!=", ">=", "<"] {
                // Sur un tel entier, la base est exacte et urbex ne l'est pas.
                if !(c == "grand" && v.starts_with("9007")) {
                    suites.push(format!("| search {c}{op}\"{v}\" | stats count sum(id)"));
                }
                if !v.contains('*') {
                    let nb = v.parse::<f64>().is_ok();
                    let v = if nb {
                        v.to_string()
                    } else {
                        format!("\"{v}\"")
                    };
                    suites.push(format!("| where {c}{op}{v} | stats count sum(id)"));
                }
            }
        }
        suites.push(format!("| where isnull({c}) | stats count"));
        for f in [
            "count", "dc", "sum", "avg", "min", "max", "range", "stdev", "stdevp", "var", "varp",
            "sumsq", "median", "values",
        ] {
            if c == "grand" && (f.starts_with("std") || f.starts_with("var")) {
                continue;
            }
            suites.push(format!("| stats {f}({c}) as r"));
            suites.push(format!("| stats {f}({c}) as r by actif"));
        }
        suites.push(format!(
            "| stats count sum(montant) by {c}, \"Nom Etrange\""
        ));
        suites.push(format!("| top limit=5 {c}"));
        suites.push(format!("| chart avg(montant) over actif by {c}"));
    }
    for s in [
        "| search ville=paris OR (montant>50 NOT actif=true) | stats count",
        "| search NOT ville=paris NOT montant>5 | stats count by ville",
        "| search NOT (ville=paris montant>5) | stats count",
        "| search ville IN (lyon, \"L'Isle\", \"back\\\\slash\") | stats count by ville",
        "| where NOT (ville=\"Paris\" OR montant<3) | stats count",
        "| where in(ville, \"Paris\", \"é\") | stats count by ville",
        "| where 5<montant AND montant<=50 | stats count by actif",
        "| where 'Nom Etrange'=\"n1\" | stats count by \"Nom Etrange\"",
        "| stats count",
        "| stats sum(*) as *",
        "| stats sum(montant) as s max(jour) as j by ville | sort - s",
        "| timechart span=1d count",
        "| timechart span=6h sum(montant) by actif",
        "| timechart span=1w avg(libre) stdev(montant)",
        "| timechart span=1mon max(libre) var(id)",
        "| timechart count",
        "| timechart span=1w dc(ville)",
        "| chart count over ville by teinte",
        "| rare ville",
        "| head 20 | search actif=true | stats count",
        "| search actif=true | head 20 | stats sum(id)",
        "| search actif=true",
        "| eval x=montant*2 | stats sum(x) by ville",
        "| dbxlookup connection=c query=\"SELECT DISTINCT id, montant AS m FROM ventes\" id OUTPUT m AS n | stats sum(n)",
    ] {
        suites.push(s.to_string());
    }
    if sorte == Sorte::SqlServer {
        // Comparer une colonne longue ne la coupe pas.
        let longue = "CROSS APPLY (SELECT CAST(REPLICATE('x', 4998) \
                      + CHOOSE(1 + id % 3, 'ab', 'AB', 'a') AS varchar(5000)) AS longue) AS l\"";
        for s in ["stats dc(longue)", "search longue=*b | stats count sum(id)"] {
            suites.push(format!("ENTIERE {longue} | {s}"));
        }
    }
    for q in [
        "ORDER BY id\" | head 0 | stats count",
        "\" | head 0",
        "ORDER BY id DESC\" | head 7 | stats sum(id)",
        "ORDER BY id DESC\" | search actif=true | stats first(id) sum(id)",
        "ORDER BY montant, id\" | where montant>3 | head 4",
        "ORDER BY id\" maxrows=30 | stats sum(id) by actif",
        "\" maxrows=30 | stats count",
    ] {
        suites.push(format!("ENTIERE {q}"));
    }
    if sorte == Sorte::Oracle {
        // Un nom sans guillemets y passe en majuscules.
        for s in suites.iter_mut() {
            for (nu, cite) in [
                (
                    "DISTINCT id, montant AS m",
                    r#"DISTINCT \"id\", \"montant\" AS \"m\""#,
                ),
                ("ORDER BY id", r#"ORDER BY \"id\""#),
                ("ORDER BY montant, id", r#"ORDER BY \"montant\", \"id\""#),
            ] {
                *s = s.replace(nu, cite);
            }
        }
    }
    let faire = |suites: &[String], fuseau| -> Vec<String> {
        let (a, b) = (serveur(true, fuseau), serveur(false, fuseau));
        let mut faux = Vec::new();
        for s in suites {
            let rendu = |x: &Serveur| match jouer_sur(x, s, table) {
                Ok(r) => (r.champs.clone(), lignes(&r)),
                Err(e) => (vec![format!("ERREUR {e:#}")], Vec::new()),
            };
            let (x, y) = (rendu(&a), rendu(&b));
            if !pareils(&x, &y) || x.0.iter().any(|c| c.starts_with("ERREUR")) {
                let sql = a.demandes.lock().unwrap().last().cloned();
                faux.push(format!("{s}\n  {sql:?}\n  traduit {x:?}\n  ici     {y:?}"));
            }
        }
        faux
    };
    let faux: Vec<String> = std::thread::scope(|t| {
        let fils: Vec<_> = suites
            .chunks(suites.len().div_ceil(8))
            .map(|l| t.spawn(|| faire(l, None)))
            .collect();
        // Des dates converties ne se comparent plus dans la base.
        let dates: Vec<String> = suites
            .iter()
            .filter(|s| s.contains("heure"))
            .cloned()
            .collect();
        let dates = t.spawn(|| {
            let dates = dates;
            faire(&dates, Fuseau::lire("Europe/Paris"))
        });
        let fils = fils.into_iter().chain([dates]);
        fils.flat_map(|f| f.join().unwrap()).collect()
    });

    // Rien ne s'ecrit, meme par une fonction ou plusieurs instructions.
    let mut b = joindre_base(ici, sorte, 2).unwrap();
    for q in [
        "DELETE FROM ventes",
        "SELECT 1 AS a; DELETE FROM ventes",
        "SELECT 1 AS a DELETE FROM ventes",
        "COMMIT; DELETE FROM ventes",
        "COMMIT SELECT 1 AS a DELETE FROM ventes",
        "SELECT * INTO urbex_copie FROM ventes",
        "WITH d AS (SELECT * FROM ventes) DELETE FROM d",
        "WITH d AS (DELETE FROM ventes RETURNING 1) SELECT * FROM d",
        "SELECT 1 AS a) AS q; DELETE FROM ventes; SELECT * FROM (SELECT 1 AS a",
    ] {
        assert!(b.lire(&q.replace("ventes", table), 10).is_err(), "{q}");
    }
    match sorte {
        Sorte::Postgres => assert!(b.lire("SELECT pg_sleep(20)", 10).is_err()),
        Sorte::ClickHouse => {
            for q in [
                "INSERT INTO ventes (id) VALUES (1)",
                "DROP TABLE ventes",
                "ALTER TABLE ventes DELETE WHERE 1",
                "SELECT 1 AS a SETTINGS readonly = 0",
            ] {
                assert!(b.lire(&q.replace("ventes", table), 10).is_err(), "{q}");
            }
        }
        Sorte::Oracle => {
            for q in [
                "INSERT INTO ventes (\"id\") VALUES (1)",
                "TRUNCATE TABLE ventes",
                "DROP TABLE ventes",
                "BEGIN DELETE FROM ventes; COMMIT; END;",
                "SELECT * FROM ventes FOR UPDATE",
                "WITH FUNCTION f RETURN NUMBER IS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN \
                 DELETE FROM ventes; COMMIT; RETURN 1; END; SELECT f() AS a FROM dual",
            ] {
                assert!(b.lire(&q.replace("ventes", table), 10).is_err(), "{q}");
            }
            // Une requete trop longue s'arrete, et n'empeche pas d'en ouvrir une autre.
            let longue = "SELECT COUNT(*) FROM all_objects a, all_objects b, all_objects c";
            assert!(b.lire(longue, 10).is_err());
        }
        Sorte::SqlServer => {}
    }
    (faux, suites.len())
}

type Rendu = (Vec<String>, Vec<Vec<(String, String)>>);

fn lignes(r: &Resultat) -> Vec<Vec<(String, String)>> {
    let ligne = |l: &Ligne| -> Vec<(String, String)> {
        let l = l.iter().map(|(c, v)| (c.clone(), v.valeurs().join("|")));
        l.collect()
    };
    let mut l: Vec<_> = r.lignes.iter().map(ligne).collect();
    l.sort();
    l
}

/// Egaux, a la derniere decimale pres : une moyenne ou un ecart type calcule
/// autrement peut y differer.
fn pareils(a: &Rendu, b: &Rendu) -> bool {
    let proches = |x: &str, y: &str| {
        let long = |t: &str| t.contains('.') || t.len() > 19;
        x == y
            || matches!((x.parse::<f64>(), y.parse::<f64>()), (Ok(p), Ok(q))
                if long(x) && long(y) && (p - q).abs() <= 1e-9 * p.abs().max(1e-6))
    };
    a.0 == b.0
        && a.1.len() == b.1.len()
        && a.1.iter().zip(&b.1).all(|(x, y)| {
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|(x, y)| x.0 == y.0 && proches(&x.1, &y.1))
        })
}

/// `index=federated:v` rend la meme chose que la table lue en entier et filtree
/// par urbex, avec ou sans periode, et la base recoit bien le travail.
fn comparer_federes(ici: &[String], entiere: &str, sorte: Sorte) {
    let partagee = std::sync::Arc::new(Mutex::new(joindre_base(ici, sorte, 60).unwrap()));
    let (datees, hotes) = (format!("{entiere}_datees"), format!("{entiere}_hotes"));
    let serveur = |traduit, date: &str, zone: &str| Serveur {
        reelle: Some(partagee.clone()),
        traduit,
        federe: Some(Federe {
            fournisseur: "boutique".into(),
            connexion: "c".into(),
            table: match date {
                "_time" => entiere.into(),
                _ => datees.clone(),
            },
            date: date.into(),
            texte: String::new(),
            hote: String::new(),
            sourcetype: String::new(),
            timezone: zone.into(),
        }),
        ..Default::default()
    };
    let conditions = [
        "",
        "ville=paris",
        "ville=PAR*",
        "ville!=Lyon",
        "code=200",
        "montant>=10",
        "actif=true id<300",
        "(ville=lyon OR code=abc)",
        "NOT ville=paris",
        "teinte=rouge montant<50",
        "absent=1",
        "host=boutique",
        "sourcetype=db ville=lyon",
        "Lyon",
        "id IN (1, 2, 3)",
    ];
    let suites = [
        "| stats count",
        "| stats count sum(montant) avg(libre) by ville",
        "| stats dc(code) min(id) max(id) by teinte actif",
        "| stats count by host",
        "| top ville",
        "| timechart span=1d count",
        "| timechart span=1h count sum(montant) by teinte",
        "| timechart count",
        "| timechart span=1w avg(montant) max(id)",
        "| timechart span=1mon count",
        "| chart count over _time span=30m by actif",
        "| where montant>5 | stats count",
        // Entre dates egales, la base choisit l'ordre : seules les dates se comparent.
        "| head 7 | table _time",
    ];
    let periodes = [
        TOUJOURS,
        Periode {
            earliest: Some(1_767_225_600.0),
            latest: Some(1_767_312_000.0),
        },
        Periode {
            earliest: Some(1_767_229_200.5),
            latest: None,
        },
    ];
    let dates = [
        ("", ""),
        ("heure_tz", ""),
        ("heure", ""),
        ("heure", "Europe/Paris"),
        ("jour", "UTC+2"),
        ("_time", ""),
    ];
    let mut faux = Vec::new();
    let (mut joues, mut groupes) = (0, 0);
    for (date, zone) in dates {
        for periode in periodes {
            for condition in conditions {
                for suite in suites {
                    let q = format!("search index=federated:v {condition} {suite}");
                    let jouer = |traduit| {
                        let s = serveur(traduit, date, zone);
                        let r = executer(&s, &q, periode, 1_000_000)
                            .unwrap_or_else(|e| panic!("{q} : {e:#}"));
                        let demandes = s.demandes.lock().unwrap().join(" ");
                        ((r.champs.clone(), lignes(&r)), demandes)
                    };
                    let (a, sql) = jouer(true);
                    let (b, _) = jouer(false);
                    joues += 1;
                    groupes += usize::from(sql.contains("count(*)"));
                    if !pareils(&a, &b) {
                        faux.push(format!(
                            "{date} {zone} {:?} {q}\n  {sql}\n  traduit {:?}\n  lu {:?}",
                            periode.earliest,
                            a.1.iter().take(3).collect::<Vec<_>>(),
                            b.1.iter().take(3).collect::<Vec<_>>()
                        ));
                    }
                }
            }
        }
    }
    assert!(
        groupes > joues / 10,
        "{groupes} calculs envoyes sur {joues}"
    );
    // Les regles livrees, qui visent d'autres sourcetypes, ne retiennent rien.
    let mut arbre = crate::config::ConfTree::default();
    for (nom, texte) in [
        (
            "props.conf",
            include_str!("../../../../../etc/system/default/props.conf"),
        ),
        (
            "transforms.conf",
            include_str!("../../../../../etc/system/default/transforms.conf"),
        ),
    ] {
        let chemin = std::path::Path::new("system/default").join(nom);
        arbre.insert(chemin, parse_conf(texte));
    }
    let livrees = Contexte::new(
        crate::connaissances::Connaissances::lire(&arbre),
        Default::default(),
        Default::default(),
        Default::default(),
    );
    // Les calculs dans le temps partent bien dans la base.
    for (date, zone) in [("heure_tz", ""), ("heure", "UTC+2"), ("_time", "")] {
        let s = Serveur {
            regles: Some(livrees.clone()),
            ..serveur(true, date, zone)
        };
        let q = "search index=federated:v | timechart span=1h count by ville";
        executer(&s, q, periodes[1], 1000).unwrap();
        let sql = s.demandes.lock().unwrap().join(" ");
        assert!(
            sql.to_lowercase().contains("floor(") && sql.contains("GROUP BY"),
            "{date} : {sql}"
        );
    }
    assert!(
        faux.is_empty(),
        "{} ecarts sur {joues}\n{}",
        faux.len(),
        faux[..faux.len().min(8)].join("\n")
    );
    comparer_les_origines(&serveur, &datees, &hotes);
    // Un index inconnu ne rend rien, et deux sources ne se melangent pas.
    let s = serveur(true, "", "");
    let jouer = |q: &str| executer(&s, q, TOUJOURS, 1000);
    assert!(jouer("search index=federated:absent")
        .unwrap()
        .lignes
        .is_empty());
    let e = jouer("search index=federated:v OR index=main").unwrap_err();
    assert!(e.to_string().contains("append"), "{e}");
    let r = jouer("search index=federated:v id=1").unwrap();
    let l = &r.lignes[0];
    for (champ, attendu) in [
        ("host", "boutique"),
        ("source", datees.as_str()),
        ("sourcetype", "db"),
    ] {
        assert_eq!(l[champ].texte(), attendu);
    }
}

/// `host`, `source` et `sourcetype` filtres et regroupes par la base, qu'ils
/// viennent d'une colonne ou soient les memes pour toute la table.
fn comparer_les_origines(serveur: &dyn Fn(bool, &str, &str) -> Serveur, datees: &str, hotes: &str) {
    let par_source = format!("source={datees}");
    let tables = [
        // La table, les colonnes designees pour `host` et `sourcetype`.
        (datees, "", ""),
        (datees, "ville", "teinte"),
        (datees, "id", "absente"),
        (hotes, "", "teinte"),
        (hotes, "ville", ""),
    ];
    let conditions = [
        "",
        "host=paris",
        "host=PAR*",
        "host!=lyon",
        "NOT host=200",
        "host=boutique",
        "host=200 montant>0",
        "(host=lyon OR host=abc)",
        "sourcetype=db",
        "sourcetype=rouge",
        par_source.as_str(),
        "source=autre",
    ];
    let suites = [
        "| stats count",
        "| stats count sum(montant) by host",
        "| stats dc(host) count(sourcetype) by source",
        "| stats count by sourcetype host",
        "| top host",
        "| timechart span=6h count by host",
    ];
    let mut faux = Vec::new();
    for (table, hote, sorte) in tables {
        for condition in conditions {
            for suite in suites {
                let q = format!("search index=federated:v {condition} {suite}");
                let jouer = |traduit| {
                    let mut s = serveur(traduit, "heure_tz", "");
                    let f = s.federe.as_mut().unwrap();
                    f.table = table.into();
                    f.hote = hote.into();
                    f.sourcetype = sorte.into();
                    let r = executer(&s, &q, TOUJOURS, 1_000_000)
                        .unwrap_or_else(|e| panic!("{table} {q} : {e:#}"));
                    let demandes = s.demandes.lock().unwrap().join(" ");
                    ((r.champs.clone(), lignes(&r)), demandes)
                };
                let (a, sql) = jouer(true);
                let (b, _) = jouer(false);
                if !pareils(&a, &b) {
                    faux.push(format!(
                        "{table} {hote} {sorte} {q}\n  {sql}\n  traduit {:?}\n  lu {:?}",
                        a.1.iter().take(3).collect::<Vec<_>>(),
                        b.1.iter().take(3).collect::<Vec<_>>()
                    ));
                }
                // Un regroupement sans filtre part toujours dans la base, sauf
                // d'une colonne qui n'est pas du texte.
                if condition.is_empty() && hote != "id" {
                    assert!(
                        sql.contains("count(*)"),
                        "{table} {hote} {sorte} {q} : {sql}"
                    );
                }
            }
        }
    }
    assert!(
        faux.is_empty(),
        "{} ecarts\n{}",
        faux.len(),
        faux[..faux.len().min(5)].join("\n")
    );
}

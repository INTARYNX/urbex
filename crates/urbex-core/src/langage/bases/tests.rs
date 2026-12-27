//! La traduction s'eprouve sur un vrai PostgreSQL : chaque recherche se joue
//! traduite, puis calculee ici sur les lignes lues, et doit rendre la meme
//! reponse. `URBEX_TEST_POSTGRES=hote:port:compte:mot_de_passe:base` designe
//! un serveur ou creer une table temporaire ; sans lui, ce test ne fait rien.

use super::*;
use crate::backend::{Backend, SearchRequest};
use crate::bases::postgres::Postgres;
use crate::bases::{Colonne, Connexion};
use crate::event::Event;
use crate::langage::{executer, Periode, Resultat};
use std::sync::Mutex;

const TOUJOURS: Periode = Periode {
    earliest: None,
    latest: None,
};

/// Une base qui note ce qu'on lui demande et rend toujours les memes lignes.
struct Notes {
    rangees: Vec<Rangee>,
    demandes: std::sync::Arc<Mutex<Vec<String>>>,
}

impl Base for Notes {
    fn decrire(&mut self, _: &str) -> Result<Vec<Colonne>> {
        let c = |nom: &str, classe| Colonne {
            nom: nom.into(),
            classe,
        };
        Ok(vec![
            c("ville", Classe::Texte),
            c("montant", Classe::Decimal),
            c("jour", Classe::Date),
        ])
    }

    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        self.demandes.lock().unwrap().push(sql.into());
        Ok(self.rangees.iter().take(max).cloned().collect())
    }
}

#[derive(Default)]
struct Serveur {
    postgres: Option<std::sync::Arc<Mutex<Postgres>>>,
    traduit: bool,
    rangees: Vec<Rangee>,
    demandes: std::sync::Arc<Mutex<Vec<String>>>,
    avis: Mutex<Vec<String>>,
}

/// Une vraie base, dont la traduction peut etre coupee.
struct Reelle(std::sync::Arc<Mutex<Postgres>>, bool);

impl Base for Reelle {
    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>> {
        self.0.lock().unwrap().decrire(sql)
    }
    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        self.0.lock().unwrap().lire(sql, max)
    }
    fn traduit(&self) -> bool {
        self.1
    }
}

fn joindre_postgres(p: &[String], delai: u64) -> Result<Postgres> {
    let mut c = Connexion::default();
    c.hote = p[0].clone();
    c.port = p[1].parse().ok();
    c.utilisateur = p[2].clone();
    c.base = p[4].clone();
    Postgres::ouvrir(&c, &p[3], None, delai)
}

impl Backend for Serveur {
    fn search(&self, _: &SearchRequest) -> Result<Vec<Event>> {
        Ok(Vec::new())
    }
    fn base(&self, _: &str, _: u64) -> Result<Box<dyn Base>> {
        Ok(match &self.postgres {
            Some(p) => Box::new(Reelle(p.clone(), self.traduit)),
            None => Box::new(Notes {
                rangees: self.rangees.clone(),
                demandes: self.demandes.clone(),
            }),
        })
    }
    fn informer(&self, texte: String) {
        if self.postgres.is_some() {
            self.demandes.lock().unwrap().push(texte);
        }
    }
    fn avertir(&self, texte: String) {
        self.avis.lock().unwrap().push(texte);
    }
}

fn jouer(s: &Serveur, suite: &str) -> Result<Resultat> {
    let q = format!("| dbxquery connection=c query=\"SELECT * FROM ventes\" {suite}");
    executer(s, &q, TOUJOURS, 1_000_000)
}

/// Le SQL envoye pour une suite de commandes.
fn sql(suite: &str) -> Vec<String> {
    let s = Serveur::default();
    jouer(&s, suite).unwrap();
    let l = s.demandes.lock().unwrap().clone();
    let source = "(SELECT * FROM ventes\n) AS q";
    l.iter().map(|l| l.replace(source, "ventes")).collect()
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
            r#"WHERE "jour" >= '2026-01-01' GROUP BY 1"#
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
fn les_agregats_rendus_se_relisent() {
    let l = |v: &[&str]| v.iter().map(|v| Some(v.to_string())).collect::<Rangee>();
    let mut nulle = l(&["", "7", "7", "2", "99.00", "7"]);
    nulle[0] = None;
    let s = Serveur {
        rangees: vec![l(&["Paris", "2", "2", "2", "30.5", "2"]), nulle],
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
        parametres("a=? -- ?\n AND b='?' AND c=?", &["1".into(), "l'x".into()]).unwrap(),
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
  (ARRAY['Paris','PARIS','paris','Lyon','L''Isle','100%','a_b','é','É','',NULL,'back\slash','x"y','12'])[1 + i % 14],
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

#[test]
fn une_recherche_traduite_rend_ce_que_rendent_les_lignes() {
    let Ok(p) = std::env::var("URBEX_TEST_POSTGRES") else {
        return;
    };
    let p: Vec<String> = p.split(':').map(String::from).collect();
    let mut admin = postgres::Client::connect(
        &format!(
            "host={} port={} user={} password={} dbname={}",
            p[0], p[1], p[2], p[3], p[4]
        ),
        postgres::NoTls,
    )
    .unwrap();
    // Une base a soi : rien d'existant n'est touche.
    let base = format!("urbex_test_{}", std::process::id());
    admin
        .batch_execute(&format!("CREATE DATABASE {base}"))
        .unwrap();
    let mut ici = p.clone();
    ici[4] = base.clone();
    let mut c = postgres::Client::connect(
        &format!(
            "host={} port={} user={} password={} dbname={base}",
            p[0], p[1], p[2], p[3]
        ),
        postgres::NoTls,
    )
    .unwrap();
    c.batch_execute(DONNEES).unwrap();

    let serveur = |traduit| Serveur {
        postgres: Some(std::sync::Arc::new(Mutex::new(
            joindre_postgres(&ici, 60).unwrap(),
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
    let faire = |suites: &[String]| -> Vec<String> {
        let (a, b) = (serveur(true), serveur(false));
        let mut faux = Vec::new();
        for s in suites {
            let rendu = |x: &Serveur| match jouer(x, s) {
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
            .map(|l| t.spawn(|| faire(l)))
            .collect();
        fils.into_iter().flat_map(|f| f.join().unwrap()).collect()
    });

    // Rien ne s'ecrit, meme par une fonction ou plusieurs instructions.
    let mut b = joindre_postgres(&ici, 2).unwrap();
    for q in [
        "DELETE FROM ventes",
        "SELECT 1; DELETE FROM ventes",
        "COMMIT; DELETE FROM ventes",
        "WITH d AS (DELETE FROM ventes RETURNING 1) SELECT * FROM d",
        "SELECT pg_sleep(20)",
    ] {
        assert!(b.lire(q, 10).is_err(), "{q}");
    }
    drop(b);
    let n: i64 = c
        .query_one("SELECT count(*) FROM ventes", &[])
        .unwrap()
        .get(0);
    assert_eq!(n, 700);
    drop(c);
    admin
        .batch_execute(&format!("DROP DATABASE {base} WITH (FORCE)"))
        .unwrap();
    assert!(
        faux.is_empty(),
        "{} sur {} :\n{}",
        faux.len(),
        suites.len(),
        faux[..faux.len().min(25)].join("\n")
    );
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

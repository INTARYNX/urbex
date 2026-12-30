//! The translation to MongoDB, on a real server: each search is played filtered by
//! the source, then on all the documents read, and must give the same answer.
//! `URBEX_TEST_MONGODB`, of the form `host:port[:account:password]`, designates the
//! server; without it, this test does nothing. `URBEX_TEST_MONGODB_CA`, the file of
//! an authority, turns on encryption; `URBEX_TEST_MONGODB_REPLICAS` names a replica
//! set.

use crate::backend::{Backend, SearchRequest};
use crate::bases::mongodb::{Client, Collection};
use crate::event::Event;
use crate::langage::{executer, Periode, Resultat};
use anyhow::Result;
use mongodb::bson::{doc, oid::ObjectId, spec::BinarySubtype, Binary, Bson, DateTime, Document};
use std::sync::Mutex;

struct Serveur {
    source: Collection,
    mot_de_passe: String,
    envois: Mutex<Vec<String>>,
    avis: Mutex<Vec<String>>,
}

impl Backend for Serveur {
    fn search(&self, _: &SearchRequest) -> Result<Vec<Event>> {
        Ok(Vec::new())
    }
    fn collection(&self, nom: &str) -> Option<Collection> {
        (nom == "v").then(|| self.source.clone())
    }
    fn joindre_collection(&self, c: &Collection, delai: u64) -> Result<Client> {
        Client::ouvrir(c, &self.mot_de_passe, delai)
    }
    fn informer(&self, texte: String) {
        self.envois.lock().unwrap().push(texte);
    }
    fn avertir(&self, texte: String) {
        self.avis.lock().unwrap().push(texte);
    }
}

/// 2026-01-01 00:00:00 UTC.
const DEBUT: i64 = 1_767_225_600;

/// A document; its fields change type from one to another.
fn document(i: i64) -> Document {
    let secondes = DEBUT + (i % 97) * 1800;
    let mut d = doc! {
        "_id": ObjectId::parse_str(format!("65a0000000000000{i:08x}")).unwrap(),
        "id": i,
        "ts": DateTime::from_millis(secondes * 1000 + i),
        "sec": secondes as f64 + 0.25,
    };
    let mut mettre = |nom: &str, l: Vec<Bson>| {
        let v = l[i as usize % l.len()].clone();
        // `Undefined`: the document does not have this field.
        if v != Bson::Undefined {
            d.insert(nom, v);
        }
    };
    let rien = || Bson::Undefined;
    let decimal = |t: &str| Bson::Decimal128(t.parse().unwrap());
    mettre(
        "level",
        vec![
            "ERROR".into(),
            "error".into(),
            "Warn".into(),
            rien(),
            "200".into(),
            "2e2".into(),
            "a?b".into(),
            "été".into(),
            "ÉTÉ".into(),
            "a\\b".into(),
            Bson::Null,
            "".into(),
            "a\nb".into(),
            true.into(),
            200.into(),
            "10.0.3.9".into(),
        ],
    );
    mettre(
        "code",
        vec![
            200.into(),
            404_i64.into(),
            500.0.into(),
            "200.0".into(),
            "007".into(),
            decimal("7"),
            1.9.into(),
            "abc".into(),
            rien(),
            false.into(),
            f64::NAN.into(),
        ],
    );
    mettre(
        "dur",
        vec![
            0.1.into(),
            decimal("0.1"),
            "0.1".into(),
            1e-5.into(),
            1e20.into(),
            f64::INFINITY.into(),
            (-7.5).into(),
        ],
    );
    mettre(
        "grand",
        vec![
            9_007_199_254_740_993_i64.into(),
            9_007_199_254_740_992_i64.into(),
            1.into(),
        ],
    );
    mettre(
        "divers",
        vec![
            DateTime::from_millis(DEBUT * 1000).into(),
            Bson::Binary(Binary {
                subtype: BinarySubtype::Uuid,
                bytes: vec![1; 16],
            }),
            ObjectId::parse_str("65a0000000000000000000ff")
                .unwrap()
                .into(),
            "2026-01-01T00:00:00Z".into(),
            Bson::Timestamp(mongodb::bson::Timestamp {
                time: 42,
                increment: 1,
            }),
        ],
    );
    mettre(
        "tags",
        vec![
            vec!["a", "b"].into(),
            vec!["B"].into(),
            Bson::Array(vec![]),
            "c".into(),
            Bson::Array(vec![Bson::Null, "a".into(), 200.into()]),
        ],
    );
    mettre(
        "service",
        vec![
            doc! { "name": "web" }.into(),
            doc! { "name": "Db", "port": 5432 }.into(),
            Bson::Array(vec![
                doc! { "name": "web", "port": 80 }.into(),
                doc! { "name": "x" }.into(),
            ]),
            rien(),
        ],
    );
    mettre(
        "message",
        vec![
            "connection refused by host".into(),
            "User LOGIN ok user=bob".into(),
            "foo_bar happened".into(),
            "request 500 from 10.0.0.1".into(),
            "Écran figé (code)".into(),
            rien(),
            "".into(),
            12.into(),
        ],
    );
    mettre(
        "octets",
        vec![512.into(), 7_i64.into(), 0.into(), (-3).into(), 1e6.into()],
    );
    mettre(
        "duree",
        vec![
            0.1.into(),
            9.2.into(),
            12.345678.into(),
            3.into(),
            (0.1 + 0.2).into(),
            (-0.75).into(),
            rien(),
            1.0e-7.into(),
            (i as f64 / 7.0).into(),
        ],
    );
    d
}

/// Documents whose date is not always one.
fn mal_date(i: i64) -> Document {
    let mut d = document(i);
    let secondes = DEBUT - 30 * 86_400 + (i - 700) * 977;
    let dates: [Bson; 4] = [
        DateTime::from_millis(secondes * 1000 + 7).into(),
        vec![DateTime::from_millis(DEBUT * 1000)].into(),
        "2026-01-01".into(),
        Bson::Null,
    ];
    let nombres: [Bson; 5] = [
        (secondes as f64 + 0.0005).into(),
        f64::NAN.into(),
        f64::INFINITY.into(),
        Bson::Decimal128("1767225600".parse().unwrap()),
        (secondes + 1).into(),
    ];
    d.insert("ts", dates[i as usize % 4].clone());
    d.insert("sec", nombres[i as usize % 5].clone());
    d
}

fn texte(r: &Resultat) -> Vec<String> {
    let ligne = |l: &crate::langage::valeur::Ligne| {
        let l = r
            .champs
            .iter()
            .map(|c| l.get(c).map_or("-".into(), |v| v.valeurs().join("+")));
        l.collect::<Vec<_>>().join(" | ")
    };
    r.lignes.iter().map(ligne).collect()
}

/// A filled collection, in a database of its own: nothing existing is touched.
struct Essai {
    source: Collection,
    mot_de_passe: String,
    base: mongodb::sync::Database,
}

impl Essai {
    /// `None` without a designated server.
    fn nouveau(nom: &str, documents: Vec<Document>) -> Option<Essai> {
        let acces = std::env::var("URBEX_TEST_MONGODB").ok()?;
        let p: Vec<&str> = acces.split(':').collect();
        let mot_de_passe = p.get(3).copied().unwrap_or_default().to_string();
        let autorite = std::env::var_os("URBEX_TEST_MONGODB_CA").map(Into::into);
        let source = Collection {
            fournisseur: "carnet".into(),
            adresses: format!("{}:{}", p[0], p[1]),
            utilisateur: p.get(2).copied().unwrap_or_default().into(),
            replicas: std::env::var("URBEX_TEST_MONGODB_REPLICAS").unwrap_or_default(),
            ssl: autorite.is_some(),
            autorite,
            base: format!("urbex_test_{nom}_{}", std::process::id()),
            collection: "app.logs".into(),
            ..Default::default()
        };
        let admin =
            mongodb::sync::Client::with_options(source.acces(&mot_de_passe).unwrap()).unwrap();
        let base = admin.database(&source.base);
        base.collection::<Document>(&source.collection)
            .insert_many(documents)
            .run()
            .unwrap();
        Some(Essai {
            source,
            mot_de_passe,
            base,
        })
    }

    fn serveur(&self, tout_lire: bool, date: &str, texte: &str) -> Serveur {
        Serveur {
            source: Collection {
                tout_lire,
                date: date.into(),
                texte: texte.into(),
                ..self.source.clone()
            },
            mot_de_passe: self.mot_de_passe.clone(),
            envois: Default::default(),
            avis: Default::default(),
        }
    }
}

/// Plays `n` trials on several threads: each opens its connection, and waiting
/// dominates.
fn en_parallele(n: usize, essayer: impl Fn(usize) + Sync) {
    let suivant = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|t| {
        for _ in 0..8 {
            t.spawn(|| loop {
                let i = suivant.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= n {
                    break;
                }
                essayer(i);
            });
        }
    });
}

const TOUJOURS: Periode = Periode {
    earliest: None,
    latest: None,
};
const BORNEE: Periode = Periode {
    earliest: Some((DEBUT + 3600) as f64),
    latest: Some((DEBUT + 40 * 1800) as f64),
};

#[test]
fn mongodb_rend_ce_que_rendent_ses_documents() {
    let Some(essai) = Essai::nouveau("lecture", (0..700).map(document).collect()) else {
        return;
    };
    let serveur = |tout_lire, date: &str, texte: &str| essai.serveur(tout_lire, date, texte);
    let mut conditions: Vec<String> = Vec::new();
    let valeurs = [
        "error",
        "ERR*",
        "*b",
        "a?b",
        "a*b",
        "\"a\\\\b\"",
        "200",
        "2e2",
        "7",
        "1.9",
        "0.1",
        "1e20",
        "-7.5",
        "9007199254740993",
        "abc",
        "été",
        "true",
        "false",
        "nan",
        "infinity",
        "*",
        "\"\"",
        "10.0.0.0/8",
        "\"2026-01-01T00:00:00Z\"",
        "2026*",
        "65a0000000000000000000ff",
        "65A00000*",
        "01010101-0101-0101-0101-010101010101",
        "42",
    ];
    for champ in ["level", "code", "dur", "grand", "divers", "tags"] {
        for v in valeurs {
            conditions.push(format!("{champ}={v}"));
            conditions.push(format!("{champ}!={v}"));
            if !v.contains('*') {
                conditions.push(format!("{champ}<{v}"));
                conditions.push(format!("{champ}>={v}"));
            }
            conditions.push(format!("NOT {champ}={v} id<200"));
        }
    }
    let autres = [
        "",
        "_id=65a0000000000000000000ff",
        "level=CASE(ERROR)",
        "service.name=db",
        "service.port=80",
        "service.name=x service.port=80",
        "service.name=web OR code=500",
        "(level=error OR level=warn) code>100",
        "tags=a tags=b",
        "host=carnet",
        "host=autre",
        "sourcetype=mongodb",
        "source=*app.logs",
        "source=autre OR code=500",
        "absent=1",
        "absent!=1",
        // Drawn from the text by urbex: no document has this field.
        "user=bob",
        "refused",
        "LOGIN",
        "bar",
        "conn*",
        "écran",
        "\"figé (code)\"",
        "\"refused by\"",
        "10.0.0.1",
        "12",
        "NOT refused",
        "refused OR login",
        "happened code=200",
        "web",
        "TERM(refused)",
        "CASE(LOGIN)",
    ];
    conditions.extend(autres.map(String::from));
    let (bornee, toujours) = (BORNEE, TOUJOURS);
    let suites = [
        "| sort 0 id | table _time _id id sec level code dur grand divers tags service.name \
         service.port message user host source sourcetype",
        "| stats count sum(code) dc(level) by tags",
        "| timechart span=1h count by level",
    ];
    // Setups and time ranges rotate: playing them all every time would take six times
    // longer without showing anything more.
    let montages = [("ts", ""), ("ts", "message"), ("sec", "message")];
    let faux = Mutex::new(Vec::new());
    let essayer = |i: usize, condition: &str| {
        let (date, champ_texte) = montages[i % 3];
        let periode = [toujours, bornee][i / 3 % 2];
        // The table shows everything: it is always played.
        for suite in [suites[0], suites[1 + i % 2]] {
            let q = format!("search index=federated:v {condition} {suite}");
            let jouer = |tout_lire| {
                let s = serveur(tout_lire, date, champ_texte);
                let r =
                    executer(&s, &q, periode, 1_000_000).unwrap_or_else(|e| panic!("{q} : {e:#}"));
                let envois = s.envois.lock().unwrap().join(" ");
                (texte(&r), envois)
            };
            let ((filtre, envois), (lu, _)) = (jouer(false), jouer(true));
            if filtre != lu {
                faux.lock().unwrap().push(format!(
                    "[{date} {champ_texte}] {:?} {q}\n  {envois}\n  filtre {} / lu {} : {:?}",
                    periode.earliest,
                    filtre.len(),
                    lu.len(),
                    lu.iter().find(|x| !filtre.contains(x)),
                ));
            }
        }
    };
    en_parallele(conditions.len(), |i| essayer(i, &conditions[i]));
    let faux = faux.into_inner().unwrap();
    let total = conditions.len() * 2;
    println!("{total} recherches");

    let envoi = |condition: &str, texte: &str| {
        let s = serveur(false, "ts", texte);
        let q = format!("search index=federated:v {condition}");
        let r = executer(&s, &q, bornee, 1_000_000).unwrap();
        let envois = s.envois.lock().unwrap().join(" ");
        (envois, r.lignes.len())
    };
    let essais = [
        ("level=error", "\"$regex\": \"^error$\""),
        ("code>=404", "\"$gte\": 404"),
        ("refused", "\"$regex\": \"refused\""),
        ("_id=65a0000000000000000000ff", "ObjectId("),
    ]
    .map(|(c, attendu)| (envoi(c, "message").0, attendu));
    let s = serveur(false, "ts", "");
    let limite = executer(&s, "search index=federated:v", toujours, 10).unwrap();
    let absent = executer(&s, "search index=federated:absent", toujours, 10).unwrap();
    let avis = s.avis.lock().unwrap().join(" ");
    let date_fausse = [("tags", "neither a date"), ("zut", "not a field")].map(|(d, attendu)| {
        let e = executer(
            &serveur(false, d, ""),
            "search index=federated:v",
            toujours,
            1,
        );
        (
            e.err().map(|e| format!("{e:#}")).unwrap_or_default(),
            attendu,
        )
    });
    essai.base.drop().run().unwrap();

    assert!(
        faux.is_empty(),
        "{} ecarts sur {total}\n{}",
        faux.len(),
        faux[..faux.len().min(8)].join("\n")
    );
    // The source was indeed asked to filter.
    for (envois, attendu) in essais.into_iter().chain(date_fausse) {
        assert!(envois.contains(attendu), "{attendu} : {envois}");
    }
    assert!(limite.lignes.len() == 10 && absent.lignes.is_empty());
    assert!(avis.contains("most recent"), "{avis}");
}

/// The computations entrusted to the source, then done by urbex on the documents.
#[test]
fn mongodb_rend_ce_que_rendent_ses_documents_calcules() {
    let documents = (0..700).map(document).chain((700..760).map(mal_date));
    let Some(essai) = Essai::nouveau("calculs", documents.collect()) else {
        return;
    };
    let suites = [
        "| stats count",
        "| stats count by level",
        "| stats count by code",
        "| stats count by dur grand",
        "| stats count by divers",
        "| stats count by tags service.name",
        "| stats count by service.port",
        "| stats count by host source sourcetype index",
        "| stats count(level) count(code) count(tags) count(service.name) count(duree)",
        "| stats sum(octets) avg(octets) min(octets) max(octets) range(octets) by level",
        "| stats sum(duree) avg(duree) min(duree) max(duree) range(duree) count(duree)",
        "| stats avg(duree) sum(duree) max(duree) by code",
        "| stats sum(code) avg(code) range(code) by tags",
        "| stats sum(dur) min(dur) max(dur) range(dur)",
        "| stats min(service.name) max(service.name) range(level) max(message)",
        "| stats sum(grand) range(grand)",
        "| stats dc(level) dc(code) dc(tags) dc(duree) by service.name",
        "| stats values(level) values(tags) mode(code) count by grand",
        "| stats median(duree) p90(octets) exactperc50(code) by level",
        "| stats count(eval(code>=404)) as e count(eval(level=\"error\")) as f count by octets",
        "| stats dc(eval(lower(level))) as d max(eval(octets*2)) as m count",
        "| stats count sum(octets) by octets",
        "| top level",
        "| top limit=3 code by tags",
        "| rare service.name",
        "| chart count over level by code",
        "| chart avg(duree) over code by level limit=2",
        "| chart sum(octets) over duree span=2",
        "| timechart span=1h count",
        "| timechart span=1h count by level limit=3",
        "| timechart span=1d avg(duree) max(octets)",
        "| timechart span=1d avg(duree) by level limit=1",
        "| timechart span=7m sum(octets)",
        "| timechart span=1mon dc(level) count",
        "| timechart span=1w per_hour(octets)",
        "| timechart count",
        "| timechart dc(code) by tags",
        "| stats sparkline count by level",
        "| eval x=octets+1 | stats sum(x)",
    ];
    let conditions = [
        "",
        "level=error",
        "level!=error",
        "NOT level=error",
        "level=err*",
        "level=*",
        "NOT level=*",
        "level=200",
        "code>=404",
        "code!=200",
        "code<500 code>7",
        "NOT code=200",
        "(level=error OR code=500) NOT tags=a",
        "NOT (level=warn OR octets<0)",
        "tags=a",
        "tags!=b",
        "service.name=web",
        "duree>0.1 duree<=9.2",
        "level=CASE(ERROR)",
        "NOT level=CASE(ERROR)",
        "level=été",
        "divers=2026*",
        "grand=9007199254740993",
        "host=carnet",
        "host!=carnet",
        "source=*logs NOT sourcetype=autre",
        "refused",
        "NOT refused",
        "bar OR login",
        "\"refused by\" octets>=0",
        "conn*ion",
        "absent=1",
        "id<50",
    ];
    let montages = [("ts", ""), ("ts", "message"), ("sec", "message"), ("", "")];
    // `7` and `007` are the same minimum: which one shows depends on the reading
    // order, like `var` in its last digit. Nothing here depends on it.
    // All the command sequences with a few conditions, all the conditions with a few
    // sequences.
    let mut essais = Vec::new();
    for (i, c) in conditions.iter().enumerate() {
        for (j, s) in suites.iter().enumerate() {
            if i < 2 || (i + j) % 6 == 0 {
                for (k, m) in montages.iter().enumerate() {
                    if (i + j / 6 + k) % 2 == 0 {
                        essais.push((*c, *s, *m, [TOUJOURS, BORNEE][(i + j + k) % 2]));
                    }
                }
            }
        }
    }
    let faux = Mutex::new(Vec::new());
    let calcules = Mutex::new(std::collections::BTreeMap::<&str, usize>::new());
    en_parallele(essais.len(), |i| {
        let (condition, suite, (date, champ_texte), periode) = essais[i];
        let q = format!("search index=federated:v {condition} {suite}");
        let jouer = |tout_lire| {
            let s = essai.serveur(tout_lire, date, champ_texte);
            let r = executer(&s, &q, periode, 1_000_000).unwrap_or_else(|e| panic!("{q} : {e:#}"));
            let envois = s.envois.lock().unwrap().join(" ");
            (texte(&r), envois)
        };
        let ((calcule, envois), (lu, _)) = (jouer(false), jouer(true));
        if envois.contains("Aggregation sent") {
            *calcules.lock().unwrap().entry(suite).or_default() += 1;
        }
        if calcule != lu {
            let n = calcule
                .iter()
                .zip(&lu)
                .position(|(a, b)| a != b)
                .unwrap_or(0);
            faux.lock().unwrap().push(format!(
                "[{date} {champ_texte}] {:?} {q}\n  calcule {} {:?}\n  lu {} {:?}",
                periode.earliest,
                calcule.len(),
                calcule.get(n),
                lu.len(),
                lu.get(n),
            ));
        }
    });
    let (faux, calcules) = (faux.into_inner().unwrap(), calcules.into_inner().unwrap());
    println!("{} calculs, {calcules:?}", essais.len());

    let envois = |q: &str, texte: &str, limite: usize| {
        let s = essai.serveur(false, "ts", texte);
        executer(&s, &format!("search index=federated:v {q}"), BORNEE, limite).unwrap();
        let envois = s.envois.lock().unwrap().join(" ");
        envois
    };
    let partis = [
        ("| stats count by level", ""),
        ("refused | stats avg(duree)", "message"),
        ("NOT level=error | timechart span=1h count by code", ""),
        ("| timechart count", ""),
        ("| stats dc(tags)", ""),
    ]
    .map(|(q, t)| (q, envois(q, t, 1_000_000)));
    let restes = [
        // The order, or the dates, of each event.
        ("| stats first(level)", "", 1_000_000),
        ("| stats stdev(duree)", "", 1_000_000),
        // The text is the whole document.
        ("refused | stats count", "", 1_000_000),
        // Too many values.
        ("| stats dc(id)", "", 10),
    ]
    .map(|(q, t, n)| (q, envois(q, t, n)));
    essai.base.drop().run().unwrap();

    assert!(
        faux.is_empty(),
        "{} ecarts sur {}\n{}",
        faux.len(),
        essais.len(),
        faux[..faux.len().min(12)].join("\n")
    );
    for (q, envois) in partis {
        assert!(envois.contains("Aggregation sent"), "{q} : {envois}");
    }
    for (q, envois) in restes {
        assert!(!envois.contains("Aggregation sent"), "{q} : {envois}");
    }
}

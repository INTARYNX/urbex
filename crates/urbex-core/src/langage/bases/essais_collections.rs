//! La traduction vers MongoDB, sur un vrai serveur : chaque recherche se joue
//! filtree par la source, puis sur tous les documents lus, et doit rendre la
//! meme reponse. `URBEX_TEST_MONGODB`, de la forme
//! `hote:port[:compte:mot_de_passe]` (sans chiffrement), designe le serveur ;
//! sans elle, ce test ne fait rien.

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

/// Un document ; ses champs changent de type de l'un a l'autre.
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
        // `Undefined` : le document n'a pas ce champ.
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

#[test]
fn mongodb_rend_ce_que_rendent_ses_documents() {
    let Ok(acces) = std::env::var("URBEX_TEST_MONGODB") else {
        return;
    };
    let p: Vec<&str> = acces.split(':').collect();
    let mot_de_passe = p.get(3).copied().unwrap_or_default().to_string();
    let source = Collection {
        fournisseur: "carnet".into(),
        adresses: format!("{}:{}", p[0], p[1]),
        utilisateur: p.get(2).copied().unwrap_or_default().into(),
        // Une base a soi : rien d'existant n'est touche.
        base: format!("urbex_test_{}", std::process::id()),
        collection: "app.logs".into(),
        ..Default::default()
    };
    let compte = match source.utilisateur.as_str() {
        "" => String::new(),
        u => format!("{u}:{mot_de_passe}@"),
    };
    let admin =
        mongodb::sync::Client::with_uri_str(format!("mongodb://{compte}{}", source.adresses))
            .unwrap();
    let base = admin.database(&source.base);
    base.collection::<Document>(&source.collection)
        .insert_many((0..700).map(document))
        .run()
        .unwrap();

    let serveur = |tout_lire, date: &str, texte: &str| Serveur {
        source: Collection {
            tout_lire,
            date: date.into(),
            texte: texte.into(),
            ..source.clone()
        },
        mot_de_passe: mot_de_passe.clone(),
        envois: Default::default(),
        avis: Default::default(),
    };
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
        // Tire du texte par urbex : aucun document n'a ce champ.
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
    let bornee = Periode {
        earliest: Some((DEBUT + 3600) as f64),
        latest: Some((DEBUT + 40 * 1800) as f64),
    };
    let toujours = Periode {
        earliest: None,
        latest: None,
    };
    let suites = [
        "| sort 0 id | table _time _id id sec level code dur grand divers tags service.name \
         service.port message user host source sourcetype",
        "| stats count sum(code) dc(level) by tags",
        "| timechart span=1h count by level",
    ];
    // Montages et periodes tournent : les jouer tous a chaque fois durerait
    // six fois plus sans rien montrer d'autre.
    let montages = [("ts", ""), ("ts", "message"), ("sec", "message")];
    let faux = Mutex::new(Vec::new());
    let essayer = |i: usize, condition: &str| {
        let (date, champ_texte) = montages[i % 3];
        let periode = [toujours, bornee][i / 3 % 2];
        // La table montre tout : elle se joue toujours.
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
    // Chaque recherche ouvre sa connexion : l'attente domine.
    let suivante = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|t| {
        for _ in 0..8 {
            t.spawn(|| loop {
                let i = suivante.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(c) = conditions.get(i) else { break };
                essayer(i, c);
            });
        }
    });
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
    base.drop().run().unwrap();

    assert!(
        faux.is_empty(),
        "{} ecarts sur {total}\n{}",
        faux.len(),
        faux[..faux.len().min(8)].join("\n")
    );
    // La source a bien ete chargee de filtrer.
    for (envois, attendu) in essais.into_iter().chain(date_fausse) {
        assert!(envois.contains(attendu), "{attendu} : {envois}");
    }
    assert!(limite.lignes.len() == 10 && absent.lignes.is_empty());
    assert!(avis.contains("most recent"), "{avis}");
}

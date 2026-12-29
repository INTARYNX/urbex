//! La traduction vers un moteur de texte, sur un vrai serveur : chaque recherche
//! se joue filtree par la source, puis sur tous les documents lus, et doit
//! rendre la meme reponse. `URBEX_TEST_OPENSEARCH` et
//! `URBEX_TEST_ELASTICSEARCH`, de la forme `hote:port[:compte:mot_de_passe]`
//! (HTTP sans chiffrement), designent les serveurs ; sans elles, ces tests ne
//! font rien.

use crate::backend::{Backend, SearchRequest};
use crate::bases::opensearch::{Client, Documents};
use crate::event::Event;
use crate::http::HttpClient;
use crate::langage::{executer, Periode, Resultat};
use anyhow::Result;
use std::sync::Mutex;

struct Serveur {
    source: Documents,
    mot_de_passe: String,
    envois: Mutex<Vec<String>>,
    avis: Mutex<Vec<String>>,
}

impl Backend for Serveur {
    fn search(&self, _: &SearchRequest) -> Result<Vec<Event>> {
        Ok(Vec::new())
    }
    fn documents(&self, nom: &str) -> Option<Documents> {
        (nom == "v").then(|| self.source.clone())
    }
    fn source_de_documents(&self, d: &Documents, delai: u64) -> Result<Client> {
        Client::ouvrir(d, &self.mot_de_passe, delai)
    }
    fn informer(&self, texte: String) {
        self.envois.lock().unwrap().push(texte);
    }
    fn avertir(&self, texte: String) {
        self.avis.lock().unwrap().push(texte);
    }
}

const TOUJOURS: Periode = Periode {
    earliest: None,
    latest: None,
};

/// 2026-01-01 00:00:00 UTC.
const DEBUT: i64 = 1_767_225_600;

/// `propre` : le champ entier `code` ne recoit que des entiers. Sinon il recoit
/// aussi `007` et `1.9`, que la source indexe comme 7 et 1.
fn documents(i: i64, propre: bool) -> String {
    let choisir = |l: &[&str], n: i64| l[n as usize % l.len()].to_string();
    let mut champs = vec![
        format!("\"id\":{i}"),
        format!("\"ts\":{}", (DEBUT + (i % 97) * 1800) * 1000 + i),
    ];
    let mut mettre = |nom: &str, v: String| {
        if !v.is_empty() {
            champs.push(format!("\"{nom}\":{v}"));
        }
    };
    mettre(
        "level",
        choisir(
            &[
                "\"ERROR\"",
                "\"error\"",
                "\"Warn\"",
                "\"info\"",
                "",
                "\"200\"",
                "\"2e2\"",
                "\"a?b\"",
                "\"axb\"",
                "\"été\"",
                "\"ÉTÉ\"",
                "\"a\\\\b\"",
                "null",
                "\"\"",
            ],
            i,
        ),
    );
    mettre(
        "code",
        choisir(
            match propre {
                true => &["200", "404", "500", "\"7\"", "1", "-3", "", "7"],
                false => &["200", "404", "500", "\"007\"", "\"1.9\"", "-3", "", "7"],
            },
            i,
        ),
    );
    mettre(
        "dur",
        choisir(&["0.1", "0.25", "1e-5", "100", "-7.5", "", "3"], i),
    );
    mettre(
        "ip",
        choisir(&["\"10.0.0.1\"", "\"10.0.3.9\"", "\"::1\"", ""], i),
    );
    mettre("ok", choisir(&["true", "false", "\"true\"", ""], i));
    mettre(
        "court",
        choisir(&["\"abc\"", "\"abcdefghijkl\"", "\"ABCDEFGH\"", ""], i),
    );
    mettre(
        "tags",
        choisir(&["[\"a\",\"b\"]", "[\"B\"]", "[]", "\"c\""], i),
    );
    mettre(
        "service",
        choisir(
            &["{\"name\":\"web\"}", "{\"name\":\"Db\",\"port\":5432}", ""],
            i,
        ),
    );
    mettre(
        "message",
        choisir(
            &[
                "\"connection refused by host\"",
                "\"User LOGIN ok\"",
                "\"disk full on /var\"",
                "\"foo_bar happened\"",
                "\"request 500 from 10.0.0.1\"",
                "",
            ],
            i,
        ),
    );
    mettre(
        "note",
        choisir(&["\"Tout va bien\"", "\"rien\"", "\"-\"", ""], i),
    );
    format!("{{{}}}", champs.join(","))
}

fn correspondance(ferme: bool) -> String {
    let dynamique = if ferme { "\"dynamic\":false," } else { "" };
    // Le second index ne decrit pas `court` : ferme, il le garde sans l'indexer.
    let court = if ferme {
        ""
    } else {
        "\"court\":{\"type\":\"keyword\",\"ignore_above\":8},"
    };
    format!(
        "{{\"mappings\":{{{dynamique}\"properties\":{{{court}\
         \"id\":{{\"type\":\"long\"}},\
         \"ts\":{{\"type\":\"date\",\"format\":\"epoch_millis\"}},\
         \"level\":{{\"type\":\"keyword\"}},\
         \"code\":{{\"type\":\"long\"}},\
         \"dur\":{{\"type\":\"float\"}},\
         \"ip\":{{\"type\":\"ip\"}},\
         \"ok\":{{\"type\":\"boolean\"}},\
         \"tags\":{{\"type\":\"keyword\"}},\
         \"service\":{{\"properties\":{{\"name\":{{\"type\":\"keyword\"}},\"port\":{{\"type\":\"integer\"}}}}}},\
         \"message\":{{\"type\":\"text\",\"fields\":{{\"keyword\":{{\"type\":\"keyword\",\"ignore_above\":256}}}}}},\
         \"note\":{{\"type\":\"text\"}}\
         }}}}}}"
    )
}

/// Les lignes d'un resultat, en texte.
fn texte(r: &Resultat) -> Vec<String> {
    r.lignes
        .iter()
        .map(|l| {
            r.champs
                .iter()
                .map(|c| l.get(c).map_or("-".into(), |v| v.valeurs().join("+")))
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .collect()
}

fn comparer(variable: &str, genre: &str) {
    // Les calculs de la source supposent des entiers dans les champs entiers ;
    // le filtrage, lui, ne le suppose pas.
    comparer_sur(variable, genre, false);
    comparer_sur(variable, genre, true);
}

fn comparer_sur(variable: &str, genre: &str, propre: bool) {
    let Ok(acces) = std::env::var(variable) else {
        return;
    };
    let p: Vec<&str> = acces.split(':').collect();
    let mut source = Documents {
        fournisseur: "journaux".into(),
        genre: genre.into(),
        hote: p[0].into(),
        port: p[1].parse().unwrap(),
        utilisateur: p.get(2).copied().unwrap_or_default().into(),
        date: "ts".into(),
        ..Default::default()
    };
    let mot_de_passe = p.get(3).copied().unwrap_or_default().to_string();

    // Des index a soi : rien d'existant n'est touche.
    let prefixe = format!("urbex-test-{}", std::process::id());
    source.motif = format!("{prefixe}-*");
    let mut http = HttpClient::from_url(&format!("http://{}:{}", p[0], p[1])).unwrap();
    if !source.utilisateur.is_empty() {
        use base64::Engine;
        let compte = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{mot_de_passe}", source.utilisateur));
        http.entetes
            .push(("Authorization".into(), format!("Basic {compte}")));
    }
    for (nom, ferme) in [("a", false), ("b", true)] {
        let index = format!("{prefixe}-{nom}");
        let r = http
            .put_json(&format!("/{index}"), &correspondance(ferme))
            .unwrap();
        assert_eq!(r.status, 200, "{}", r.body_text());
    }
    let mut lot = String::new();
    for i in 0..600 {
        let nom = if i % 3 == 0 { "b" } else { "a" };
        lot += &format!(
            "{{\"index\":{{\"_index\":\"{prefixe}-{nom}\",\"_id\":\"{i}\"}}}}\n{}\n",
            documents(i, propre)
        );
    }
    let r = http.post_json("/_bulk?refresh=true", &lot).unwrap();
    let corps = r.body_text();
    assert!(
        r.status == 200 && corps.contains("\"errors\":false"),
        "{corps}"
    );

    let serveur = |tout_lire, texte: &str| Serveur {
        source: Documents {
            tout_lire,
            texte: texte.into(),
            ..source.clone()
        },
        mot_de_passe: mot_de_passe.clone(),
        envois: Default::default(),
        avis: Default::default(),
    };
    let conditions = [
        "",
        "level=error",
        "level=ERR*",
        "level=*b",
        "level=a?b",
        "level=a*b",
        "level=200",
        "level=été",
        "level=\"a\\\\b\"",
        "level!=info",
        "NOT level=info",
        "level=*",
        "code=200",
        "code=7",
        "code=1.9",
        "code>=404",
        "code>1",
        "code<8",
        "code<=-3",
        "code=abc",
        "dur=0.1",
        "dur>0.1",
        "dur>=1e-5 dur<3",
        "ip=10.0.0.1",
        "ip=10.0.0.0/8",
        "ip=::1",
        "ok=TRUE",
        "ok=false",
        "court=abc",
        "court=abcdefghijkl",
        "court=abcdefgh",
        "court=abc*",
        "tags=b",
        "tags=a tags=b",
        "service.name=db",
        "service.port=5432",
        "service.name=web OR code=500",
        "(level=error OR level=warn) code>100",
        "message=\"User LOGIN ok\"",
        "message=\"user login ok\"",
        "message=user*",
        "note=rien",
        "note=\"-\"",
        "note=\"tout va bien\"",
        "host=journaux",
        "host=autre",
        "sourcetype=opensearch",
        "sourcetype=elasticsearch",
        "source=autre",
        "source=urbex-test*",
        "source=autre OR code=500",
        "absent=1",
        "id<30",
        // Des mots entiers, que la source decoupe comme urbex.
        "refused",
        "login",
        "\"disk full\"",
        "error",
        "été",
        "web",
        "refused OR login",
        "NOT refused",
        "conn*",
        "happened code=200",
    ];
    let periodes = [
        TOUJOURS,
        Periode {
            earliest: Some((DEBUT + 3600) as f64),
            latest: Some((DEBUT + 40 * 1800) as f64),
        },
    ];
    let suites = [
        "| stats count",
        "| stats count count(level) count(court) by tags",
        "| stats count by court",
        "| stats count sum(code) avg(code) min(code) max(code) range(code) by ok",
        "| stats count(message) by level",
        "| stats count by code",
        "| chart count over level by ok",
        "| timechart span=1h count by level",
        "| timechart span=1d count sum(code)",
        "| top limit=50 level",
        "| stats count by host source sourcetype",
        "| stats count avg(dur) by level",
        "| sort 0 id | table _time id level code dur ip ok court tags service.name message note host source sourcetype",
        "| stats count by level",
        "| stats count sum(code) max(dur) by host service.name",
        "| stats count by message",
        "| timechart span=10m count",
        "| stats dc(level) count by ok",
        "| stats dc(code) dc(message) count(court) sum(code) by level",
        "| stats dc(tags) dc(level)",
        "| chart dc(code) over level by ok",
        "| timechart span=1h dc(level) by ok",
        "| timechart span=1d limit=1 dc(code) by level",
    ];
    // Avec des entiers douteux, seuls les evenements se comparent ; avec des
    // entiers surs, les calculs, pour qui `texte` ne change rien.
    let suites: Vec<&str> = suites
        .into_iter()
        .filter(|s| propre != s.starts_with("| sort"))
        .collect();
    let textes: &[&str] = if propre { &[""] } else { &["", "message"] };
    let mut faux = Vec::new();
    let mut total = 0;
    for &champ_texte in textes {
        for periode in periodes {
            for condition in conditions {
                for &suite in &suites {
                    let q = format!("search index=federated:v {condition} {suite}");
                    let jouer = |tout_lire| {
                        let s = serveur(tout_lire, champ_texte);
                        let r = executer(&s, &q, periode, 1_000_000)
                            .unwrap_or_else(|e| panic!("{q} : {e:#}"));
                        let envois = s.envois.lock().unwrap().join(" ");
                        (texte(&r), envois)
                    };
                    let (filtre, envois) = jouer(false);
                    let (lu, _) = jouer(true);
                    total += 1;
                    if filtre != lu {
                        faux.push(format!(
                            "[{champ_texte}] {:?} {q}\n  {envois}\n  filtre {} {:?}\n  lu {} {:?}",
                            periode.earliest,
                            filtre.len(),
                            filtre.iter().take(2).collect::<Vec<_>>(),
                            lu.len(),
                            lu.iter().take(2).collect::<Vec<_>>()
                        ));
                    }
                }
            }
        }
    }
    assert!(
        faux.is_empty(),
        "{} ecarts sur {total}\n{}",
        faux.len(),
        faux[..faux.len().min(8)].join("\n")
    );

    // La source a bien ete chargee de filtrer.
    let envoi = |condition: &str, texte_brut: &str| {
        let s = serveur(false, texte_brut);
        let q = format!("search index=federated:v {condition}");
        let r = executer(&s, &q, periodes[1], 1000).unwrap();
        let envois = s.envois.lock().unwrap().join(" ");
        let avis = s.avis.lock().unwrap().join(" ");
        (envois, avis, r.lignes.len())
    };
    for (condition, attendu) in [
        ("level=error", "\"term\":{\"level\""),
        ("level=err*", "\"wildcard\":{\"level\""),
        ("code>=404", "\"range\":{\"code\""),
        ("message=\"user login ok\"", "message.keyword"),
        ("note=rien", "match_phrase"),
        ("refused", "multi_match"),
    ] {
        let (envois, _, _) = envoi(condition, "");
        assert!(envois.contains(attendu), "{condition} : {envois}");
    }
    let (envois, avis, _) = envoi("refused", "message");
    assert!(envois.contains("\"match_phrase\":{\"message\""), "{envois}");
    assert!(avis.contains("text search of the source"), "{avis}");
    // La perte acceptee : la source ne coupe pas `foo_bar`.
    let (_, _, n) = envoi("bar", "message");
    assert_eq!(n, 0);
    let s = serveur(true, "message");
    let r = executer(&s, "search index=federated:v bar", periodes[1], 1000).unwrap();
    assert!(!r.lignes.is_empty());
    // La source a calcule quand elle le pouvait, et seulement alors.
    let calcule = |q: &str| {
        let s = serveur(false, "");
        let q = format!("search index=federated:v {q}");
        executer(&s, &q, periodes[1], 1_000_000).unwrap();
        let envois = s.envois.lock().unwrap().join(" ");
        envois
    };
    if propre {
        for (q, attendu) in [
            ("| stats count", "\"match_all\""),
            ("| stats dc(level)", "Aggregation sent"),
            ("| timechart span=1h dc(code) by level", "Aggregation sent"),
            ("level=error | stats count by level", "\"composite\""),
            ("| stats count sum(code) avg(code) by ok", "\"sum\""),
            ("| stats count by source", "Aggregation sent"),
            ("| stats count by message", "message.keyword"),
            ("| timechart span=1h count by level", "\"date_histogram\""),
            ("code>=404 | top level", "\"composite\""),
        ] {
            let envois = calcule(q);
            assert!(envois.contains("Aggregation sent"), "{q} : {envois}");
            assert!(envois.contains(attendu), "{q} : {envois}");
        }
        for q in [
            // Plusieurs valeurs dans un document.
            "| stats count by tags",
            // Des valeurs trop longues, absentes de l'index.
            "| stats count by court",
            // Des mots seuls, que la source cherche a sa facon.
            "refused | stats count",
            // Des flottants, un texte sans mot cle.
            "| stats avg(dur)",
            "| stats count by note",
            "| stats dc(dur)",
            "| stats dc(tags)",
            "ip=10.0.0.1 | stats count",
            // `host` que l'index ne decrit pas : seul le document le dit.
            "| stats count by host",
        ] {
            let envois = calcule(q);
            assert!(!envois.contains("Aggregation sent"), "{q} : {envois}");
        }
    }
    // Trop de couples pour un `dc` : urbex lit les evenements, sans le tronquer.
    if propre {
        let s = serveur(false, "");
        executer(
            &s,
            "search index=federated:v | stats dc(id)",
            periodes[1],
            20,
        )
        .unwrap();
        let envois = s.envois.lock().unwrap().join(" ");
        assert!(!envois.contains("Aggregation sent"), "{envois}");
    }
    // Sans le droit ou sans la source, rien.
    let s = serveur(false, "");
    let r = executer(&s, "search index=federated:absent", TOUJOURS, 10).unwrap();
    assert!(r.lignes.is_empty());
    // Au-dela de la limite, les plus recents, et un avertissement.
    let r = executer(&s, "search index=federated:v", TOUJOURS, 10).unwrap();
    assert_eq!(r.lignes.len(), 10);
    assert!(s.avis.lock().unwrap().join(" ").contains("most recent"));

    let r = http.delete(&format!("/{prefixe}-a,{prefixe}-b")).unwrap();
    assert_eq!(r.status, 200, "{}", r.body_text());
}

#[test]
fn opensearch_rend_ce_que_rendent_ses_documents() {
    comparer("URBEX_TEST_OPENSEARCH", "opensearch");
}

#[test]
fn elasticsearch_rend_ce_que_rendent_ses_documents() {
    comparer("URBEX_TEST_ELASTICSEARCH", "elasticsearch");
}

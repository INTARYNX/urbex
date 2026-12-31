//! What the `compat/` corpus does not cover: lookup tables, data models, writing,
//! bounds.

use super::*;
use crate::backend::{Mots, SearchRequest};
use crate::context::Contexte;
use crate::geoip::{tests::base_d_essai, Geoip};
use crate::kvstore::KvTable;
use std::sync::{Arc, Mutex};

struct Faux {
    contexte: Arc<Contexte>,
    events: Vec<Event>,
    ecrits: Mutex<Vec<Event>>,
    demandes: Mutex<Vec<SearchRequest>>,
}

impl Backend for Faux {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        self.demandes.lock().unwrap().push(req.clone());
        let dans = |e: &&Event| {
            req.earliest.is_none_or(|t| e.time >= t) && req.latest.is_none_or(|t| e.time <= t)
        };
        let mut l: Vec<Event> = self.events.iter().filter(dans).cloned().collect();
        l.sort_by_key(|e| std::cmp::Reverse(e.time));
        l.truncate(req.limit);
        Ok(l)
    }
    fn context(&self) -> Option<Arc<Contexte>> {
        Some(self.contexte.clone())
    }
    fn collect(&self, _: &str, events: &[Event]) -> Result<()> {
        self.ecrits.lock().unwrap().extend_from_slice(events);
        Ok(())
    }
}

fn faux() -> Faux {
    let contexte = Contexte::empty();
    let csv = "code,sens,gravite\n200,ok,\n404,absent,1\n500,panne,3\n500,urgence,3\n";
    contexte
        .write_table(KvTable::from_csv("codes", csv).unwrap())
        .unwrap();
    let ev = |t: i64, raw: &str| Event {
        time: t,
        index: "web".into(),
        host: "a".into(),
        source: "s".into(),
        sourcetype: "st".into(),
        raw: raw.into(),
        fields: BTreeMap::new(),
    };
    Faux {
        contexte,
        events: vec![
            ev(1000, "status=200 u=a"),
            ev(2000, "status=500 u=b"),
            ev(3000, "status=418 u=c"),
        ],
        ecrits: Mutex::default(),
        demandes: Mutex::default(),
    }
}

fn jouer(b: &Faux, q: &str) -> Vec<String> {
    let r = executer(
        b,
        &completer(q),
        Periode {
            earliest: None,
            latest: None,
        },
        1000,
    )
    .unwrap();
    r.lignes
        .iter()
        .map(|l| {
            r.champs
                .iter()
                .map(|c| l.get(c).map(Val::texte).unwrap_or("-".into()))
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

#[test]
fn lookup_complete_les_evenements() {
    let b = faux();
    assert_eq!(
        jouer(&b, "index=web | lookup codes.csv code AS status OUTPUT sens, gravite AS g | table status sens g | sort status"),
        ["200|ok|-", "418|-|-", "500|panne urgence|3 3"]
    );
    assert_eq!(
        jouer(&b, "index=web | eval sens=\"connu\" | lookup codes code AS status OUTPUTNEW sens | stats count by sens"),
        ["connu|3"]
    );
    let e = executer(
        &b,
        "search index=web | lookup rien x",
        Periode {
            earliest: None,
            latest: None,
        },
        10,
    )
    .unwrap_err();
    assert!(e.to_string().contains("rien"), "{e}");
}

#[test]
fn inputlookup_filtre_et_outputlookup_ecrit() {
    let b = faux();
    assert_eq!(
        jouer(&b, "| inputlookup codes where gravite>=3 | table code sens"),
        ["500|panne", "500|urgence"]
    );
    jouer(
        &b,
        "index=web | stats count by status | outputlookup totaux.csv",
    );
    assert_eq!(
        jouer(&b, "| inputlookup totaux | stats sum(count) as n"),
        ["3"]
    );
    jouer(&b, "| makeresults | eval status=1, count=5 | table status count | outputlookup append=t totaux");
    assert_eq!(
        jouer(&b, "| inputlookup totaux | stats sum(count) as n"),
        ["8"]
    );
    // Two simultaneous appends do not overwrite each other.
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..20 {
                    jouer(&b, "| makeresults | eval status=1, count=1 | table status count | outputlookup append=t totaux");
                }
            });
        }
    });
    let somme = "| inputlookup totaux | stats sum(count) as n";
    assert_eq!(jouer(&b, somme), ["168"]);
    // The internal columns remain, including the date.
    jouer(
        &b,
        "| makeresults | eval _time=1500, _n=2 | outputlookup dates.csv",
    );
    assert_eq!(
        jouer(&b, "| inputlookup dates.csv | eval t=_time+0 | table t _n"),
        ["1500|2"]
    );
    // Without a result, the table remains if the command asks for it.
    let vide = "| makeresults | where 1=2 | outputlookup totaux override_if_empty";
    jouer(&b, &format!("{vide}=false"));
    assert_eq!(jouer(&b, somme), ["168"]);
    jouer(&b, &format!("{vide}=true"));
    assert!(jouer(&b, "| inputlookup totaux").is_empty());
}

#[test]
fn collect_ecrit_un_resume_relisible() {
    let b = faux();
    jouer(
        &b,
        "index=web | stats count as n values(u) as u | collect index=resume source=nuit",
    );
    let e = b.ecrits.lock().unwrap()[0].clone();
    assert_eq!(
        (e.sourcetype.as_str(), e.source.as_str()),
        ("stash", "nuit")
    );
    assert_eq!(extraire(&e.raw)["n"].texte(), "3");
    jouer(&b, "index=web | collect index=resume testmode=t");
    assert_eq!(b.ecrits.lock().unwrap().len(), 1);
}

#[test]
fn les_filtres_descendent_jusqu_a_l_index() {
    let b = faux();
    jouer(
        &b,
        "index=web host=A* panne earliest=10 latest=20 | stats count",
    );
    let d = b.demandes.lock().unwrap()[0].clone();
    assert_eq!(d.indexes, ["web"]);
    let Mots::Et(l) = d.mots else { panic!() };
    assert!(l.contains(&Mots::Texte(vec!["panne".into()])));
    assert_eq!(
        d.metadata_any,
        [("host".to_string(), vec!["A*".to_string()])]
    );
    // The upper bound is excluded.
    assert_eq!((d.earliest, d.latest), (Some(10_000), Some(19_999)));
}

#[test]
fn un_resultat_tronque_est_signale() {
    let b = faux();
    let p = Periode {
        earliest: None,
        latest: None,
    };
    assert!(executer(&b, "search index=web", p, 2).unwrap().tronque);
    let r = executer(&b, "search index=web | stats count", p, 100).unwrap();
    assert!(!r.tronque && r.transformante);
    assert_eq!(r.evenements, 3);
}

#[test]
fn les_erreurs_se_voient_avant_l_execution() {
    for q in [
        "index=a | frob",
        "index=a | eval x=1+",
        "index=a \"ouvert",
        "index=a | where (x=1",
    ] {
        assert!(verifier(&faux(), &completer(q)).is_err(), "{q}");
    }
    for (q, e) in [
        ("index=a", "Unknown search command 'index'."),
        ("(index=a)", "Missing a search command before '('."),
    ] {
        assert!(
            verifier(&faux(), q).unwrap_err().to_string().contains(e),
            "{q}"
        );
    }
    verifier(
        &faux(),
        "search index=a \"un | deux\" | where x=[search index=b | return 1 x]",
    )
    .unwrap();
}

fn sachant(etc: &[(&str, &str)], modeles: &[(&str, &str)]) -> Faux {
    let mut arbre = crate::config::ConfTree::default();
    for (nom, texte) in etc {
        let chemin = std::path::Path::new("system/local").join(nom);
        arbre.insert(chemin, crate::config::parse_conf(texte));
    }
    for (nom, json) in modeles {
        arbre.modeles.insert(nom.to_string(), json.to_string());
    }
    let c = crate::connaissances::Connaissances::lire(&arbre);
    Faux {
        contexte: Contexte::new(
            c,
            Default::default(),
            Default::default(),
            Default::default(),
        ),
        ..faux()
    }
}

fn refus(b: &Faux, q: &str) -> String {
    executer(
        b,
        &completer(q),
        Periode {
            earliest: None,
            latest: None,
        },
        10,
    )
    .unwrap_err()
    .to_string()
}

fn champs(b: &Faux, q: &str) -> Vec<String> {
    executer(b, &completer(q), Periode::lire("", ""), 100)
        .unwrap()
        .champs
}

const WEB: &str = r#"{"objects":[
 {"objectName":"Acces","parentName":"BaseEvent","constraints":[{"search":"index=web"}],
  "fields":[{"fieldName":"status"},{"fieldName":"u","required":true,"hidden":true}],
  "calculations":[
   {"calculationType":"Eval","expression":"status*2","outputFields":[{"fieldName":"double"}]},
   {"calculationType":"Rex","inputField":"_raw","expression":"=(?<chiffre>\\d)","outputFields":[{"fieldName":"chiffre"}]}]},
 {"objectName":"Erreurs","parentName":"Acces","constraints":[{"search":"status>=400"}],
  "fields":[{"fieldName":"linecount"}]},
 {"objectName":"Pannes","parentName":"Erreurs","constraints":[{"search":"status=500"}],"fields":[],
  "calculations":[{"calculationType":"Eval","expression":"double+1","outputFields":[{"fieldName":"plus"}]}]},
 {"objectName":"Totaux","parentName":"BaseSearch","baseSearch":"index=web | stats count by host",
  "fields":[{"fieldName":"host"},{"fieldName":"count"}]}]}"#;

fn avec_modele() -> Faux {
    sachant(&[], &[("Web", WEB)])
}

// Forms and messages observed on Splunk with equivalent models.
#[test]
fn datamodel_rend_les_evenements_d_un_objet() {
    let b = avec_modele();
    let base = ["_raw", "_time", "host", "source", "sourcetype"];
    let sans_base = |q: &str| -> Vec<String> {
        let mut c = champs(&b, q);
        c.retain(|c| !base.contains(&c.as_str()));
        c
    };
    assert_eq!(
        sans_base("| datamodel Web Acces search"),
        [
            "Acces.status",
            "Acces.double",
            "Acces.chiffre",
            "Acces.is_Erreurs",
            "Acces.is_not_Erreurs"
        ]
    );
    assert_eq!(
        sans_base("| datamodel Web Erreurs search"),
        [
            "Acces.status",
            "Acces.double",
            "Acces.chiffre",
            "Acces.Erreurs.linecount",
            "Acces.Erreurs.is_Pannes",
            "Acces.Erreurs.is_not_Pannes"
        ]
    );
    assert_eq!(
        sans_base("| from datamodel:\"Web.Pannes\""),
        ["status", "double", "chiffre", "linecount", "plus"]
    );
    assert!(
        sans_base("| datamodel Web Acces search strict_fields=false").contains(&"Acces.u".into())
    );
    assert_eq!(
        jouer(&b, "| datamodel Web Erreurs search | stats count"),
        ["2"]
    );
    assert_eq!(
        jouer(
            &b,
            "| datamodel Web Pannes flat | table status double plus chiffre"
        ),
        ["500|1000|1001|5"]
    );
    assert_eq!(
        champs(&b, "| datamodel Web Totaux search"),
        ["host", "Totaux.count"]
    );
    assert_eq!(jouer(&b, "| datamodel Web Totaux flat"), ["a|3"]);
    let j: serde_json::Value = serde_json::from_str(&jouer(&b, "| datamodel")[0]).unwrap();
    assert_eq!(j["modelName"], "Web");
    assert_eq!(j["objectSummary"]["Event-Based"], 3);
    assert_eq!(
        refus(&b, "| datamodel nope"),
        "Error in 'SearchOperator:datamodel': Error in 'DataModelEvaluator': Data model 'nope' was not found."
    );
    assert_eq!(
        refus(&b, "| datamodel Web nope search"),
        "Error in 'SearchOperator:datamodel': Failed to load object 'nope'"
    );
}

#[test]
fn une_fonction_de_stats_sans_champ_les_prend_tous() {
    let b = faux();
    let jouer = |suite: &str| {
        let q = format!("| makeresults | eval a=2, b=3 | {suite}");
        let r = executer(&b, &q, Periode::lire("", ""), 100)?;
        let l = r.lignes.iter().map(|l| r.objet(l).to_string());
        Ok::<_, anyhow::Error>(l.collect::<Vec<_>>().join(" "))
    };
    assert_eq!(
        jouer("stats values as * by b").unwrap(),
        r#"{"a":"2","b":"3"}"#
    );
    assert_eq!(
        jouer("stats sum() as t* by b").unwrap(),
        r#"{"b":"3","ta":"2"}"#
    );
    assert_eq!(jouer("stats dc").unwrap(), r#"{"dc(a)":"1","dc(b)":"1"}"#);
    for (suite, de, a) in [
        ("sum as t", "*", "t"),
        ("sum(a) as t*", "a", "t*"),
        ("count as c*", "", "c*"),
    ] {
        let e = jouer(&format!("stats {suite}")).unwrap_err().to_string();
        let attendu = format!("field specifier '{de}' and rename specifier '{a}' do not match.");
        assert!(e.contains(&attendu), "{e}");
    }
}

#[test]
fn tstats_lit_un_datamodel() {
    let b = avec_modele();
    for (q, attendu) in [
        ("| tstats count from datamodel=Web", vec!["3"]),
        (
            "| tstats count from datamodel=Web.Acces where Acces.status>400 by Acces.status",
            vec!["418|1", "500|1"],
        ),
        (
            "| tstats count from datamodel=Web by nodename",
            vec!["Acces|3", "Acces.Erreurs|2", "Acces.Erreurs.Pannes|1"],
        ),
        (
            "| tstats count from datamodel=Web where nodename=Acces.Erreurs",
            vec!["2"],
        ),
        (
            "| tstats count from datamodel=Web where nodename=Erreurs",
            vec!["0"],
        ),
        (
            "| tstats count from datamodel=Web by Acces.Erreurs.is_Pannes",
            vec!["0|2", "1|1"],
        ),
        (
            "| tstats sum(Acces.Erreurs.Pannes.plus) as p from datamodel=Web by Acces.is_Erreurs",
            vec!["0|401", "1|1838"],
        ),
        (
            "| tstats summariesonly=t count from datamodel=Web",
            vec!["0"],
        ),
        // Without the lineage, the field does not exist in the model.
        ("| tstats count from datamodel=Web by status", vec![]),
    ] {
        assert_eq!(jouer(&b, q), attendu, "{q}");
    }
    assert_eq!(
        refus(&b, "| tstats count from datamodel=nope"),
        "Error in 'DataModelEvaluator': Data model 'nope' was not found."
    );
    for o in ["nope", "Erreurs", "Totaux", "Acces.Erreurs"] {
        let e = refus(&b, &format!("| tstats count from datamodel=Web.{o}"));
        assert!(e.contains("Invalid or unaccelerable root object"), "{e}");
    }
}

fn avec_tags() -> Faux {
    sachant(
        &[
            (
                "tags.conf",
                "[host=a]\nprod = enabled\nfacade = enabled\n[status=500]\npanne = enabled\n[u=B]\ncasse = enabled\n[eventtype=grave]\nalerte = enabled\n[host=A*]\njoker = enabled\n",
            ),
            (
                "eventtypes.conf",
                "[grave]\nsearch = index=web status>=500\n[tous]\nsearch = index=web\n",
            ),
        ],
        &[],
    )
}

// Behaviour observed on Splunk with the same files.
#[test]
fn tags_et_eventtypes_sont_poses_sur_chaque_evenement() {
    let b = avec_tags();
    assert_eq!(
        jouer(&b, "index=web status=500 | table eventtype tag tag::host tag::status tag::eventtype tag::u"),
        ["grave tous|alerte facade panne prod|facade prod|panne|alerte|-"]
    );
    for (q, n) in [
        ("tag=prod", "3"),
        ("tag=PROD", "0"),
        ("tag=pro*", "3"),
        ("tag=panne", "1"),
        ("tag=alerte", "1"),
        ("NOT tag=panne", "2"),
        ("tag!=panne", "2"),
        ("tag::host=prod", "3"),
        ("tag::status=prod", "0"),
        ("eventtype=grave", "1"),
        ("eventtype=gr*", "1"),
        ("eventtype=inconnu", "0"),
    ] {
        assert_eq!(
            jouer(&b, &format!("index=web {q} | stats count")),
            [n],
            "{q}"
        );
        assert_eq!(
            jouer(&b, &format!("index=web | search {q} | stats count")),
            [n],
            "{q}"
        );
    }
    // Read in the indexes, a tag applies to its values, wildcard and case included;
    // further on, only the `tag` field counts.
    for (q, n, ensuite) in [
        ("tag=joker", "3", "0"),
        ("tag::host=jok*", "3", "0"),
        ("tag!=joker", "0", "3"),
        ("tag::status=joker", "0", "0"),
    ] {
        for (q, n) in [(q.to_string(), n), (format!("| search {q}"), ensuite)] {
            let q = format!("index=web {q} | stats count");
            assert_eq!(jouer(&b, &q), [n], "{q}");
        }
    }
    // A value calculated afterwards is not tagged.
    assert_eq!(
        jouer(&b, "index=web status=200 | eval status=500 | table tag"),
        ["facade prod"]
    );
}

#[test]
fn la_commande_tags_suit_splunk() {
    let b = avec_tags();
    let d = "| makeresults | eval host=\"a\", status=500 | fields - _time | tags";
    for (options, attendu) in [
        ("", "a|500|facade panne prod|facade prod|panne"),
        ("host", "a|500|facade prod|facade prod"),
        ("allowed_tags=\"prod,panne\"", "a|500|panne prod|prod|panne"),
        ("outputfield=t host", "a|500|facade prod"),
        (
            "inclname=t",
            "a|500|host::facade host::prod status::panne|facade prod|panne",
        ),
        ("inclvalue=t host", "a|500|a::facade a::prod|facade prod"),
        (
            "outputfield=t inclname=t inclvalue=t status",
            "a|500|status::500::panne",
        ),
    ] {
        assert_eq!(jouer(&b, &format!("{d} {options}")), [attendu], "{options}");
    }
}

#[test]
fn les_extractions_de_props_se_font_a_la_recherche() {
    let b = sachant(
        &[
            (
                "props.conf",
                "[st]\nEXTRACT-a = status=(?<classe>\\d)\nREPORT-b = lettre, paires\nFIELDALIAS-c = u AS qui absent AS u\nEVAL-gros = status*10\nEVAL-pire = gros+1\nEVAL-status = \"n\" . status\n[host::b]\nKV_MODE = none\n",
            ),
            (
                "transforms.conf",
                "[lettre]\nREGEX = u=(\\w)\nFORMAT = lettre::$1$1\n[paires]\nDELIMS = \" \", \"=\"\n",
            ),
        ],
        &[],
    );
    assert_eq!(
        jouer(
            &b,
            "index=web status=n200 | table classe lettre qui u gros pire status"
        ),
        ["2|aa|a|-|2000|-|n200"]
    );
}

#[test]
fn une_correspondance_automatique_complete_les_evenements() {
    let b = sachant(
        &[
            (
                "props.conf",
                "[st]\nLOOKUP-x = sens_du_code code AS status OUTPUT sens\n",
            ),
            ("transforms.conf", "[sens_du_code]\nfilename = codes.csv\n"),
        ],
        &[],
    );
    let csv = "code,sens\n200,ok\n500,panne\n";
    b.contexte
        .write_table(KvTable::from_csv("codes", csv).unwrap())
        .unwrap();
    assert_eq!(
        jouer(&b, "index=web | sort status | table status sens"),
        ["200|ok", "418|-", "500|panne"]
    );
    assert_eq!(jouer(&b, "index=web sens=panne | stats count"), ["1"]);
}

#[test]
fn les_commandes_etrangeres_a_splunk_sont_refusees() {
    assert_eq!(
        verifier(&faux(), "search index=a | crosstab x y")
            .unwrap_err()
            .to_string(),
        "Unknown search command 'crosstab'."
    );
}

/// Results observed on Splunk 10.
#[test]
fn les_paires_respectent_les_blocs() {
    for (brut, attendu) in [
        ("Audit:[t=0, a=1, b=2]", "a=1 b=2 t=0"),
        ("x a=(1) b=2) e=[5]", "a=(1) b=2) e=[5]"),
        ("[a=u]v, b=w]z c=3]", "a=u b=w]z c=3]"),
        ("[a=[u], b=w]", "a=[u] b=w"),
        ("k=[a=1, b=2] c=3]", "a=1 b=2 c=3] k=[a=1, b=2]"),
        ("k=[x y z=1", "k=[x z=1"),
        ("k=[x [y] w]u z=1", "k=[x [y] w] z=1"),
        ("k=u[x y] z=1", "k=u[x y] z=1"),
        ("f(k=x y) z=1) u=h(3 4)", "k=x u=h(3 4) z=1)"),
        ("(k=x] y=1) z={a:1,b:2}", "k=x] y=1 z={a:1,b:2}"),
    ] {
        let lu: Vec<String> = super::extraire(brut)
            .iter()
            .map(|(k, v)| format!("{k}={}", v.texte()))
            .collect();
        assert_eq!(lu.join(" "), attendu, "{brut}");
    }
}

const MACROS: &str = r#"
[simple]
definition = eval x="a"
[un(1)]
args = v
definition = eval x="$v$", y="$autre$"
[deux(2)]
args = a, b
definition = eval x="$a$-$b$"
[deux(1)]
args = a
definition = eval x="seul $a$"
[emboite(1)]
args = v
definition = `un($v$)` | eval z=1 ```note```
[boucle]
definition = `boucle`
[double]
definition = `double` `double`
[nombre(1)]
args = n
definition = eval x=$n$
validation = isnum($n$)
errormsg = il faut un nombre
[texte(1)]
args = n
definition = eval x="$n$"
validation = if($n$="ok",null(),"refus")
[calcul(1)]
args = n
definition = "eval x=\"" . upper("$n$") . "\""
iseval = 1
[nul]
definition = 1+2
iseval = 1
[vide]
definition =
[inactive]
definition = eval x=1
disabled = 1
[filtre]
definition = status=500
[tableau]
definition = search status=200 | stats count
"#;

/// Answers observed on Splunk 10.
#[test]
fn les_macros_se_developpent_comme_chez_splunk() {
    let b = sachant(&[("macros.conf", MACROS)], &[]);
    let x = |q: &str| {
        let r = executer(&b, q, Periode::lire("", ""), 10).unwrap();
        let v = |c: &str| r.lignes[0].get(c).map(Val::texte).unwrap_or_default();
        (v("x"), v("y"))
    };
    for (appel, attendu) in [
        ("simple", "a"),
        ("simple()", "a"),
        (" simple ", "a"),
        ("un(b)", "b"),
        ("un( b )", "b"),
        ("un(b c)", "b c"),
        ("un(\"b\" c)", "b c"),
        ("un(\"q=2\")", "q=2"),
        ("un(\"a ` b\")", "a ` b"),
        ("un(v=index=main)", "index=main"),
        ("un((a=5))", "a=5"),
        ("un($v$)", "$v$"),
        ("un(\"\")", ""),
        ("deux(b, c)", "b-c"),
        ("deux(\"b,c\", d)", "b,c-d"),
        ("deux(f(b,c),d)", "f(b,c)-d"),
        ("deux(b=2, a=1)", "1-2"),
        ("deux(b,)", "b-"),
        ("deux(b)", "seul b"),
        ("emboite(q)", "q"),
        ("nombre(12)", "12"),
        ("texte(ok)", "ok"),
        ("calcul(abc)", "ABC"),
    ] {
        let q = format!("| makeresults | `{appel}`");
        assert_eq!(x(&q).0, attendu, "{appel}");
    }
    assert_eq!(x("| makeresults | `un(b)`").1, "$autre$");
    let q = "| makeresults | eval x=\"`simple`\" ```et `absente` ici```";
    assert_eq!(x(q).0, "`simple`");
    let q = "| makeresults | eval x=\"a```b```c\" ```un \"guillemet```";
    assert_eq!(x(q).0, "a```b```c");
    // A subsearch, and the text of `map`, see the macros too.
    let q = "| makeresults | map search=\"| makeresults | `simple`\"";
    assert_eq!(x(q).0, "a");
    assert_eq!(champs(&b, "`filtre` | table u"), ["u"]);
    assert!(est_transformante(&b, "| `tableau`"));
    assert!(!est_transformante(&b, "search `filtre`"));

    for (appel, attendu) in [
        ("absente", "The search specifies a macro 'absente' that cannot be found. Reasons include"),
        ("un", "macro 'un' that cannot be found"),
        ("inactive", "macro 'inactive' that cannot be found"),
        ("un (b)", "The name 'un ' is invalid."),
        ("un(a>=5)", "The name 'a>' is invalid."),
        ("un(q=2)", "The macro expression 'un(q=2)' is invalid. The argument list does not match the definition."),
        ("deux(b, a=1)", "'deux(b, a=1)' is invalid. All arguments must be named or none can be named."),
        ("un(b", "The macro expression 'un(b' is invalid. Expected closing ')'."),
        ("", "You must provide a macro expression."),
        ("boucle", "Reached maximum recursion depth (100) while expanding macros."),
        ("double", "maximum recursion depth"),
        ("nombre(ab)", "Encountered the following error while validating macro 'nombre(ab)': il faut un nombre."),
        ("texte(ko)", "validating macro 'texte(ko)': refus."),
        ("nul", "The definition of macro 'nul' is expected to be an eval expression that returns a string."),
        ("vide", "Unable to find a definition for macro 'vide'."),
    ] {
        let q = format!("| makeresults | `{appel}`");
        let e = verifier(&b, &q).unwrap_err().to_string();
        assert!(e.starts_with("Error in 'SearchParser': ") && e.contains(attendu), "{appel} : {e}");
    }
    let e = verifier(&b, "| makeresults | `simple | table x").unwrap_err();
    assert!(e.to_string().contains("Missing a closing tick mark"), "{e}");
}

#[test]
fn les_commandes_du_serveur_ouvrent_la_recherche() {
    for (q, attendu) in [
        ("| makeresults | rest /services/server/info", "Error in 'rest' command: This command must be the first command of a search."),
        ("| makeresults | loadjob 1.2", "Error in 'loadjob' command: This command must be the first command of a search."),
        ("| makeresults | savedsearch a", "Error in 'SearchParser': The savedsearch command can only be used as the first command on a search"),
        ("| savedsearch a", "Error in 'savedsearch' command: Unable to find saved search named 'a'."),
        ("| savedsearch", "Error in 'savedsearch' command: Usage:  <name> [options]."),
    ] {
        assert_eq!(verifier(&faux(), q).unwrap_err().to_string(), attendu);
    }
    assert_eq!(
        refus(&faux(), "| loadjob 1234.5"),
        "Error in 'SearchOperator:loadjob': Cannot find job_id '1234.5'."
    );
}

/// 1000 events, in an order that is not that of time.
fn volume() -> Faux {
    let mut b = faux();
    b.events = (0..1000u64)
        .map(|i| i * 37 % 1000)
        .map(|i| Event {
            time: 1_000 * i as i64,
            host: format!("h{}", i % 3),
            raw: format!("n={i} u=u{} v={}.5", i % 7, i % 10),
            ..b.events[0].clone()
        })
        .collect();
    b
}

#[test]
fn les_calculs_ne_dependent_pas_du_nombre_de_pages() {
    let b = volume();
    // Same computation on rows all in memory: `reverse` puts them there.
    for q in [
        "stats count sum(n) avg(v) min(n) max(n) stdev(n) median(n) dc(u) values(u) mode(u) range(v) by host",
        "stats count",
        "stats dc(*)",
        "stats perc90(n) list(u) sparkline",
        "timechart count by u limit=3",
        "timechart span=2m avg(v) max(n) by host",
        "chart sum(n) over u by host",
        "chart count over n span=100",
        "chart avg(v) over n bins=5",
        "top limit=3 u by host",
        "rare v",
        "eval k=n%4 | where k!=2 | stats sum(n) by k",
        "rex \"u=u(?<k>\\d)\" | search k=3 | timechart count",
    ] {
        let (a, c) = (
            jouer(&b, &format!("index=web | {q}")),
            jouer(&b, &format!("index=web | reverse | reverse | {q}")),
        );
        assert_eq!(a, c, "{q}");
        assert!(!a.is_empty(), "{q}");
    }
}

#[test]
fn les_derniers_evenements_viennent_d_abord() {
    let b = volume();
    let n = |q: &str| {
        let r = executer(&b, q, Periode::lire("", ""), 50).unwrap();
        let l: Vec<String> = r.lignes.iter().map(|l| l["n"].texte()).collect();
        (l.join(" "), r.tronque)
    };
    let sans = |s: &str| (s.to_string(), false);
    assert_eq!(n("search index=web | head 3"), sans("999 998 997"));
    assert_eq!(n("search index=web n<5 | head 2"), sans("4 3"));
    assert_eq!(n("search index=web | tail 2"), sans("0 1"));
    assert_eq!(n("search index=web | dedup host"), sans("999 998 997"));
    assert_eq!(n("search index=web | sort 2 n"), sans("0 1"));
    assert_eq!(n("search index=web | stats count as n"), sans("1000"));
    // Nothing was used to read the whole index for its last events.
    b.demandes.lock().unwrap().clear();
    n("search index=web | head 3");
    assert_eq!(b.demandes.lock().unwrap().len(), 1);
    // A command that wants to see everything keeps the most recent, and says so.
    let (l, tronque) = n("search index=web | reverse");
    assert!(l.ends_with("998 999") && tronque);
    assert_eq!(l.split(' ').count(), 50);
}

#[test]
fn l_index_ne_verifie_que_les_valeurs_ecrites_dans_l_evenement() {
    let mots = |q: &str| {
        let r = recherche::analyser(q).unwrap().r;
        let access = Mots::Meta("sourcetype".into(), "access".into());
        r.mots(&|c| match c {
            "calcule" => None,
            "extrait" => Some(vec![access.clone()]),
            _ => Some(Vec::new()),
        })
    };
    let l = |m: &[&str]| m.iter().map(|m| m.to_string()).collect::<Vec<_>>();
    assert_eq!(
        mots("\"Acces Refuse\""),
        Mots::Texte(l(&["acces", "refuse"]))
    );
    assert_eq!(mots("u=A-b"), Mots::Valeur(l(&["a", "b"])));
    // A rule of one sourcetype only gets in the way of the search in that sourcetype.
    assert_eq!(
        mots("extrait=x"),
        Mots::Ou(vec![
            Mots::Valeur(l(&["x"])),
            Mots::Meta("sourcetype".into(), "access".into())
        ])
    );
    assert_eq!(
        mots("n=200.0"),
        Mots::Ou(vec![Mots::Valeur(l(&["200"])), Mots::Nombre("200".into())])
    );
    for q in [
        "u=a*",
        "err*",
        "NOT x",
        "u!=a",
        "n>3",
        "ip=10.0.0.0/8",
        "calcule=x",
    ] {
        assert_eq!(mots(q), Mots::Tout, "{q}");
    }
}

/// Rules of each kind, that chain.
fn savant() -> Faux {
    let b = sachant(
        &[
            (
                "props.conf",
                "[st]\nEXTRACT-a = status=(?<classe>\\d)\nEXTRACT-b = (?<tete>.) in source\nREPORT-c = paires\nFIELDALIAS-d = classe AS rang\nEVAL-gros = rang*10\nLOOKUP-e = codes code AS status OUTPUT sens\nLOOKUP-f = noms sens OUTPUT nom\n[source::s]\nLOOKUP-e = codes code AS status OUTPUT sens\n",
            ),
            (
                "transforms.conf",
                "[paires]\nREGEX = (\\w)=(\\w)\nFORMAT = p_$1::$2\n[codes]\nfilename = codes.csv\n[noms]\nfilename = noms.csv\n",
            ),
            (
                "eventtypes.conf",
                "[bon]\nsearch = sens=ok\n[cinq]\nsearch = gros=50\n",
            ),
            (
                "tags.conf",
                "[eventtype=cinq]\ngrave = enabled\n[u=a]\npremier = enabled\n",
            ),
        ],
        &[],
    );
    for (nom, csv) in [
        ("codes", "code,sens\n200,ok\n500,panne\n"),
        ("noms", "sens,nom\nok,Bien\npanne,Mal\n"),
    ] {
        let t = KvTable::from_csv(nom, csv).unwrap();
        b.contexte.write_table(t).unwrap();
    }
    b
}

#[test]
fn ne_calculer_que_les_champs_utiles_ne_change_rien() {
    let b = savant();
    assert_eq!(
        jouer(
            &b,
            "index=web | sort u | table u tete classe gros p_u sens nom eventtype tag"
        ),
        [
            "a|s|2|20|a|ok|Bien|bon|premier",
            "b|s|5|50|b|panne|Mal|cinq|grave",
            "c|s|4|40|c|-|-|-|-"
        ]
    );
    for suite in [
        "stats count by nom",
        "stats count by tag",
        "stats count by tag::u",
        "stats count by eventtype",
        "stats count by p_u",
        "stats values(tete) values(gros)",
        "stats count(eval(gros>30)) as n sum(rang)",
        "stats sum(*)",
        "chart count over classe by sens",
        "timechart span=1s count by nom",
        "top nom",
        "where gros>30 | stats count by u",
        "eval x=nom.\"-\".tete | dedup x | table x",
        "eval nom=u, y=nom.gros | stats count by nom y",
        "eval x=if(searchmatch(\"panne\"),1,0) | stats sum(x)",
        "rename nom as n | search n=B* | sort - n | table n",
        "convert num(gros) as g | stats sum(g)",
        "rex field=nom \"(?<i>.)\" | stats count by i",
        "regex nom=\"^M\" | stats count",
        "replace Mal with Rien in nom | stats count by nom",
        "fillnull value=rien nom | stats count by nom",
        "bin gros span=20 | stats count by gros",
        "lookup codes sens OUTPUT code | table code",
        "strcat u \"/\" nom z | sort z | table z",
        "eventstats sum(gros) as t | table t",
        "fields nom eventtype | head 2",
        "fields - nom | sort u | head 1",
        "sort - nom | head 1 | table nom",
    ] {
        // `highlight` does nothing, but asks for all the fields.
        assert_eq!(
            jouer(&b, &format!("index=web | {suite}")),
            jouer(&b, &format!("index=web | highlight x | {suite}")),
            "{suite}"
        );
    }
    // Like Splunk, the colour only comes with the eventtype.
    let couleur = |q: &str| champs(&b, q).contains(&"_eventtype_color".to_string());
    assert!(couleur("index=web | fields nom eventtype"));
    assert!(!couleur("index=web | fields nom"));
    assert_eq!(jouer(&b, "index=web tag=grave | stats count"), ["1"]);
    assert_eq!(jouer(&b, "index=web nom=Mal | stats count by u"), ["b|1"]);
}

#[test]
fn le_texte_n_est_lu_que_s_il_sert() {
    let sans_texte = |b: &Faux, q: &str| {
        b.demandes.lock().unwrap().clear();
        jouer(b, q);
        b.demandes.lock().unwrap().iter().all(|d| d.leger)
    };
    let b = savant();
    assert!(sans_texte(&b, "index=web | stats count by host"));
    assert!(sans_texte(
        &b,
        "index=web | eval h=upper(host) | stats count by h"
    ));
    assert!(!sans_texte(&b, "index=web | stats count by nom"));
    assert!(!sans_texte(&b, "index=web panne | stats count by host"));
    // A rule draws the host from the text.
    let props = |sourcetype: &str| {
        let regle = format!("[{sourcetype}]\nFIELDALIAS-h = u AS host\n");
        sachant(&[("props.conf", regle.as_str())], &[])
    };
    assert_eq!(
        jouer(&props("st"), "index=web | stats count by host"),
        ["a|1", "b|1", "c|1"]
    );
    assert!(sans_texte(
        &props("autre"),
        "index=web | stats count by host"
    ));
}

#[test]
fn une_condition_se_simplifie_selon_l_origine() {
    let l = |st: &str, u: &str| {
        Ligne::from([
            ("sourcetype".to_string(), Val::txt(st)),
            ("u".into(), Val::txt(u)),
            ("_raw".into(), Val::txt(u)),
        ])
    };
    for q in [
        "sourcetype=a",
        "sourcetype=a u=1",
        "sourcetype=a OR u=1",
        "NOT sourcetype=a",
        "NOT (sourcetype=a u=1)",
        "NOT (sourcetype=a OR u=1)",
        "sourcetype!=a (u=1 OR sourcetype=b*)",
        "source=x OR NOT source=x",
        "tag=x OR 1",
        "*",
    ] {
        let r = recherche::analyser(q).unwrap().r;
        for (st, u) in [("a", "1"), ("a", "2"), ("b", "1"), ("b", "2")] {
            let connus = ["sourcetype", "source"];
            let reste = r.sachant(&l(st, "autre"), &connus);
            assert_eq!(
                reste.is_some_and(|r| r.accepte(&l(st, u))),
                r.accepte(&l(st, u)),
                "{q} : {st} {u}"
            );
        }
    }
}

#[test]
fn un_agregat_ne_prend_pas_le_nom_d_un_groupe() {
    let q = "| makeresults | eval lat=1, lon=2, g=\"a\" |";
    for c in ["geostats maxzoomlevel=0", "stats"] {
        let e = refus(&faux(), &format!("{q} {c} count max(x) as g by g"));
        assert!(e.contains("same name as a group-by field"), "{e}");
    }
}

#[test]
fn geom_dessine_les_pays_nommes() {
    let b = faux();
    let pays = |nom: &str, suite: &str| {
        jouer(
            &b,
            &format!("| makeresults | eval Country=\"{nom}\" | table Country | geom geo_countries featureIdField=Country{suite}"),
        )
    };
    let debut = " | eval g=substr(geom,1,22) | table Country featureCollection _featureIdField g";
    assert_eq!(
        pays("Republic of Korea", debut),
        ["Republic of Korea|geo_countries|Country|{\"type\":\"MultiPolygon\""]
    );
    // An unknown name keeps its row, without outline.
    assert_eq!(
        pays("Nowhere", " | where isnull(geom) | table Country"),
        ["Nowhere"]
    );
    let toutes = pays(
        "France",
        " allfeatures=true | stats count dc(geom) as contours",
    );
    assert_eq!(toutes, ["241|241"]);
}

#[test]
fn iplocation_situe_les_adresses() {
    let geoip = Geoip::new(base_d_essai("urbex-iplocation"));
    let b = Faux {
        contexte: Contexte::new(
            Default::default(),
            Default::default(),
            Default::default(),
            geoip,
        ),
        ..faux()
    };
    let depuis = |ip: &str, suite: &str| {
        jouer(
            &b,
            &format!("| makeresults | eval ip={ip} | table ip | iplocation {suite}"),
        )
    };
    let ip = "\"203.0.113.7\"";
    assert_eq!(
        depuis(ip, "ip"),
        ["203.0.113.7|Testville|Testland|North|48.50000|-2.25000"]
    );
    assert_eq!(
        depuis(ip, "allfields=t lang=FR prefix=x_ ip | table x_*"),
        ["Testville|Europe|Pays d'essai|807|Nord|Europe/Paris|48.50000|-2.25000"]
    );
    assert_eq!(
        depuis(
            ip,
            "ip lang=code allfields=t | table City Continent Country Region"
        ),
        ["Testville|EU|XX|R1"]
    );
    assert_eq!(depuis(ip, "lang=xx ip | table Country"), ["Testland"]);
    assert_eq!(
        depuis("\"::ffff:203.0.113.7\"", "ip | table City"),
        Vec::<String>::new()
    );
    // Private, invalid or multivalue address: the columns remain empty.
    for ip in [
        "\"10.0.0.1\"",
        "\"x\"",
        "split(\"203.0.113.7,203.0.113.8\",\",\")",
    ] {
        assert!(depuis(ip, "ip")[0].ends_with("|-|-|-|-|-"), "{ip}");
    }
    // An unknown option is taken for the field, absent from the rows.
    assert_eq!(depuis(ip, "userdb=t ip"), ["203.0.113.7"]);
    assert_eq!(
        jouer(
            &b,
            "| makeresults | eval ip=\"10.0.0.1\", City=\"a\" | iplocation ip | table City"
        ),
        ["a"]
    );
    assert!(refus(&b, "| makeresults | iplocation").contains("IP Address field"));
    assert!(refus(&b, "| makeresults | iplocation allfields=x ip").contains("boolean"));
    assert!(refus(&faux(), "| makeresults | iplocation ip").contains("db_path"));
}

#[test]
fn predict_prolonge_la_serie_et_refuse_ce_qu_il_ne_sait_pas_faire() {
    let f = faux();
    let base =
        "| makeresults count=5 | streamstats count as n | eval _time=n*60, x=if(n=3,null(),n) \
                | table _time x | predict x as p future_timespan=2 algorithm=";
    let jouer = |q: String| executer(&f, &q, Periode::lire("", ""), 100);
    let r = jouer(format!("{base}LLT")).unwrap();
    let col = |c: &str| -> Vec<String> {
        r.lignes
            .iter()
            .map(|l| l.get(c).map(Val::texte).unwrap_or_default())
            .collect()
    };
    // A straight line extends without uncertainty.
    assert_eq!(col("p"), ["1.0", "2.0", "3.0", "4.0", "5.0", "6.0", "7.0"]);
    assert_eq!(col("upper95(p)"), col("p"));
    assert_eq!(col("_time")[5..], ["360", "420"]);
    for a in ["LLB", "BiLL"] {
        let e = jouer(format!("{base}{a}")).unwrap_err().to_string();
        assert!(e.contains("is not supported by urbex"), "{e}");
    }
}

const PIVOT: &str = r#"{"objects":[
 {"objectName":"Acces","parentName":"BaseEvent","constraints":[{"search":"index=web"}],
  "fields":[{"fieldName":"status","type":"number","displayName":"code"},{"fieldName":"u"},
   {"fieldName":"host","type":"string","hidden":true}],
  "calculations":[{"calculationType":"Eval","expression":"if(status>=500,\"true\",\"false\")",
   "outputFields":[{"fieldName":"grave","type":"boolean"}]}]},
 {"objectName":"Erreurs","parentName":"Acces","constraints":[{"search":"status>=400"}],"fields":[]}]}"#;

// Translations and refusals observed on Splunk with `internal_audit_logs`.
#[test]
fn pivot_se_traduit_en_stats_et_en_chart() {
    let b = sachant(&[], &[("Web", PIVOT)]);
    let tableau = |suite: &str| {
        let r = executer(
            &b,
            &format!("| pivot Web Acces {suite}"),
            Periode::lire("", ""),
            100,
        );
        let r = r.unwrap_or_else(|e| panic!("{suite} : {e}"));
        let mut cols = r.champs.clone();
        cols.retain(|c| c != "_span");
        let ligne = |l: &Ligne| {
            let v = cols.iter().map(|c| l.get(c).map(Val::texte));
            v.map(Option::unwrap_or_default)
                .collect::<Vec<_>>()
                .join("|")
        };
        let mut out = vec![cols.join("|")];
        out.extend(r.lignes.iter().map(ligne));
        out
    };
    for (suite, attendu) in [
        ("count(Acces)", vec!["count(Acces)", "3"]),
        (
            "count(Acces) AS n, sum(status) AS s count(is_Erreurs) AS e",
            vec!["n|s|e", "3|1118|2"],
        ),
        // Without a cell, the objects are counted; the title is `displayName`.
        (
            "SPLITROW status",
            vec!["code|count(Acces)", "200|1", "418|1", "500|1"],
        ),
        (
            "count(Acces) AS n splitrow u as qui rowsummary true sort 2 u",
            vec!["qui|n", "a|1", "b|1", "ALL|3"],
        ),
        (
            "count(Acces) AS n SPLITROW status AS s RANGE size=200 start=0",
            vec!["s|n", "200-400|1", "400-600|2"],
        ),
        (
            "count(Acces) AS n SPLITROW grave AS g TRUELABEL oui FALSELABEL non",
            vec!["g|n", "non|2", "oui|1"],
        ),
        (
            "count(Acces) AS n SPLITROW u SPLITCOL grave ROWSUMMARY 1 COLSUMMARY 1",
            vec![
                "u|false|true|ALL",
                "a|1|0|1",
                "b|0|1|1",
                "c|1|0|1",
                "ALL|2|1|3",
            ],
        ),
        (
            "count(Acces) AS n SPLITROW u SPLITROW status SPLITCOL grave",
            vec!["u|code|false|true", "a|200|1|0", "b|500|0|1", "c|418|1|0"],
        ),
        (
            "count(Acces) AS n SPLITCOL u NUMCOLS 1",
            vec!["a|OTHER", "1|2"],
        ),
        (
            "count(Acces) AS n SPLITROW _time PERIOD minute",
            vec!["_time|n", "0|3"],
        ),
        ("count(Acces) AS n FILTER u in (a, \"b\")", vec!["n", "2"]),
        ("count(Acces) AS n FILTER status >= 418", vec!["n", "2"]),
        ("count(Acces) AS n FILTER grave = 1", vec!["n", "1"]),
        // A hidden field filters, but is not counted.
        (
            "count(Acces) AS n count(host) AS h FILTER host is a",
            vec!["n|h", "3|3"],
        ),
        (
            "count(Acces) AS n SPLITROW u LIMIT u BY TOP 1 max(status)",
            vec!["u|n", "b|1"],
        ),
        // `LIMIT` acts before the calculations of the model.
        (
            "count(Acces) AS n LIMIT grave BY TOP 1 count(Acces)",
            vec!["n", "0"],
        ),
    ] {
        assert_eq!(tableau(suite), attendu, "{suite}");
    }
    // The mark of the child does not exist in the child itself.
    assert_eq!(jouer(&b, "| pivot Web Erreurs count(is_Erreurs)"), [""; 0]);
    let mal = "Could not parse pivot search. Search appears to be malformed.";
    for (q, attendu) in [
        ("Web", mal),
        ("Web Acces count(Acces) SPLITROW", mal),
        ("Web Acces count(Acces) SPLITCOL u AS x", mal),
        ("Web Acces count(Acces) NUMCOLS x", mal),
        ("Web Acces count(Acces) FILTER u in ()", mal),
        (
            "nope Acces count(Acces)",
            "Error in 'DataModelEvaluator': Data model 'nope' was not found.",
        ),
        (
            "Web nope count(nope)",
            "Error in 'PivotEvaluator': Cannot use Pivot because no dataset is loaded.",
        ),
        (
            "Web Acces",
            "Error in 'PivotReport': Must have non-empty cells or non-empty rows.",
        ),
        (
            "Web Acces foo(u)",
            "Error in 'PivotCell': Invalid stats function 'foo' in cell.",
        ),
        (
            "Web Acces sum(u)",
            "Error in 'PivotCell': Cannot use 'sum' on field type 'string'.",
        ),
        (
            "Web Acces count(nope)",
            "Error in 'PivotCell': The dataset 'Acces' has no field 'nope'.",
        ),
        (
            "Web Acces SPLITROW is_Erreurs",
            "Error in 'PivotRowCol': Cannot split using field of type 'childCount'.",
        ),
        (
            "Web Acces count(Acces) FILTER status contains 1",
            "Error in 'PivotUtil': Cannot filter using 'contains' on field type 'number'.",
        ),
    ] {
        assert_eq!(
            refus(&b, &format!("| pivot {q}")),
            format!("Error in 'PivotProcessor': {attendu}"),
            "{q}"
        );
    }
    assert_eq!(
        refus(&b, "| makeresults | pivot Web Acces count(Acces)"),
        "Error in 'SearchParser': The pivot command can only be used as the first command on a search"
    );
}

/// Three readings from two machines, one minute between each.
fn mesures() -> Faux {
    let mut b = faux();
    b.events.clear();
    for (i, hote) in ["a", "b", "a", "b", "a", "b"].into_iter().enumerate() {
        let i = i as i64;
        let champs = [
            (
                "metric_name:cpu.idle",
                crate::event::FieldValue::Str((10 * i).to_string()),
            ),
            (
                "metric_name:cpu.user",
                crate::event::FieldValue::Str(i.to_string()),
            ),
            ("Zone", crate::event::FieldValue::Str("Nord".into())),
        ];
        b.events.push(Event {
            time: 1_200_000 + (i / 2) * 60_000 + i * 1000,
            index: "m".into(),
            host: hote.into(),
            source: "s".into(),
            sourcetype: "st".into(),
            raw: "metric".into(),
            fields: champs.map(|(c, v)| (c.to_string(), v)).into(),
        });
    }
    b
}

#[test]
fn mstats_calcule_sur_les_mesures() {
    let b = mesures();
    for (q, attendu) in [
        ("avg(cpu.idle) max(cpu.user) as m where index=m", &["25|5.000000"][..]),
        ("sum(_value) as s count(_value) as n where index=m metric_name=cpu.* by metric_name, host",
            &["cpu.idle|a|60.000000|3", "cpu.idle|b|90.000000|3", "cpu.user|a|6.000000|3", "cpu.user|b|9.000000|3"]),
        // `rate` uses the exact time, not the start of the slice.
        ("rate(cpu.idle) as r latest(cpu.idle) as l where index=m by host span=5m | eval r=round(r,4) | table _time host r l",
            &["1200|a|0.3226|40", "1200|b|0.3226|50"]),
        ("sum(cpu.*) as * where index=m span=1m | table _time idle user",
            &["1200|10.000000|1.000000", "1260|50.000000|5.000000", "1320|90.000000|9.000000"]),
        // Case counts, and `!=` keeps the measurements without the field.
        ("count(cpu.idle) as n where index=m Zone=nord", &["0"]),
        ("count(cpu.idle) as n where index=m Zone=No*", &["6"]),
        ("count(cpu.idle) as n where index=m Zone!=nord absent!=x", &["6"]),
        ("count(cpu.idle) as n where index=m absent!=1", &["0"]),
        ("avg(absent) where index=m", &[]),
        ("prestats=t avg(cpu.idle) where index=m by host | stats avg(cpu.idle) by host", &["a|20", "b|30"]),
        ("prestats=t avg(cpu.idle) where index=m | mstats prestats=t append=t max(cpu.user) where index=m | stats avg(cpu.idle) max(cpu.user)", &["25|5"]),
        ("chart=t avg(cpu.*) where index=m by host", &["a|20|2", "b|30|3"]),
        ("chart=t span=1m max(_value) where index=m metric_name=cpu.* by metric_name | fields - _span",
            &["1200|10.000000|1.000000", "1260|30.000000|3.000000", "1320|50.000000|5.000000"]),
    ] {
        assert_eq!(jouer(&b, &format!("| mstats {q}")), attendu, "{q}");
    }
    for (q, attendu) in [
        (
            "values(metric_name) as m where index=m",
            "cpu.idle cpu.user",
        ),
        ("values(_dims) as d where index=m", "Zone"),
        ("values(Zone) where index=m by host | head 1", "a|Nord"),
    ] {
        assert_eq!(jouer(&b, &format!("| mcatalog {q}")), [attendu], "{q}");
    }
}

#[test]
fn mstats_refuse_comme_splunk() {
    let b = mesures();
    for (q, attendu) in [
        ("| mstats avg(_value) where index=m", "You must include at least one metric_name filter."),
        ("| mstats avg(cpu.idle) where index=m metric_name=x", "Cannot filter on 'metric_name' in normalized syntax."),
        ("| mstats dc(cpu.idle) where index=m", "Unsupported aggregation type: dc. Please see the Search Reference for supported mstats aggregations."),
        ("| mstats avg(cpu.idle) where index=m mot", "Metrics indexes do not support term-based search: term=mot"),
        ("| mstats avg(cpu.idle) where index=m Zone>a", "WHERE clause is not an exact query"),
        ("| mstats append=t avg(cpu.idle) where index=m", "The append argument is only valid for prestats mode."),
        ("| mstats chart=t avg(cpu.idle) where index=m", "Chart mode without a span requires one or two groupby fields."),
        ("| mstats rate_avg(cpu.idle) where index=m", "The rate_avg function is not supported by urbex."),
        ("| makeresults | mstats avg(cpu.idle) where index=m", "This command must be the first command of a search."),
        ("| mcatalog dc(host) where index=m", "The mcatalog command only supports aggregation on values"),
    ] {
        let e = refus(&b, q);
        assert!(e.ends_with(attendu), "{q} : {e}");
    }
}

#[test]
fn les_commandes_d_analyse_rendent_les_valeurs_de_splunk() {
    let xml = "| makeresults | eval x=\"<a><b n='1'>un</b><b n='2'>deux</b></a>\" | xpath outfield=y field=x";
    let bornes = "| makeresults count=20 | streamstats count as n | eval v=if(n<18,n,n*100.5)";
    let rares = "| makeresults count=200 | streamstats count as n | eval a=if(n>198,\"r\".n,\"k\".(n%3)) | anomalydetection a";
    for (q, attendu) in [
        (format!("{xml} \"//b[@n='2']\" | table y"), vec!["deux"]),
        (
            "| makeresults count=4 | streamstats count as n | eval m=case(n=1,\"a b c d\",n=2,\"a b c e\",n=3,\"x y z\",n=4,\"a b c d\") | cluster field=m t=0.5 showcount=t | table m cluster_count cluster_label".into(),
            vec!["a b c d|3|1", "x y z|1|2"],
        ),
        (
            "| makeresults count=6 | streamstats count as n | eval x=if(n<4,n,n+100) | kmeans k=2 reps=20 x | stats count by centroid_x".into(),
            vec!["105.000000|3", "2.000000|3"],
        ),
        (format!("{bornes} | outlier v param=1.1 | eval r=round(v,2) | table v r | tail 1"), vec!["27|27.30"]),
        (format!("{bornes} | anomalydetection v method=iqr | table v | tail 1"), vec!["42"]),
        (
            format!("{rares} | table a log_event_prob probable_cause"),
            vec!["r199|-5.2055|a", "r200|-5.2055|a"],
        ),
        (
            format!("{rares} method=zscore pthresh=0.1 | table a \"Anomaly_Score_Cat(a)\""),
            vec!["r199|0.015152", "r200|0.015152"],
        ),
    ] {
        assert_eq!(jouer(&faux(), &q), attendu, "{q}");
    }
}

#[test]
fn access_combined_donne_les_champs_de_splunk() {
    let conf = include_str!("../../../../etc/system/default/props.conf");
    let mut b = sachant(
        &[("props.conf", &conf.replace("[access_combined]", "[st]"))],
        &[],
    );
    let champs = "uri uri_domain uri_path uri_query root file version referer referer_domain useragent cookie other";
    // Splunk's answers, an absent field being noted "-".
    for (suite, attendu) in [
        (
            r#""GET /a/b/c.html?x=1&y=2 HTTP/1.1" 200 12 "https://ex.com:8080/p" "UA" "ck=1; b=2" reste ici"#,
            "/a/b/c.html?x=1&y=2|-|/a/b/c.html|x=1&y=2|a|c.html|HTTP/1.1|https://ex.com:8080/p|https://ex.com:8080|UA|ck=1; b=2|reste ici",
        ),
        (
            r#""GET http://h.ex.com/a/ HTTP/1.1" 200 12"#,
            "http://h.ex.com/a/|http://h.ex.com|/a/|-|a|-|HTTP/1.1|-|-|-|-|-",
        ),
        (
            r#""GET /a?u="z" HTTP/1.1" 200 12 "x" "UA" 0.12"#,
            "/a?u=\"z\"|-|/a|u=\"z\"|-|a|HTTP/1.1|x|-|UA|-|0.12",
        ),
        (r#""" 400 0 "" "UA""#, "-|-|-|-|-|-|-|-|-|UA|-|-"),
        (r#""GET /a" 200 12"#, "/a|-|/a|-|-|a|-|-|-|-|-|-"),
    ] {
        b.events.truncate(1);
        b.events[0].raw = format!("1.2.3.4 - bob [d] {suite}");
        let q = format!("index=web clientip=1.2.3.4 user=bob req_time=d | table {champs}");
        assert_eq!(jouer(&b, &q), [attendu], "{suite}");
    }
}

#[test]
fn les_evenements_windows_donnent_les_champs_de_splunk() {
    let jouer = |sorte: &str, brut: &str, champs: &str| {
        let props = include_str!("../../../../etc/system/default/props.conf");
        let transforms = include_str!("../../../../etc/system/default/transforms.conf");
        let mut b = sachant(
            &[
                ("props.conf", &props.replace(&format!("[{sorte}]"), "[st]")),
                ("transforms.conf", transforms),
            ],
            &[],
        );
        b.events.truncate(1);
        b.events[0].raw = brut.into();
        let q = format!("index=web | table {champs}");
        super::tests::jouer(&b, &q)
            .first()
            .cloned()
            .unwrap_or_default()
    };
    // The values observed on Splunk for the same text.
    let classique = "08/25/2020 01:54:44 PM\nLogName=Security\nEventCode=4624\nEventType=0\n\
        ComputerName=pc.example\nSourceName=Microsoft Windows security auditing.\nType=Information\n\
        RecordNumber=12\nKeywords=Audit Success\nTaskCategory=Logon\nOpCode=Info\n\
        Message=An account was successfully logged on.\n\nSubject:\n\tSecurity ID:\t\tS-1-5-18\n\
        \tAccount Name:\t\tPC$\n\tLogon ID:\t\t0x3E7\n\nLogon Information:\n\tLogon Type:\t\t5\n\
        \tRestricted Admin Mode:\t-\n\nNew Logon:\n\tSecurity ID:\t\tS-1-5-21-1\n\
        \tAccount Name:\t\tana\n\tAccount Domain:\t EX=AMPLE\n\
        \tPath (x86):\t\tC:\\Program Files\\a b.exe\n\tEmpty Field:\t\t\n\
        \tUrl: http://a:80/x?y=1\n\nDate: 12:30:00 ok\n\
        This event is generated: when a session is created.";
    for (champ, attendu) in [
        ("Account_Domain", "EX=AMPLE"),
        ("Account_Name", "PC$ ana"),
        ("ComputerName", "pc.example"),
        ("Date", "12:30:00 ok"),
        ("EventCode", "4624"),
        ("Keywords", "Audit Success"),
        ("Logon_ID", "0x3E7"),
        ("Logon_Type", "5"),
        ("Path__x86_", "C:\\Program Files\\a b.exe"),
        ("Empty_Field", ""),
        ("Restricted_Admin_Mode", "-"),
        ("Security_ID", "S-1-5-18 S-1-5-21-1"),
        ("SourceName", "Microsoft Windows security auditing."),
        ("This_event_is_generated", "when a session is created."),
        ("Url", "http://a:80/x?y=1"),
        ("y", ""),
        ("Subject", ""),
    ] {
        let q = format!("{champ} | eval {champ}=mvjoin({champ},\" \")");
        assert_eq!(jouer("WinEventLog", classique, &q), attendu, "{champ}");
    }
    let bords = "d\nLogName=x\nMessage=a: 1\n b-c d:  2 \nx y z:6\nT: a: b\n1a:\t2\nK:\t\t\nN:\t5";
    assert_eq!(
        jouer("WinEventLog", bords, "a b_c_d x_y_z T K N"),
        "2|2|-|a: b|-|5"
    );
    // An accented name is not cleaned, as on Splunk.
    let francais =
        "d\nLogName=x\nMessage=a\n\tID de s\u{e9}curit\u{e9} :\t1\n\tNom du compte :\tana";
    assert_eq!(
        jouer(
            "WinEventLog",
            francais,
            "\"ID de s\u{e9}curit\u{e9}\" Nom_du_compte"
        ),
        "1|ana"
    );
    let xml = "<Event xmlns='http://x'><System><Provider Name='P-1' Guid='{5}'/><EventID Qualifiers='0'>4624</EventID>\
        <Level>0</Level><Channel>Security</Channel><Computer>pc</Computer><Security UserID='S-1-5-18'/></System>\
        <EventData><Data Name='LogonType'>5</Data><Data Name='Vide'/><Data Name='IpAddress'>::1</Data></EventData></Event>";
    assert_eq!(
        jouer(
            "XmlWinEventLog",
            xml,
            "EventCode EventID Channel Computer Name UserID LogonType IpAddress Vide"
        ),
        "4624|4624|Security|pc|P-1|S-1-5-18|5|::1|-"
    );
}

#[test]
fn une_recherche_jusqu_a_maintenant_voit_ce_qui_vient_d_arriver() {
    let recu = crate::time::now_millis();
    let fin = Periode::lire("0", "now").latest.unwrap();
    assert!(fin * 1000.0 > recu as f64, "{fin} exclut {recu}");
}

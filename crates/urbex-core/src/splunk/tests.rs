//! Ce que le corpus `compat/` ne couvre pas : tables de correspondance, data
//! models, ecriture, bornes.

use super::*;
use crate::context::SplContext;
use crate::kvstore::KvTable;
use std::sync::{Arc, Mutex};

struct Faux {
    contexte: Arc<SplContext>,
    events: Vec<Event>,
    ecrits: Mutex<Vec<Event>>,
    demandes: Mutex<Vec<SearchRequest>>,
}

impl Backend for Faux {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        self.demandes.lock().unwrap().push(req.clone());
        Ok(self.events.iter().take(req.limit).cloned().collect())
    }
    fn context(&self) -> Option<Arc<SplContext>> {
        Some(self.contexte.clone())
    }
    fn collect(&self, _: &str, events: &[Event]) -> Result<()> {
        self.ecrits.lock().unwrap().extend_from_slice(events);
        Ok(())
    }
}

fn faux() -> Faux {
    let contexte = SplContext::empty();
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
        q,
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
        "index=web | lookup rien x",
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
    assert_eq!(ligne(&e)["n"].texte(), "3");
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
    assert_eq!(d.terms, [(0, "panne".to_string())]);
    assert_eq!(
        d.metadata_any,
        [("host".to_string(), vec!["A*".to_string()])]
    );
    // La borne haute est exclue.
    assert_eq!((d.earliest, d.latest), (Some(10_000), Some(19_999)));
}

#[test]
fn un_resultat_tronque_est_signale() {
    let b = faux();
    let p = Periode {
        earliest: None,
        latest: None,
    };
    assert!(executer(&b, "index=web", p, 2).unwrap().tronque);
    let r = executer(&b, "index=web | stats count", p, 100).unwrap();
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
        assert!(verifier(q).is_err(), "{q}");
    }
    verifier("index=a \"un | deux\" | where x=[search index=b | return 1 x]").unwrap();
}

fn avec_modele() -> Faux {
    let conf = "[Web]\nsearch = search index=web\ndescription = Acces\n\n[Web.fields]\ncode = status\ncode.type = number\nqui = u\nrare = z\n";
    let modeles = crate::datamodel::DataModelRegistry::from_conf(&crate::config::parse_conf(conf));
    Faux {
        contexte: SplContext::new(modeles, Default::default(), Default::default()),
        ..faux()
    }
}

fn refus(b: &Faux, q: &str) -> String {
    executer(
        b,
        q,
        Periode {
            earliest: None,
            latest: None,
        },
        10,
    )
    .unwrap_err()
    .to_string()
}

// Formes et messages releves sur Splunk avec le modele `internal_audit_logs`.
#[test]
fn datamodel_rend_les_evenements_du_modele() {
    let b = avec_modele();
    let r = executer(
        &b,
        "| datamodel Web Web search",
        Periode {
            earliest: None,
            latest: None,
        },
        10,
    )
    .unwrap();
    assert_eq!(
        r.champs,
        [
            "Web.code",
            "Web.qui",
            "_raw",
            "_time",
            "host",
            "source",
            "sourcetype"
        ]
    );
    assert_eq!(r.lignes.len(), 3);
    assert_eq!(
        jouer(&b, "| datamodel Web Web search | stats count by Web.qui"),
        ["a|1", "b|1", "c|1"]
    );
    assert_eq!(
        jouer(
            &b,
            "| datamodel Web Web flat | where code>400 | stats count"
        ),
        ["2"]
    );
    let r = executer(
        &b,
        "| datamodel",
        Periode {
            earliest: None,
            latest: None,
        },
        10,
    )
    .unwrap();
    let j: serde_json::Value = serde_json::from_str(&r.lignes[0]["_raw"].texte()).unwrap();
    assert_eq!(j["modelName"], "Web");
    assert_eq!(j["objects"][0]["fields"][0]["type"], "number");
    assert_eq!(j["objects"][0]["constraints"][0]["search"], "index=web");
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
fn tstats_lit_un_datamodel() {
    let b = avec_modele();
    assert_eq!(jouer(&b, "| tstats count from datamodel=Web"), ["3"]);
    assert_eq!(
        jouer(
            &b,
            "| tstats count from datamodel=Web.Web where Web.code>400 by Web.qui"
        ),
        ["b|1", "c|1"]
    );
    assert_eq!(
        jouer(
            &b,
            "| tstats dc(Web.qui) as n from datamodel=Web where index=web nodename=Web by index"
        ),
        ["web|3"]
    );
    // Sans le prefixe, le champ n'existe pas dans le modele.
    assert!(jouer(&b, "| tstats count from datamodel=Web by qui").is_empty());
    assert!(refus(&b, "| tstats count from datamodel=nope")
        .ends_with("Data model 'nope' was not found."));
    assert!(refus(&b, "| tstats count from datamodel=Web.nope")
        .contains("Invalid or unaccelerable root object"));
}

#[test]
fn les_commandes_etrangeres_a_splunk_sont_refusees() {
    assert_eq!(
        verifier("index=a | crosstab x y").unwrap_err().to_string(),
        "Unknown search command 'crosstab'."
    );
}

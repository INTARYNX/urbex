//! Compare le moteur `splunk` aux reponses d'un vrai Splunk.
//!
//! `compat/reference.json` contient les reponses enregistrees par
//! `compat/enregistrer.mjs` pour chaque recherche de `compat/corpus.txt`.
//! `compat/ecarts.txt` liste les recherches dont l'ecart est connu : le test
//! echoue si une autre recherche differe, ou si un ecart liste a disparu.
//!
//! `reference.json` n'est pas dans le depot : sans lui, le test ne compare
//! rien et passe. `enregistrer.mjs` le produit a partir d'un Splunk.
//!
//! Pour voir le detail : `COMPAT_RAPPORT=rapport.txt cargo test ...`.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::PathBuf;
use urbex_core::event::Event;
use urbex_core::index::IndexStore;
use urbex_core::langage::{completer, executer, verifier, Periode, Resultat};

/// Champs internes de Splunk, sans equivalent.
const INTERNES: &[&str] = &[
    "_bkt",
    "_cd",
    "_indextime",
    "_kv",
    "_serial",
    "_si",
    "_sourcetype",
    "_subsecond",
    "_tc",
    "_mkv_child",
    "_timediff",
    "_spandays",
    "_eventtype_color",
    "linecount",
    "punct",
    "splunk_server",
    "splunk_server_group",
];

fn dossier() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compat")
}

fn evenements() -> Vec<Event> {
    let texte = std::fs::read_to_string(dossier().join("donnees.jsonl")).unwrap();
    texte
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            let champ = |k: &str| v[k].as_str().unwrap().to_string();
            let raw = match &v["event"] {
                Value::String(s) => s.clone(),
                // Le texte d'origine garde l'ordre des cles.
                _ => l[l.find("\"event\":").unwrap() + 8..l.len() - 1].to_string(),
            };
            Event {
                time: (v["time"].as_f64().unwrap() * 1000.0).round() as i64,
                index: champ("index"),
                host: champ("host"),
                source: champ("source"),
                sourcetype: champ("sourcetype"),
                raw,
                fields: BTreeMap::new(),
            }
        })
        .collect()
}

fn egaux(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    // Les moyennes different au dernier chiffre selon l'ordre des sommes.
    let chiffres = |s: &str| s.chars().filter(char::is_ascii_digit).count();
    match (a.parse::<f64>(), b.parse::<f64>()) {
        (Ok(x), Ok(y)) if chiffres(a).max(chiffres(b)) >= 12 => {
            (x - y).abs() <= 1e-9 * x.abs().max(y.abs())
        }
        _ => false,
    }
}

fn valeurs(v: &Value) -> Vec<String> {
    match v {
        Value::Null => Vec::new(),
        Value::Array(l) => l
            .iter()
            .map(|x| x.as_str().unwrap_or_default().to_string())
            .collect(),
        v => vec![v.as_str().map_or_else(|| v.to_string(), String::from)],
    }
}

/// Premiere difference entre les deux reponses.
fn difference(q: &str, attendu: &Value, r: &Resultat) -> Option<String> {
    let cols: Vec<&str> = attendu["champs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .filter(|c| !INTERNES.contains(c))
        .collect();
    let nous: Vec<&str> = r
        .champs
        .iter()
        .map(String::as_str)
        .filter(|c| !INTERNES.contains(c))
        // Splunk n'extrait que les champs cites par la recherche ; urbex
        // rend tous les champs des evenements.
        .filter(|c| r.transformante || cols.contains(c))
        .collect();
    if cols != nous {
        return Some(format!("colonnes {cols:?} / {nous:?}"));
    }
    let lignes = attendu["lignes"].as_array().unwrap();
    for (i, (l, n)) in lignes.iter().zip(&r.lignes).enumerate() {
        for c in &cols {
            if *c == "_time"
                && q.contains("makeresults")
                && !l[*c].as_str().unwrap_or("").starts_with("2026-12-20")
            {
                continue;
            }
            let (x, y) = (valeurs(&l[*c]), valeurs(&r.json(n, c)));
            if x.len() != y.len() || !x.iter().zip(&y).all(|(a, b)| egaux(a, b)) {
                return Some(format!("ligne {i} champ {c} : {x:?} / {y:?}"));
            }
        }
    }
    (lignes.len() != r.lignes.len())
        .then(|| format!("{} lignes / {}", lignes.len(), r.lignes.len()))
}

#[test]
fn les_reponses_sont_celles_de_splunk() {
    let Ok(texte) = std::fs::read_to_string(dossier().join("reference.json")) else {
        eprintln!("compat/reference.json absent : comparaison avec Splunk ignoree");
        return;
    };
    let reference: BTreeMap<String, Value> = serde_json::from_str(&texte).unwrap();
    let ecarts: BTreeSet<String> = std::fs::read_to_string(dossier().join("ecarts.txt"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(String::from)
        .collect();

    let tmp = std::env::temp_dir().join(format!("urbex-reference-{}", std::process::id()));
    let store = IndexStore::open(&tmp, Default::default()).unwrap();
    for e in evenements() {
        store.write_event("splcompat", &e).unwrap();
    }
    store.commit().unwrap();

    let periode = Periode {
        earliest: Some(1_797_724_800.0),
        latest: Some(1_797_811_200.0),
    };
    let mut rapport = String::new();
    let (mut bons, mut imprevus, mut repares) = (0, Vec::new(), Vec::new());
    for (q, attendu) in &reference {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let q = &completer(q);
            verifier(&store, q)?;
            executer(&store, q, periode, 1_000_000)
        }));
        let diff = match (attendu.get("erreur"), r) {
            (_, Err(_)) => Some("panique".to_string()),
            (Some(_), Ok(Err(_))) => None,
            (Some(e), Ok(Ok(_))) => Some(format!("erreur attendue : {e}")),
            (None, Ok(Err(e))) => Some(format!("erreur : {e}")),
            (None, Ok(Ok(r))) => difference(q, attendu, &r),
        };
        // Une recherche tient sur une ligne dans la liste des ecarts.
        let cle = q.replace('\n', " ");
        let connu = ecarts.contains(&cle);
        match diff {
            None => {
                bons += 1;
                if connu {
                    repares.push(cle);
                }
            }
            Some(d) => {
                writeln!(rapport, "{cle}\n    {d}").unwrap();
                if !connu {
                    imprevus.push(format!("{cle}\n    {d}"));
                }
            }
        }
    }
    drop(store);
    let _ = std::fs::remove_dir_all(&tmp);
    println!("{bons} reponses identiques sur {}", reference.len());
    if let Ok(f) = std::env::var("COMPAT_RAPPORT") {
        std::fs::write(f, format!("{bons}/{}\n{rapport}", reference.len())).unwrap();
    }
    assert!(
        imprevus.is_empty(),
        "{} ecarts imprevus :\n{}",
        imprevus.len(),
        imprevus.join("\n")
    );
    assert!(
        repares.is_empty(),
        "a retirer de compat/ecarts.txt :\n{}",
        repares.join("\n")
    );
}

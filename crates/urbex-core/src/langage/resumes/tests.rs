//! Un resume ne change que la vitesse : chaque recherche est jouee avec et
//! sans lui, et doit rendre la meme chose.

use super::*;
use crate::backend::{Backend, ResumeDeBucket};
use crate::context::Contexte;
use crate::event::Event;
use crate::index::{est_un_resume, BucketConfig};
use crate::langage::executer;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

const MODELE: &str = r#"{"objects":[
 {"objectName":"Acces","parentName":"BaseEvent","constraints":[{"search":"index=web"}],
  "fields":[{"fieldName":"status"},{"fieldName":"u"},{"fieldName":"ms"},{"fieldName":"tag"}],
  "calculations":[
   {"calculationType":"Eval","expression":"if(status>=500,\"grave\",\"ok\")","outputFields":[{"fieldName":"etat"}]},
   {"calculationType":"Eval","expression":"split(u,\"/\")","outputFields":[{"fieldName":"morceaux"}]},
   {"calculationType":"Rex","inputField":"_raw","expression":"ms=(?<chiffre>\\d)","outputFields":[{"fieldName":"chiffre"}]}]},
 {"objectName":"Erreurs","parentName":"Acces","constraints":[{"search":"status>=400"}],
  "fields":[{"fieldName":"detail"}]}]}"#;

/// Le meme magasin, avec ou sans ses resumes.
struct Temoin<'a> {
    store: &'a IndexStore,
    resumes: bool,
    filtre: Option<String>,
    defaut: Vec<String>,
    /// Fichiers rendus.
    rendus: AtomicUsize,
}

impl Backend for Temoin<'_> {
    fn search(&self, req: &SearchRequest) -> Result<Vec<Event>> {
        self.store.search(req)
    }
    fn context(&self) -> Option<Arc<Contexte>> {
        self.store.context()
    }
    fn filtre(&self) -> Option<String> {
        self.filtre.clone()
    }
    fn index_defaut(&self) -> Vec<String> {
        self.defaut.clone()
    }
    fn resumes(&self, req: &SearchRequest, empreinte: &str) -> Result<Vec<ResumeDeBucket>> {
        if !self.resumes {
            return Ok(Vec::new());
        }
        let l = self.store.resumes(req, empreinte)?;
        let n = l.iter().map(|r| r.fichiers.len()).sum();
        self.rendus.fetch_add(n, Ordering::Relaxed);
        Ok(l)
    }
}

/// Une somme de decimaux depend de l'ordre des evenements, lus en parallele :
/// ses derniers chiffres ne comptent pas.
fn arrondie(mut l: serde_json::Value) -> String {
    for v in l.as_object_mut().unwrap().values_mut() {
        let nombre = v.as_str().filter(|s| s.contains('.'));
        if let Some(x) = nombre.and_then(|s| s.parse::<f64>().ok()) {
            *v = format!("{x:.12e}").into();
        }
    }
    l.to_string()
}

type Rendu = std::result::Result<(Vec<String>, Vec<String>), String>;

fn jouer(store: &IndexStore, resumes: bool, filtre: Option<&str>, q: &str) -> (Rendu, usize) {
    let t = Temoin {
        store,
        resumes,
        filtre: filtre.map(String::from),
        defaut: vec!["main".into()],
        rendus: AtomicUsize::new(0),
    };
    let r = executer(&t, q, Periode::lire("", ""), 100_000)
        .map(|r| {
            let l = r.lignes.iter().map(|l| arrondie(r.objet(l))).collect();
            (r.champs.clone(), l)
        })
        .map_err(|e| e.to_string());
    (r, t.rendus.into_inner())
}

/// Memes resultats avec et sans resumes ; rend le nombre de fichiers lus.
fn comparer(store: &IndexStore, filtre: Option<&str>, q: &str) -> usize {
    let (attendu, _) = jouer(store, false, filtre, q);
    let (obtenu, n) = jouer(store, true, filtre, q);
    assert_eq!(obtenu, attendu, "{filtre:?} {q}");
    n
}

fn lignes(store: &IndexStore, q: &str) -> Vec<String> {
    jouer(store, true, None, q).0.unwrap().1
}

fn contexte(modele: &str, props: &str) -> Arc<Contexte> {
    let mut arbre = crate::config::ConfTree::default();
    for (nom, texte) in [
        ("props.conf", props),
        ("datamodels.conf", "[Web]\nacceleration = true\n"),
        ("tags.conf", "[status=500]\npanne = enabled\n"),
    ] {
        let chemin = Path::new("system/local").join(nom);
        arbre.insert(chemin, crate::config::parse_conf(texte));
    }
    arbre.modeles.insert("Web".into(), modele.into());
    Contexte::new(
        crate::connaissances::Connaissances::lire(&arbre),
        crate::kvstore::KvStore::new(),
        Default::default(),
        Default::default(),
    )
}

fn evenement(i: i64) -> Event {
    let status = [200, 200, 404, 500, 503][i as usize % 5];
    let mut raw = format!("status={status} ms={}.{}0", i * 37 % 100, i % 3);
    if i % 6 != 0 {
        raw += &format!(" u=a/b{}/c", i % 4);
    }
    if status >= 400 {
        raw += &format!(" detail=\"code {status}\"");
    }
    Event {
        time: 1_798_000_000_000 + i * 1_234_567,
        index: "web".into(),
        host: ["web1", "Web2", "db1"][i as usize % 3].into(),
        source: format!("/var/log/{}.log", i % 7),
        sourcetype: ["app", "acces"][i as usize % 2].into(),
        raw,
        fields: Default::default(),
    }
}

fn dossier(nom: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-index")
        .join(nom)
}

/// Deux buckets fermes et un bucket hot, en desordre.
fn magasin(nom: &str) -> IndexStore {
    let dir = dossier(nom);
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = IndexStore::open(dir, BucketConfig::default()).unwrap();
    store.set_context(contexte(MODELE, ""));
    for i in 0..90 {
        store.write_event("web", &evenement(i * 7 % 90)).unwrap();
        store.write_event("main", &evenement(i)).unwrap();
        if i == 24 || i == 59 {
            store.roll("web").unwrap();
        }
    }
    store.commit_et_liberer().unwrap();
    store
}

fn resumer_tout(store: &IndexStore) {
    entretenir(store, &|| false);
}

fn fichiers(nom: &str) -> Vec<PathBuf> {
    fn dans(d: &Path, out: &mut Vec<PathBuf>) {
        for f in std::fs::read_dir(d).unwrap().flatten() {
            if f.path().is_dir() {
                dans(&f.path(), out);
            } else if est_un_resume(&f.file_name().to_string_lossy()) {
                out.push(f.path());
            }
        }
    }
    let mut out = Vec::new();
    dans(&dossier(nom), &mut out);
    out.sort();
    out
}

fn etendue(store: &IndexStore) -> EtendueDesResumes {
    let [e] = &etats(store).unwrap()[..] else {
        panic!("un seul objet racine attendu")
    };
    assert_eq!(e.refus, None);
    e.etendue
}

/// Aucun bucket n'a d'evenement aussi recent.
const HORS_PERIODE: &str = "earliest=1900000000";

const QUESTIONS: &[&str] = &[
    "| tstats count from datamodel=Web",
    "| tstats count from datamodel=Web.Acces by Acces.status",
    "| tstats count from datamodel=Web by Acces.status Acces.u host",
    "| tstats count from datamodel=Web by host source sourcetype index",
    "| tstats count from datamodel=Web by Acces.morceaux",
    "| tstats count from datamodel=Web by Acces.chiffre Acces.etat",
    "| tstats count from datamodel=Web by Acces.tag",
    "| tstats count from datamodel=Web by nodename",
    "| tstats count from datamodel=Web where nodename=Acces.Erreurs by Acces.Erreurs.detail",
    "| tstats count from datamodel=Web by Acces.is_Erreurs",
    "| tstats count from datamodel=Web where Acces.status>=404 host=web* by Acces.u",
    "| tstats count from datamodel=Web where NOT Acces.u=* by Acces.status",
    "| tstats count from datamodel=Web where (Acces.status=200 OR Acces.etat=grave) by host",
    "| tstats count from datamodel=Web by absent",
    "| tstats count(Acces.u) as n dc(Acces.u) values(Acces.u) dc(host) from datamodel=Web by Acces.status",
    "| tstats sum(Acces.ms) avg(Acces.ms) min(Acces.ms) max(Acces.ms) range(Acces.ms) from datamodel=Web",
    "| tstats stdev(Acces.ms) var(Acces.ms) sumsq(Acces.ms) from datamodel=Web by host",
    "| tstats median(Acces.ms) perc95(Acces.ms) mode(Acces.status) from datamodel=Web by sourcetype",
    "| tstats min(_time) max(_time) range(_time) from datamodel=Web by host",
    "| tstats latest(Acces.u) earliest(Acces.status) from datamodel=Web by host",
    "| tstats count from datamodel=Web by _time",
    "| tstats count from datamodel=Web by _time span=1h",
    "| tstats count avg(Acces.ms) from datamodel=Web by _time Acces.status span=7m",
    "| tstats count from datamodel=Web by _time host span=1d",
    "| tstats count from datamodel=Web by _time span=1mon",
    "| tstats max(_time) count from datamodel=Web by _time span=1d",
    "| tstats count from datamodel=Web where earliest=1798010000 latest=1798070000 by host",
    "| tstats count from datamodel=Web where earliest=1798001234.567 latest=1798002469.134",
    "| tstats count from datamodel=Web where earliest=1900000000",
    "| tstats count from datamodel=Web where _time>1798020000.5 by host",
    "| tstats prestats=t count from datamodel=Web by host | stats count by host",
    "| tstats prestats=t avg(Acces.ms) from datamodel=Web by _time host span=1h | timechart span=1h avg(Acces.ms) by host",
];

/// Ce qu'un resume ne sait pas rendre se lit dans les evenements.
const EN_DIRECT: &[&str] = &[
    "| tstats first(Acces.u) last(Acces.u) from datamodel=Web by host",
    "| tstats list(Acces.status) from datamodel=Web by host",
];

#[test]
fn un_resume_rend_les_memes_resultats() {
    let store = magasin("resumes");
    resumer_tout(&store);
    let e = etendue(&store);
    assert_eq!((e.buckets, e.evenements, e.resumes), (3, 90, 90));
    // 25, 35 et 30 evenements, par blocs de 10.
    assert_eq!(fichiers("resumes").len(), 3 + 4 + 3);
    for q in QUESTIONS {
        let servent = !q.contains(HORS_PERIODE);
        assert_eq!(comparer(&store, None, q) > 0, servent, "{q}");
    }
    for q in EN_DIRECT {
        comparer(&store, None, q);
    }
    assert_eq!(lignes(&store, QUESTIONS[0]), [r#"{"count":"90"}"#]);
}

#[test]
fn les_nouveaux_evenements_s_ajoutent_aux_resumes() {
    let store = magasin("resumes-nouveaux");
    resumer_tout(&store);
    // Trop peu pour que le bucket hot soit resume de nouveau.
    for i in 90..93 {
        store.write_event("web", &evenement(i)).unwrap();
    }
    store.commit_et_liberer().unwrap();
    resumer_tout(&store);
    let e = etendue(&store);
    assert_eq!((e.evenements, e.resumes), (93, 90));
    for q in QUESTIONS {
        assert!(
            comparer(&store, None, q) > 0 || q.contains(HORS_PERIODE),
            "{q}"
        );
    }
    let compte = "| tstats count from datamodel=Web";
    assert_eq!(lignes(&store, compte), [r#"{"count":"93"}"#]);
    let seuls = "| tstats summariesonly=t count from datamodel=Web";
    assert_eq!(lignes(&store, seuls), [r#"{"count":"90"}"#]);

    // Le dernier fichier se complete jusqu'a sa taille, puis un autre suit.
    for i in 93..107 {
        store.write_event("web", &evenement(i)).unwrap();
        store.commit_et_liberer().unwrap();
        resumer_tout(&store);
        assert!(comparer(&store, None, QUESTIONS[2]) > 0);
    }
    // Un bucket ferme se resume jusqu'au bout, et garde ses fichiers.
    store.roll("web").unwrap();
    resumer_tout(&store);
    let e = etendue(&store);
    assert_eq!((e.evenements, e.resumes), (107, 107));
    for q in QUESTIONS {
        assert!(
            comparer(&store, None, q) > 0 || q.contains(HORS_PERIODE),
            "{q}"
        );
    }

    // Les resumes survivent a une reouverture, et ne comptent pas dans la
    // taille des index.
    let (racine, avant) = (dossier("resumes-nouveaux"), fichiers("resumes-nouveaux"));
    let contexte = store.context().unwrap();
    drop(store);
    let mut store = IndexStore::open(racine, BucketConfig::default()).unwrap();
    store.set_context(contexte);
    resumer_tout(&store);
    assert_eq!(fichiers("resumes-nouveaux"), avant);
    assert!(comparer(&store, None, QUESTIONS[1]) > 0);
}

#[test]
fn un_resume_perime_ne_sert_plus() {
    let mut store = magasin("resumes-perimes");
    resumer_tout(&store);
    let autre = MODELE.replace("status>=500", "status>=404");
    let props = "[app]\nEVAL-u = \"calcule\"\n";
    for (modele, props) in [(autre.as_str(), ""), (MODELE, props), (MODELE, "")] {
        store.set_context(contexte(modele, props));
        let avant = fichiers("resumes-perimes");
        for q in &QUESTIONS[..3] {
            assert_eq!(comparer(&store, None, q), 0, "{q}");
        }
        resumer_tout(&store);
        let apres = fichiers("resumes-perimes");
        assert_eq!(apres.len(), avant.len());
        assert!(apres.iter().all(|f| !avant.contains(f)));
        for q in QUESTIONS {
            assert!(
                comparer(&store, None, q) > 0 || q.contains(HORS_PERIODE),
                "{q}"
            );
        }
    }
}

#[test]
fn un_resume_abime_ou_perdu_se_lit_dans_les_evenements() {
    let store = magasin("resumes-abimes");
    resumer_tout(&store);
    let l = fichiers("resumes-abimes");
    for (i, f) in l.iter().enumerate() {
        match i % 3 {
            0 => std::fs::remove_file(f).unwrap(),
            1 => {
                let mut o = std::fs::read(f).unwrap();
                let n = o.len();
                o[n / 2] ^= 1;
                std::fs::write(f, o).unwrap();
            }
            _ => {}
        }
        for q in &QUESTIONS[..4] {
            comparer(&store, None, q);
        }
    }
    for q in QUESTIONS {
        comparer(&store, None, q);
    }
}

#[test]
fn le_filtre_d_un_role_s_applique_aux_resumes() {
    let store = magasin("resumes-filtre");
    resumer_tout(&store);
    let tout = QUESTIONS.len();
    for (filtre, servent, questions) in [
        ("host=web1", true, tout),
        ("NOT sourcetype=app source=*3.log", true, tout),
        // `status` se lit avec l'objet : `Acces.status`, pas `status`.
        ("status=500", false, 3),
        ("panne", false, 3),
    ] {
        for q in &QUESTIONS[..questions] {
            let n = comparer(&store, Some(filtre), q);
            assert_eq!(n > 0, servent && !q.contains(HORS_PERIODE), "{filtre} {q}");
        }
    }
}

#[test]
fn les_modeles_que_rien_ne_resume_se_lisent() {
    let mut store = magasin("resumes-refus");
    let contrainte = |c: &str| MODELE.replace("index=web", c);
    let calcul = |e: &str| MODELE.replace("split(u,\\\"/\\\")", e);
    for (modele, raison) in [
        (
            contrainte("index=web [search index=main | head 1 | fields host]"),
            "subsearch",
        ),
        (contrainte("index=web earliest=1798010000"), "time range"),
        (calcul("now()-_time"), "current time"),
        (calcul("random()"), "chance"),
    ] {
        store.set_context(contexte(&modele, ""));
        resumer_tout(&store);
        assert_eq!(fichiers("resumes-refus").len(), 0, "{raison}");
        let e = etats(&store).unwrap();
        let refus = e[0].refus.as_deref().unwrap_or_default();
        assert!(refus.contains(raison), "{refus:?} : {raison}");
        assert_eq!(comparer(&store, None, QUESTIONS[1]), 0);
    }
    // Sans index nomme, celui par defaut du compte ; nomme dans une seule
    // branche, les resumes ne savent pas les distinguer.
    let tout = QUESTIONS.len();
    for (c, servent, questions) in [
        ("status=*", true, tout),
        ("index=web OR host=web1", false, 3),
    ] {
        store.set_context(contexte(&contrainte(c), ""));
        resumer_tout(&store);
        assert!(!fichiers("resumes-refus").is_empty());
        for q in &QUESTIONS[..questions] {
            let n = comparer(&store, None, q);
            assert_eq!(n > 0, servent && !q.contains(HORS_PERIODE), "{c} {q}");
        }
    }
}

#[test]
fn summariesonly_ne_lit_que_les_resumes() {
    let store = magasin("resumes-seuls");
    let q = "| tstats summariesonly=t count from datamodel=Web";
    assert_eq!(lignes(&store, q), [r#"{"count":"0"}"#]);
    // Un entretien interrompu garde ce qu'il a fait.
    entretenir(&store, &|| fichiers("resumes-seuls").len() == 2);
    let e = etendue(&store);
    assert!(e.resumes > 0 && e.resumes < 90, "{e:?}");
    let attendu = format!(r#"{{"count":"{}"}}"#, e.resumes);
    assert_eq!(lignes(&store, q), [attendu]);
    for q in QUESTIONS {
        comparer(&store, None, q);
    }
    resumer_tout(&store);
    assert_eq!(lignes(&store, q), [r#"{"count":"90"}"#]);
}

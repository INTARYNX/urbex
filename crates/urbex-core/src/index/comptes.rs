//! Comptes exacts, lus dans les colonnes de l'index sans lire d'evenement.

use super::*;
use tantivy::columnar::{Column, StrColumn};

/// Documents comptes d'un trait, et par fil : un grand segment se partage.
const MORCEAU: DocId = 500_000;

/// Documents lus a la fois dans une colonne.
const LOT: usize = 1024;

/// Nombre de cases au-dela duquel les groupes passent dans une table.
const CASES_DENSES: u64 = 1 << 16;

#[derive(Clone, Copy)]
struct Cumul {
    n: u64,
    min: i64,
    max: i64,
}

const VIDE: Cumul = Cumul {
    n: 0,
    min: i64::MAX,
    max: i64::MIN,
};

impl Cumul {
    fn ajouter(&mut self, b: Cumul) {
        self.n += b.n;
        self.min = self.min.min(b.min);
        self.max = self.max.max(b.max);
    }
}

/// Les colonnes d'un segment que la demande oblige a lire.
struct Colonnes<'a> {
    index: &'a str,
    dates: Option<Column<i64>>,
    /// Par metadonnee, dans l'ordre host, source, sourcetype.
    textes: [Option<StrColumn>; 3],
    earliest: i64,
    latest: i64,
    tranche: Option<i64>,
    premiere: i64,
}

impl Colonnes<'_> {
    /// Nombre de rangs d'une metadonnee ; le rang 0 est celui de l'absence.
    fn rangs(&self, i: usize) -> u64 {
        self.textes[i]
            .as_ref()
            .map_or(1, |c| c.num_terms() as u64 + 1)
    }

    /// Compte des documents ; le groupe est un nombre a plusieurs bases.
    fn compter(&self, docs: std::ops::Range<DocId>, cases: u64) -> HashMap<u64, Cumul> {
        let mut denses = vec![
            VIDE;
            if cases <= CASES_DENSES {
                cases as usize
            } else {
                0
            }
        ];
        let mut epars: HashMap<u64, Cumul> = HashMap::new();
        let (mut ids, mut t, mut ords) = (Vec::new(), vec![None; LOT], vec![None; LOT]);
        let mut cles = vec![0u64; LOT];
        let mut debut = docs.start;
        while debut < docs.end {
            ids.clear();
            ids.extend(debut..docs.end.min(debut + LOT as DocId));
            debut += ids.len() as DocId;
            let n = ids.len();
            t[..n].fill(None);
            if let Some(c) = &self.dates {
                c.first_vals(&ids, &mut t[..n]);
            }
            for (cle, t) in cles.iter_mut().zip(&t[..n]) {
                let tranche = self.tranche.zip(*t);
                *cle = tranche.map_or(0, |(l, t)| {
                    t.div_euclid(l).wrapping_sub(self.premiere) as u64
                });
            }
            for (i, c) in self.textes.iter().enumerate() {
                let Some(c) = c else { continue };
                ords[..n].fill(None);
                c.ords().first_vals(&ids, &mut ords[..n]);
                let base = self.rangs(i);
                for (cle, ord) in cles.iter_mut().zip(&ords[..n]) {
                    *cle = *cle * base + ord.map_or(0, |o| o + 1);
                }
            }
            for (cle, t) in cles.iter().zip(&t[..n]) {
                let t = match self.dates {
                    Some(_) => t.unwrap_or(0),
                    None => self.earliest,
                };
                if t < self.earliest || t > self.latest {
                    continue;
                }
                let case = if denses.is_empty() {
                    epars.entry(*cle).or_insert(VIDE)
                } else {
                    &mut denses[*cle as usize]
                };
                case.ajouter(Cumul {
                    n: 1,
                    min: t,
                    max: t,
                });
            }
        }
        let denses = (0..).zip(denses).filter(|(_, c)| c.n > 0);
        epars.extend(denses);
        epars
    }

    /// Metadonnees et tranche d'un groupe.
    fn lire(&self, mut cle: u64) -> Result<([String; 3], u64)> {
        let mut noms: [String; 3] = Default::default();
        for i in (0..3).rev() {
            let base = self.rangs(i);
            let rang = cle % base;
            cle /= base;
            if let (Some(c), 1..) = (&self.textes[i], rang) {
                c.ord_to_str(rang - 1, &mut noms[i])?;
            }
        }
        Ok((noms, cle))
    }
}

impl IndexStore {
    /// Comptes par index, metadonnees et tranche de temps demandees. `None` si
    /// un bucket n'a pas ses metadonnees en colonnes, ou vient de bouger.
    pub(super) fn comptes(&self, d: &DemandeDeComptes) -> Result<Option<Vec<Compte>>> {
        let earliest = d.recherche.earliest.unwrap_or(i64::MIN);
        let latest = d.recherche.latest.unwrap_or(i64::MAX);
        let tranche = d.tranche.filter(|l| *l > 0);
        let buckets = self.a_chercher(&d.recherche)?;
        let mut ouverts = Vec::with_capacity(buckets.len());
        for (index, chemin, _) in &buckets {
            let Some(chercheur) = ouvrir(chemin)? else {
                return Ok(None);
            };
            ouverts.push((index, chercheur));
        }

        type Groupe = (String, [String; 3], i64);
        let mut total: BTreeMap<Groupe, Cumul> = BTreeMap::new();
        let mut segments = Vec::new();
        let mut morceaux = Vec::new();
        for (index, chercheur) in &ouverts {
            for s in chercheur.segment_readers() {
                // Un bucket ne perd jamais un evenement seul.
                if s.max_doc() == 0 || s.has_deletes() {
                    if s.has_deletes() {
                        return Ok(None);
                    }
                    continue;
                }
                let Ok(dates) = s.fast_fields().i64(F_TIME) else {
                    return Ok(None);
                };
                let (min, max) = (dates.min_value(), dates.max_value());
                if min > latest || max < earliest {
                    continue;
                }
                let entier = min >= earliest && max <= latest;
                let lire_dates = !entier || d.dates || tranche.is_some();
                let mut textes = [None, None, None];
                for (i, nom) in [F_HOST, F_SOURCE, F_SOURCETYPE].into_iter().enumerate() {
                    if d.par.iter().any(|c| c == nom) {
                        let Ok(Some(c)) = s.fast_fields().str(nom) else {
                            return Ok(None);
                        };
                        textes[i] = Some(c);
                    }
                }
                if !lire_dates && textes.iter().all(Option::is_none) {
                    // Tout le segment compte : son en-tete suffit.
                    let cle = (index.to_string(), Default::default(), 0);
                    total.entry(cle).or_insert(VIDE).n += u64::from(s.num_docs());
                    continue;
                }
                let premiere = tranche.map_or(0, |l| min.div_euclid(l));
                let tranches = tranche.map_or(0, |l| max.div_euclid(l) - premiere) as u64 + 1;
                let c = Colonnes {
                    index,
                    dates: lire_dates.then_some(dates),
                    textes,
                    earliest,
                    latest,
                    tranche,
                    premiere,
                };
                let cases = (0..3).try_fold(tranches, |n, i| n.checked_mul(c.rangs(i)));
                let Some(cases) = cases else {
                    return Ok(None);
                };
                for debut in (0..s.max_doc()).step_by(MORCEAU as usize) {
                    let fin = s.max_doc().min(debut.saturating_add(MORCEAU));
                    morceaux.push((segments.len(), debut..fin, cases));
                }
                segments.push(c);
            }
        }
        let lots = crate::parallele::sur_les_lots(&morceaux, 1, |lot| {
            let faits = lot.iter().map(|(segment, docs, cases)| {
                let c: &Colonnes = &segments[*segment];
                (*segment, c.compter(docs.clone(), *cases))
            });
            faits.collect::<Vec<_>>()
        });
        for (segment, groupes) in lots.into_iter().flatten() {
            let c = &segments[segment];
            for (cle, cumul) in groupes {
                let (noms, rang) = c.lire(cle)?;
                let cle = (c.index.to_string(), noms, c.premiere + rang as i64);
                total.entry(cle).or_insert(VIDE).ajouter(cumul);
            }
        }
        let groupe = |((index, [host, source, sourcetype], _), c): (Groupe, Cumul)| Compte {
            index,
            host,
            source,
            sourcetype,
            n: c.n,
            min: if d.dates { c.min } else { 0 },
            max: if d.dates { c.max } else { 0 },
        };
        Ok(Some(total.into_iter().map(groupe).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::langage::{executer, Periode, Resultat};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Le meme magasin, avec ou sans ses comptes.
    struct Temoin<'a> {
        store: &'a IndexStore,
        comptes: bool,
        filtre: Option<String>,
        /// Comptes que l'index a su rendre.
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
        fn compter(&self, d: &DemandeDeComptes) -> Result<Option<Vec<Compte>>> {
            if !self.comptes {
                return Ok(None);
            }
            let c = self.store.compter(d)?;
            self.rendus.fetch_add(c.is_some().into(), Ordering::Relaxed);
            Ok(c)
        }
    }

    /// Joue une recherche avec et sans les comptes de l'index : memes
    /// resultats. Rend vrai si l'index a repondu.
    fn comparer(store: &IndexStore, filtre: Option<&str>, q: &str) -> bool {
        let jouer = |comptes: bool| {
            let t = Temoin {
                store,
                comptes,
                filtre: filtre.map(String::from),
                rendus: AtomicUsize::new(0),
            };
            let r = executer(&t, q, Periode::lire("", ""), 100_000);
            let r = r.map(|r: Resultat| {
                let l: Vec<_> = r.lignes.iter().map(|l| r.objet(l).to_string()).collect();
                (r.champs.clone(), l)
            });
            let r = r.map_err(|e| e.to_string());
            (r, t.rendus.into_inner() > 0)
        };
        let ((attendu, _), (obtenu, compte)) = (jouer(false), jouer(true));
        assert_eq!(obtenu, attendu, "{filtre:?} {q}");
        compte
    }

    fn dossier(nom: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-index")
            .join(nom);
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn evenement(i: i64) -> Event {
        Event {
            time: 1_798_000_000_000 + i * 1_234_567,
            index: "main".into(),
            host: ["web1", "Web2", "db1", ""][i as usize % 4].into(),
            source: format!("/var/log/{}.log", i % 7),
            sourcetype: ["app", "acces"][i as usize % 2].into(),
            raw: format!("host=autre n={i}"),
            fields: BTreeMap::new(),
        }
    }

    /// Des buckets fermes, un bucket hot et des evenements pas encore
    /// commites, dans deux index.
    fn magasin(nom: &str) -> IndexStore {
        let mut store = IndexStore::open(dossier(nom), BucketConfig::default()).unwrap();
        store.set_context(Contexte::empty());
        for i in 0..160 {
            store.write_event("main", &evenement(i * 7 % 160)).unwrap();
            if i % 4 == 0 {
                store.write_event("autre", &evenement(i)).unwrap();
                store.write_event("_interne", &evenement(i)).unwrap();
            }
            if i == 50 || i == 100 {
                store.roll("main").unwrap();
            }
        }
        store
    }

    const QUESTIONS: &[&str] = &[
        "| tstats count",
        "| tstats count where index=*",
        "| tstats count where index=_*",
        "| tstats count where index=absent",
        "| tstats count where index=absent by host",
        "| tstats count as n where index=main by host",
        "| tstats count where index=main OR index=autre by index sourcetype source",
        "| tstats count where index=main host=WEB* NOT source=*3.log by host source",
        "| tstats count where index=main (host=web1 OR sourcetype=app) by sourcetype",
        "| tstats count where index=main earliest=1798000000 latest=1798100000 by host",
        "| tstats count where index=main earliest=1798001234.567 latest=1798002469.134",
        "| tstats count where index=main earliest=1798001234.568 latest=1798002469.135",
        "| tstats count where index=main earliest=1900000000",
        "| tstats count where index=main by _time",
        "| tstats count where index=main by _time span=1h",
        "| tstats count where index=main by _time host span=1d",
        "| tstats max(_time) as a min(_time) range(_time) where index=main by host _time span=1d",
        "| tstats count where index=main by _time span=7m",
        "| tstats count where index=main by _time span=100ms",
        "| tstats count where index=main by _time span=2w",
        "| tstats count where index=main by _time span=1mon",
        "| tstats count min(_time) max(_time) range(_time) where index=* by index",
        "| tstats dc(host) values(sourcetype) count(host) as c where index=main by source",
        "| metadata type=hosts index=*",
        "| metadata type=sources index=main",
        "| eventcount index=*",
        "| eventcount index=* summarize=false",
        "search index=main host=web* | stats count dc(source) as d values(host) by sourcetype",
        "search index=main | timechart span=1h count",
        "search index=main | timechart count by host",
        "search index=main | chart count over host by sourcetype",
        "search index=main | top source",
        "search index=main | rare host by sourcetype",
        "search index=main | stats count",
    ];

    #[test]
    fn les_comptes_de_l_index_sont_ceux_de_la_lecture() {
        let store = magasin("comptes");
        for q in QUESTIONS {
            assert!(comparer(&store, None, q), "l'index doit repondre a {q}");
            let f = "host=web* OR sourcetype=acces";
            assert!(comparer(&store, Some(f), q), "avec un filtre : {q}");
        }
        // Le filtre d'un role ne s'applique pas a eventcount.
        for (filtre, q) in [
            (None, "| tstats count where index=main n=5"),
            (None, "search index=main | stats min(_time)"),
            (None, "search index=main | stats count by _time"),
            (
                None,
                "search index=main | eval host=1 | stats count by host",
            ),
            (None, "| tstats count(n) where index=main"),
            (None, "| tstats count where index=main _time>1798000000"),
            (None, "| tstats count where index=main by n"),
            (None, "| tstats latest(host) where index=main by source"),
            (
                None,
                "| tstats count where index=main earliest=1798001234.5678",
            ),
            (None, "| tstats count where index=main autre"),
            (Some("autre"), "| tstats count where index=main"),
            (Some("n=5"), "| tstats count where index=main"),
            (Some("(host="), "| tstats count where index=main"),
            (Some("earliest=-1d"), "| tstats count where index=main"),
        ] {
            assert!(!comparer(&store, filtre, q), "{q} demande une lecture");
        }
        // Une copie secondaire ne compte pas.
        let copie = store.bucket_ids()[0].clone();
        store.set_secondaires(&[], [copie]);
        for q in QUESTIONS {
            assert!(comparer(&store, None, q));
        }
        // Apres une reouverture, les memes comptes.
        store.set_secondaires(&store.bucket_ids(), []);
        let avant = store.compter(&DemandeDeComptes::default()).unwrap();
        store.commit_et_liberer().unwrap();
        let racine = store.root.clone();
        drop(store);
        let store = IndexStore::open(racine, BucketConfig::default()).unwrap();
        let apres = store.compter(&DemandeDeComptes::default()).unwrap();
        assert_eq!(apres, avant);
        assert_eq!(avant.unwrap().iter().map(|c| c.n).sum::<u64>(), 160 + 40);
    }

    #[test]
    fn une_regle_de_recherche_sur_une_metadonnee_impose_la_lecture() {
        let mut store = magasin("comptes-props");
        for (props, index_repond) in [
            ("[app]\nEXTRACT-a = n=(?<n2>\\d+)\n", true),
            ("[app]\nEXTRACT-a = host=(?<host>\\w+)\n", true),
            ("[app]\nEVAL-host = \"x\"\n", false),
            ("[acces]\nFIELDALIAS-a = n AS source\n", false),
            ("[source::...3.log]\nEVAL-sourcetype = \"x\"\n", false),
        ] {
            let mut arbre = crate::config::ConfTree::default();
            let conf = crate::config::parse_conf(props);
            arbre.insert("system/local/props.conf".into(), conf);
            store.set_context(Contexte::new(
                crate::connaissances::Connaissances::lire(&arbre),
                crate::kvstore::KvStore::new(),
                Default::default(),
                Default::default(),
            ));
            for q in [
                "| tstats count where index=main by host",
                "| tstats count where index=main host=x",
                "| tstats count where index=main by source sourcetype",
            ] {
                // Sinon ses comptes, meme rendus, ne servent pas.
                assert!(comparer(&store, None, q) || !index_repond, "{props} {q}");
            }
        }
    }

    #[test]
    fn un_bucket_sans_colonnes_de_metadonnees_se_lit() {
        let dir = dossier("comptes-anciens");
        let hot = dir.join("main/db/hot_v1_1");
        std::fs::create_dir_all(&hot).unwrap();
        // Le schema d'avant : ni valeurs, ni metadonnees en colonnes.
        let mut sb = Schema::builder();
        sb.add_i64_field(F_TIME, NumericOptions::default().set_stored().set_fast());
        for nom in [F_HOST, F_SOURCE, F_SOURCETYPE] {
            sb.add_text_field(nom, tantivy::schema::STRING | tantivy::schema::STORED);
        }
        sb.add_text_field(F_ALL, tantivy::schema::TEXT);
        sb.add_text_field(F_RAW, tantivy::schema::STORED);
        sb.add_text_field(F_FIELDS, tantivy::schema::STORED);
        Index::create_in_dir(&hot, sb.build()).unwrap();
        let store = IndexStore::open(&dir, BucketConfig::default()).unwrap();
        for i in 0..20 {
            store.write_event("main", &evenement(i)).unwrap();
        }
        assert!(comparer(&store, None, "| tstats count where index=main"));
        for q in [
            "| tstats count where index=main by host",
            "| tstats count where index=main host=web1",
        ] {
            assert!(!comparer(&store, None, q), "{q}");
        }
    }
}

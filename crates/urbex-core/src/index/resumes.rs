//! Fichiers des resumes de data models. Chacun couvre une suite de rangs d'un
//! bucket, et vit dans son repertoire : il disparait avec lui.
//!
//! Son nom, `resume.<empreinte>.<de>-<a>`, dit ce qu'il resume. L'empreinte
//! change avec le modele et les extractions : un resume perime n'est plus lu.

use super::*;

const PREFIXE: &str = "resume.";
const TMP: &str = "resume.tmp-";

pub(crate) fn est_un_resume(nom: &str) -> bool {
    nom.starts_with(PREFIXE)
}

/// Empreinte et rangs d'un fichier, d'apres son nom.
fn lire_nom(nom: &str) -> Option<(&str, u64, u64)> {
    let (empreinte, rangs) = nom.strip_prefix(PREFIXE)?.split_once('.')?;
    let (de, a) = rangs.split_once('-')?;
    Some((empreinte, de.parse().ok()?, a.parse().ok()?))
}

fn presents(dossier: &Path) -> Vec<String> {
    let l = std::fs::read_dir(dossier).into_iter().flatten().flatten();
    l.map(|f| f.file_name().to_string_lossy().to_string())
        .filter(|n| est_un_resume(n))
        .collect()
}

/// Fichiers d'une empreinte qui se suivent depuis le rang 0. Une fusion coupee
/// en laisse deux pour les memes rangs : le plus long sert.
fn suite(dossier: &Path, empreinte: &str) -> Vec<(PathBuf, u64)> {
    let noms = presents(dossier);
    let miens = noms.iter().filter_map(|n| Some((n, lire_nom(n)?)));
    let l: Vec<_> = miens.filter(|(_, x)| x.0 == empreinte).collect();
    let (mut out, mut rang) = (Vec::new(), 0);
    let suivant = |rang| {
        let l = l.iter().filter(|(_, (_, de, a))| *de == rang && *a > rang);
        l.max_by_key(|(_, x)| x.2)
    };
    while let Some((nom, (_, _, a))) = suivant(rang) {
        out.push((dossier.join(nom), *a));
        rang = *a;
    }
    out
}

/// Un bucket dont les evenements peuvent etre resumes.
#[derive(Debug, Clone)]
pub struct AResumer {
    pub index: String,
    pub cle: u64,
    pub chemin: PathBuf,
    /// Il recoit encore des evenements.
    pub hot: bool,
    /// Evenements enregistres.
    pub docs: u64,
    pub resume: ResumeDeBucket,
}

/// Ce que des resumes couvrent.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Etendue {
    pub buckets: u64,
    pub evenements: u64,
    pub resumes: u64,
    pub octets: u64,
}

impl std::ops::AddAssign for Etendue {
    fn add_assign(&mut self, b: Etendue) {
        self.buckets += b.buckets;
        self.evenements += b.evenements;
        self.resumes += b.resumes;
        self.octets += b.octets;
    }
}

impl IndexStore {
    /// La demande d'un search head, sans les evenements que les resumes lui ont
    /// deja donnes. Echoue si ce magasin a ete rouvert depuis : les cles de ses
    /// buckets ont change.
    pub fn reprendre(&self, mut req: SearchRequest) -> Result<SearchRequest> {
        if let Some(r) = req.rendus.take() {
            anyhow::ensure!(
                r.instance == self.instance() || r.couverts.is_empty(),
                "the indexer restarted during the search"
            );
            req.part.couverts = r.couverts;
        }
        Ok(req)
    }

    /// Buckets que vise la demande, avec ce qui en est deja resume.
    pub fn a_resumer(&self, req: &SearchRequest, empreinte: &str) -> Result<Vec<AResumer>> {
        let vises = self.a_chercher(req)?;
        let state = self.state.lock().unwrap();
        let mut out = Vec::new();
        for v in vises {
            let mut l = state.get(&v.index).into_iter().flatten();
            // Un bucket d'avant `_ordre` ne se lit pas par rangs.
            let Some(b) = l.find(|b| b.cle == v.cle && b.courant) else {
                continue;
            };
            out.push(AResumer {
                index: v.index,
                cle: b.cle,
                chemin: b.path.clone(),
                hot: b.kind == BucketKind::Hot,
                docs: b.docs - b.non_commites.min(b.docs),
                resume: ResumeDeBucket {
                    cle: b.cle,
                    fichiers: Vec::new(),
                },
            });
        }
        drop(state);
        for b in &mut out {
            b.resume.fichiers = suite(&b.chemin, empreinte);
        }
        Ok(out)
    }

    pub(super) fn resumes_des_buckets(
        &self,
        req: &SearchRequest,
        empreinte: &str,
    ) -> Result<Vec<ResumeDeBucket>> {
        let l = self.a_resumer(req, empreinte)?.into_iter();
        Ok(l.map(|b| b.resume)
            .filter(|r| !r.fichiers.is_empty())
            .collect())
    }

    /// Ecrit le resume des rangs `de..a`, puis retire ceux qu'il remplace. Le
    /// bucket a pu changer de place : l'ecriture echoue, et sera refaite.
    pub fn ecrire_un_resume(
        &self,
        b: &AResumer,
        empreinte: &str,
        (de, a): (u64, u64),
        octets: &[u8],
    ) -> Result<()> {
        let tmp = b.chemin.join(format!("{TMP}{empreinte}"));
        let nom = format!("{PREFIXE}{empreinte}.{de}-{a}");
        std::fs::write(&tmp, octets)
            .and_then(|_| std::fs::rename(&tmp, b.chemin.join(&nom)))
            .with_context(|| format!("resume de {}", b.chemin.display()))?;
        for autre in presents(&b.chemin) {
            let remplace = lire_nom(&autre)
                .is_some_and(|(e, x, y)| e == empreinte && x >= de && y <= a && autre != nom);
            if remplace {
                let _ = std::fs::remove_file(b.chemin.join(autre));
            }
        }
        Ok(())
    }

    /// Efface les resumes dont l'empreinte n'est pas dans `utiles`.
    pub fn purger_les_resumes(&self, utiles: &HashSet<String>) {
        let state = self.state.lock().unwrap();
        let chemins: Vec<PathBuf> = state.values().flatten().map(|b| b.path.clone()).collect();
        drop(state);
        for chemin in chemins {
            for nom in presents(&chemin) {
                if !lire_nom(&nom).is_some_and(|(e, ..)| utiles.contains(e)) {
                    let _ = std::fs::remove_file(chemin.join(nom));
                }
            }
        }
    }

    /// Ce que couvrent les resumes d'une empreinte.
    pub fn etendue_des_resumes(&self, req: &SearchRequest, empreinte: &str) -> Result<Etendue> {
        let mut e = Etendue::default();
        let mut l = self.a_resumer(req, empreinte)?;
        l.retain(|b| b.docs > 0);
        for b in l {
            e.buckets += 1;
            e.evenements += b.docs;
            e.resumes += b.resume.fichiers.last().map_or(0, |f| f.1).min(b.docs);
            let tailles = b.resume.fichiers.iter();
            e.octets += tailles
                .filter_map(|(f, _)| Some(std::fs::metadata(f).ok()?.len()))
                .sum::<u64>();
        }
        Ok(e)
    }
}

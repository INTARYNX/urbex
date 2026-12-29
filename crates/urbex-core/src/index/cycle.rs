//! Vie des buckets : choix du bucket hot, roulement, passage en cold, gel.
//!
//! Un deplacement ne laisse jamais croire a un bucket entier : une copie se
//! prepare sous un nom en `tmp_`, que la lecture ignore, et l'original ne part
//! qu'une fois la copie sur le disque.

use super::*;
use std::fs::File;

/// Debut du nom d'un repertoire en preparation ou en cours de suppression.
const TMP: &str = "tmp_";

/// Debut du nom d'un bucket hot aux dates hors des bornes.
const QUARANTAINE: &str = "hot_quar_";

const JOUR_MS: i64 = 86_400_000;

/// Un bucket hot cede sa place a de nouvelles dates a partir de cette taille,
const TAILLE_A_ROULER: u64 = 10 * 1024 * 1024;
/// ou quand ce nombre d'evenements est alle ailleurs. Sinon des dates melangees
/// feraient une foule de petits buckets.
const DELAISSE: u64 = 10_000;

/// Bucket que vise une recherche.
pub(super) struct Vise {
    pub index: String,
    pub cle: u64,
    chemin: PathBuf,
    pub fin: i64,
    /// Rangs d'arrivee a lire, le second exclu.
    pub rangs: (u64, u64),
}

impl Bucket {
    pub(super) fn quarantaine(&self) -> bool {
        self.kind == BucketKind::Hot && self.id.starts_with(QUARANTAINE)
    }

    /// Date qui decide du gel : le dernier evenement, mais pas apres la
    /// derniere ecriture. Une date future ne retient pas le bucket.
    fn date_de_gel(&self) -> i64 {
        self.end_ms.min(self.ecrit_ms)
    }

    fn perime(&self, now: i64, c: &IndexConfig) -> bool {
        now.saturating_sub(self.date_de_gel()) / 1000 > c.frozen_secs
    }
}

#[cfg(test)]
thread_local! {
    /// Fait echouer les renommages entre repertoires, comme entre deux disques.
    static AUTRE_DISQUE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Renomme un repertoire ; faux s'il faut le copier.
fn renommer(de: &Path, vers: &Path) -> bool {
    #[cfg(test)]
    if AUTRE_DISQUE.get() && de.parent() != vers.parent() {
        return false;
    }
    for attente in [20, 40, 80, 160, 0] {
        match std::fs::rename(de, vers) {
            Ok(()) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => return false,
            Err(e) => tracing::debug!("{} : {e}", de.display()),
        }
        std::thread::sleep(std::time::Duration::from_millis(attente));
    }
    false
}

fn provisoire(chemin: &Path) -> PathBuf {
    let nom = chemin.file_name().unwrap_or_default().to_string_lossy();
    chemin.with_file_name(format!("{TMP}{nom}"))
}

fn vider(dir: &Path) -> Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("suppression de {}", dir.display()))
        }
        _ => Ok(()),
    }
}

/// Supprime un bucket. Il change d'abord de nom : une suppression coupee ne
/// laisse pas un bucket a moitie vide.
pub(super) fn enlever(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let tmp = provisoire(dir);
    vider(&tmp)?;
    if !renommer(dir, &tmp) {
        bail!("{} est encore utilise", dir.display());
    }
    vider(&tmp)
}

/// Un nouveau nom doit survivre a une panne de courant.
fn synchroniser_dossier(_dir: Option<&Path>) -> Result<()> {
    #[cfg(unix)]
    if let Some(d) = _dir {
        File::open(d)?.sync_all()?;
    }
    Ok(())
}

/// Copie un bucket : `vers` n'existe qu'une fois complet et sur le disque.
fn copier(de: &Path, vers: &Path) -> Result<()> {
    let tmp = provisoire(vers);
    vider(&tmp)?;
    let copie = || -> Result<()> {
        std::fs::create_dir_all(&tmp)?;
        for f in std::fs::read_dir(de)? {
            let f = f?;
            // Un resume se refait : le copier pourrait manquer celui qu'on remplace.
            let nom = f.file_name().to_string_lossy().to_string();
            if verrou(&nom) || resumes::est_un_resume(&nom) {
                continue;
            }
            let mut source = File::open(f.path())?;
            let mut cible = File::create(tmp.join(f.file_name()))?;
            std::io::copy(&mut source, &mut cible)?;
            // La date de derniere ecriture compte pour la retention.
            let date = source.metadata()?.modified()?;
            cible.set_modified(date)?;
            cible.sync_all()?;
        }
        synchroniser_dossier(Some(&tmp))?;
        if !renommer(&tmp, vers) {
            bail!("{} n'a pas pu prendre son nom", vers.display());
        }
        synchroniser_dossier(vers.parent())
    };
    copie()
        .inspect_err(|_| {
            let _ = vider(&tmp);
        })
        .with_context(|| format!("copie de {} vers {}", de.display(), vers.display()))
}

/// Fichiers de verrou de tantivy : ils ne portent aucune donnee.
fn verrou(nom: &str) -> bool {
    nom.ends_with(".lock")
}

fn fichiers(dir: &Path) -> Option<BTreeMap<String, u64>> {
    let mut l = BTreeMap::new();
    for f in std::fs::read_dir(dir).ok()? {
        let f = f.ok()?;
        let nom = f.file_name().to_string_lossy().to_string();
        if !verrou(&nom) && !resumes::est_un_resume(&nom) {
            l.insert(nom, f.metadata().ok()?.len());
        }
    }
    Some(l)
}

/// Deux chemins peuvent mener au meme repertoire. Dans le doute, oui.
fn meme_dossier(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => true,
    }
}

/// `copie` n'a-t-elle rien que `original` n'ait, au vu des noms et des tailles ?
/// Les fichiers d'un index ont des noms uniques et ne changent plus.
fn contenue(copie: &Path, original: &Path) -> bool {
    if meme_dossier(copie, original) {
        return false;
    }
    let (Some(a), Some(b)) = (fichiers(copie), fichiers(original)) else {
        return false;
    };
    a.iter().all(|(nom, n)| b.get(nom).is_some_and(|m| n <= m))
}

/// Peut-on effacer `copie` sans rien perdre ? L'original est relu en entier.
fn superflue(copie: &Path, original: &Path) -> bool {
    contenue(copie, original) && degat(original).is_none()
}

/// Place libre pour un bucket dans `dir`. Le reste d'une copie interrompue
/// s'efface ; un autre bucket du meme nom est garde.
fn destination(from: &Path, dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let nom = from.file_name().unwrap_or_default().to_string_lossy();
    let voulu = dir.join(&*nom);
    if voulu.exists() && superflue(&voulu, from) {
        enlever(&voulu)?;
    }
    let suivants = (2..).map(|n| dir.join(format!("{nom}-{n}")));
    let mut noms = std::iter::once(voulu).chain(suivants);
    noms.find(|p| !p.exists()).context("aucun nom libre")
}

/// Sous-repertoires d'un repertoire et leurs noms, dans l'ordre.
fn dossiers(dir: &Path) -> Vec<(String, PathBuf)> {
    let entrees = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut l: Vec<_> = entrees
        .filter(|e| e.path().is_dir())
        .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
        .collect();
    l.sort();
    l
}

impl IndexStore {
    /// Relit l'arborescence et reconstruit la liste des buckets. Un bucket
    /// illisible est signale et n'empeche pas d'ouvrir les autres.
    pub fn reload(&self) -> Result<()> {
        // Les index declares, puis ceux que l'API ou une ecriture a crees.
        let mut noms: Vec<String> = self.per_index.keys().cloned().collect();
        for (nom, chemin) in dossiers(&self.root) {
            if chemin.join("db").is_dir() && !self.per_index.contains_key(&nom) {
                noms.push(nom);
            }
        }
        let mut state: HashMap<String, Vec<Bucket>> = HashMap::new();
        for name in noms {
            let c = self.config_for(&name);
            for (dir, genre) in [
                (c.home_path, BucketKind::Warm),
                (c.cold_path, BucketKind::Cold),
                (c.thawed_path, BucketKind::Thawed),
            ] {
                if !dir.is_dir() {
                    continue;
                }
                std::fs::read_dir(&dir).with_context(|| format!("lecture de {}", dir.display()))?;
                for (nom, chemin) in dossiers(&dir) {
                    let buckets = state.entry(name.clone()).or_default();
                    match self.charger(&name, &nom, &chemin, genre) {
                        Ok(None) => {}
                        Ok(Some(b)) => garder_un_seul(buckets, b),
                        Err(e) => self.signaler(&name, &chemin, &e),
                    }
                }
            }
        }
        state.retain(|nom, l| !l.is_empty() || self.per_index.contains_key(nom));
        *self.state.lock().unwrap() = state;
        Ok(())
    }

    /// Ouvre le bucket d'un repertoire ; rien si ce n'en est pas un.
    fn charger(
        &self,
        index: &str,
        nom: &str,
        chemin: &Path,
        genre: BucketKind,
    ) -> Result<Option<Bucket>> {
        let connu = ["hot_", "db_", "rb_"].iter().any(|p| nom.starts_with(p));
        if nom.starts_with(TMP) || (!connu && !chemin.join("meta.json").exists()) {
            return Ok(None);
        }
        let genre = if nom.starts_with("hot_") {
            BucketKind::Hot
        } else {
            genre
        };
        let id = identifiant(nom);
        // Une copie attend que le manager la dise primaire.
        if nom.starts_with("rb_") {
            let cle = (index.to_string(), id.clone());
            self.secondaires.lock().unwrap().insert(cle);
        }
        Bucket::open(chemin, genre, id, &self.schema).map(Some)
    }

    fn signaler(&self, index: &str, chemin: &Path, e: &anyhow::Error) {
        let avant = self
            .illisibles
            .lock()
            .unwrap()
            .insert(chemin.to_path_buf(), index.to_string());
        if avant.is_none() {
            tracing::error!("bucket illisible, laisse en place : {e:#}");
        }
    }

    /// Avis sur les buckets que la recherche n'a pas pu lire.
    pub fn avis(&self, req: &SearchRequest) -> Vec<String> {
        let vise = index_vises(req);
        let l = self.illisibles.lock().unwrap();
        l.iter()
            .filter(|(_, index)| vise(index))
            .map(|(chemin, index)| {
                let nom = chemin.file_name().unwrap_or_default().to_string_lossy();
                format!(
                    "Bucket {nom} of index {index} cannot be read: search results might be incomplete."
                )
            })
            .collect()
    }

    /// Cree un bucket hot s'il n'y en a aucun. L'index existe alors meme sans
    /// evenement.
    pub fn ensure_index(&self, name: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let buckets = state.entry(name.to_string()).or_default();
        if buckets.iter().any(|b| b.kind == BucketKind::Hot) {
            return Ok(());
        }
        self.creer_hot(name, buckets, "hot_v1_").map(|_| ())
    }

    fn creer_hot(&self, name: &str, buckets: &mut Vec<Bucket>, debut: &str) -> Result<usize> {
        let c = self.config_for(name);
        // Le numero ne ressert jamais : il entre dans le nom du bucket. Le
        // disque peut porter des buckets illisibles.
        let sur_disque = [&c.home_path, &c.cold_path, &c.thawed_path]
            .into_iter()
            .flat_map(|d| dossiers(d))
            .map(|(nom, _)| numero(&identifiant(&nom)));
        let connus = buckets.iter().map(|b| numero(&b.id));
        let n = sur_disque.chain(connus).max().unwrap_or(0) + 1;
        let id = format!("{debut}{n}");
        let path = c.home_path.join(&id);
        // Tantivy exige que le repertoire du bucket existe deja.
        std::fs::create_dir_all(&path)?;
        buckets.push(Bucket::open(&path, BucketKind::Hot, id, &self.schema)?);
        Ok(buckets.len() - 1)
    }

    /// Bucket hot sans limite de temps, pour les dates qui n'ont pas leur place
    /// ailleurs.
    fn hot_de_quarantaine(&self, name: &str, buckets: &mut Vec<Bucket>) -> Result<usize> {
        if let Some(pos) = buckets.iter().position(|b| b.courant && b.quarantaine()) {
            return Ok(pos);
        }
        // Un bucket encore vide change de role plutot que de rester la.
        let vide = |b: &Bucket| b.kind == BucketKind::Hot && b.courant && b.docs == 0;
        if let Some(pos) = buckets.iter().position(vide) {
            let old = &mut buckets[pos];
            old.fermer_sans_commit();
            let id = format!("{QUARANTAINE}v1_{}", numero(&old.id));
            let target = old.path.with_file_name(&id);
            if renommer(&old.path, &target) {
                buckets.remove(pos);
                buckets.push(Bucket::open(&target, BucketKind::Hot, id, &self.schema)?);
                return Ok(buckets.len() - 1);
            }
        }
        self.creer_hot(name, buckets, &format!("{QUARANTAINE}v1_"))
    }

    /// Bucket hot ou ecrire un lot de cette etendue. Rien si le lot doit etre
    /// separe ; un evenement seul trouve toujours sa place.
    pub(super) fn placer(
        &self,
        name: &str,
        buckets: &mut Vec<Bucket>,
        e: &Etendue,
        c: &IndexConfig,
        seul: bool,
    ) -> Result<Option<usize>> {
        // Un bucket hot d'une version d'avant ne recoit plus rien.
        while let Some(pos) = buckets
            .iter()
            .position(|b| b.kind == BucketKind::Hot && !b.courant && b.docs > 0)
        {
            if let Err(e) = self.rouler(name, buckets, pos) {
                tracing::warn!("roulement de {name} remis a plus tard : {e:#}");
                break;
            }
        }
        let now = crate::time::now_millis();
        let passe = now.saturating_sub(c.quarantine_past_secs.saturating_mul(1000));
        let futur = now.saturating_add(c.quarantine_future_secs.saturating_mul(1000));
        if e.debut < passe || e.fin > futur {
            let tout = e.fin < passe || e.debut > futur;
            if !seul && !tout {
                return Ok(None);
            }
            return self.hot_de_quarantaine(name, buckets).map(Some);
        }
        let normal = |b: &Bucket| b.kind == BucketKind::Hot && b.courant && !b.quarantaine();
        let elargi = |b: &Bucket| b.end_ms.max(e.fin).saturating_sub(b.start_ms.min(e.debut));
        let duree = c.max_hot_span_secs.saturating_mul(1000);
        // Celui que ces dates etendent le moins ; un bucket vide en dernier.
        let place = buckets
            .iter()
            .enumerate()
            .filter(|(_, b)| normal(b) && elargi(b) <= duree)
            .min_by_key(|(_, b)| match b.docs {
                0 => i64::MAX,
                _ => elargi(b) - (b.end_ms - b.start_ms),
            });
        if let Some((pos, _)) = place {
            return Ok(Some(pos));
        }
        if !seul {
            return Ok(None);
        }
        if buckets.iter().filter(|b| normal(b)).count() < c.max_hot.max(1) {
            return self.creer_hot(name, buckets, "hot_v1_").map(Some);
        }
        let delaisse = buckets
            .iter()
            .enumerate()
            .filter(|(_, b)| normal(b))
            .max_by_key(|(_, b)| (b.depuis, now.saturating_sub(b.ecrit_ms)));
        if let Some((pos, b)) = delaisse {
            let vaut_la_peine = b.bytes >= TAILLE_A_ROULER.min(c.max_data_bytes / 10)
                || b.depuis >= DELAISSE
                || now.saturating_sub(b.ecrit_ms) >= JOUR_MS;
            if vaut_la_peine {
                match self.rouler(name, buckets, pos) {
                    Ok(()) => return self.creer_hot(name, buckets, "hot_v1_").map(Some),
                    Err(e) => tracing::warn!("roulement de {name} remis a plus tard : {e:#}"),
                }
            }
        }
        self.hot_de_quarantaine(name, buckets).map(Some)
    }

    /// Fait rouler les buckets hot : ils deviennent warm, un nouveau hot est
    /// cree.
    pub fn roll(&self, name: &str) -> Result<()> {
        // L'etat reste verrouille jusqu'a la reouverture : une recherche ne doit
        // pas passer pendant que le bucket n'y figure plus.
        let mut state = self.state.lock().unwrap();
        let buckets = state
            .get_mut(name)
            .ok_or_else(|| anyhow::anyhow!("index inconnu : {name}"))?;
        while let Some(pos) = buckets
            .iter()
            .position(|b| b.kind == BucketKind::Hot && b.docs > 0)
        {
            self.rouler(name, buckets, pos)?;
        }
        drop(state);
        self.ensure_index(name)
    }

    /// Fait rouler un bucket hot qui n'est pas vide. En cas d'echec, il reste
    /// hot.
    pub(super) fn rouler(&self, name: &str, buckets: &mut Vec<Bucket>, pos: usize) -> Result<()> {
        buckets[pos].close_writer(self.config.mem_budget_bytes)?;
        let old = &buckets[pos];
        // Renommage : db_<fin>_<debut>_<numero>[_<guid>], en secondes.
        let mut id = format!(
            "{}_{}_{}",
            old.end_ms.div_euclid(1000),
            old.start_ms.div_euclid(1000),
            numero(&old.id)
        );
        if let Some(guid) = &self.guid {
            id += &format!("_{guid}");
        }
        let target = old.path.with_file_name(format!("db_{id}"));
        if target.exists() || !renommer(&old.path, &target) {
            bail!("{} n'a pas pu etre renomme", old.path.display());
        }
        match Bucket::open(&target, BucketKind::Warm, id, &self.schema) {
            Ok(neuf) => {
                let cle = old.cle;
                buckets.remove(pos);
                buckets.push(Bucket { cle, ..neuf });
                Ok(())
            }
            Err(e) => {
                if !renommer(&target, &old.path) {
                    buckets.remove(pos);
                    self.signaler(name, &target, &e);
                }
                Err(e)
            }
        }
    }

    /// Applique la retention : les buckets warm en trop passent en cold, les
    /// buckets trop vieux ou qui depassent la taille de l'index sont geles.
    pub fn age_buckets(&self, name: &str) -> Result<()> {
        let now = crate::time::now_millis();
        let c = self.config_for(name);
        let (mut to_cold, mut to_freeze) = (Vec::new(), Vec::new());
        {
            let mut state = self.state.lock().unwrap();
            let Some(buckets) = state.get_mut(name) else {
                return Ok(());
            };
            // Un index qui ne recoit plus rien doit aussi perdre ses vieux
            // evenements : ils quittent d'abord leur bucket hot.
            let a_rouler = |b: &Bucket| {
                let repos = now.saturating_sub(b.ecrit_ms);
                b.kind == BucketKind::Hot
                    && b.docs > 0
                    && ((c.max_hot_idle_secs > 0 && repos / 1000 >= c.max_hot_idle_secs)
                        || (b.perime(now, &c) && repos >= JOUR_MS))
            };
            while let Some(pos) = buckets.iter().position(a_rouler) {
                if let Err(e) = self.rouler(name, buckets, pos) {
                    tracing::warn!("roulement de {name} remis a plus tard : {e:#}");
                    break;
                }
            }
            // Du plus ancien au plus recent. Un bucket restaure ne compte pas :
            // il en chasserait d'autres.
            let mut l: Vec<&Bucket> = buckets
                .iter()
                .filter(|b| b.kind != BucketKind::Thawed)
                .collect();
            let mut total: u64 = l.iter().map(|b| b.bytes).sum();
            l.retain(|b| b.kind != BucketKind::Hot);
            l.sort_by_key(|b| b.date_de_gel());
            let mut warm = l.iter().filter(|b| b.kind == BucketKind::Warm).count();
            let de = |cold: bool| {
                let l = buckets.iter().filter(|b| b.kind != BucketKind::Thawed);
                let l = l.filter(|b| (b.kind == BucketKind::Cold) == cold);
                l.map(|b| b.bytes).sum::<u64>()
            };
            let depasse = |n: u64, max: u64| max > 0 && n > max;
            let (mut home, mut cold) = (de(false), de(true));
            for b in l {
                let en_cold = b.kind == BucketKind::Cold;
                let trop =
                    total > c.max_total_bytes || (en_cold && depasse(cold, c.max_cold_bytes));
                let gele = b.perime(now, &c) || trop;
                if gele {
                    total -= b.bytes;
                    to_freeze.push(b.path.clone());
                } else if en_cold || (warm <= c.max_warm && !depasse(home, c.max_home_bytes)) {
                    continue;
                } else {
                    to_cold.push(b.path.clone());
                }
                if en_cold {
                    cold -= b.bytes;
                } else {
                    warm -= 1;
                    home -= b.bytes;
                }
            }
        }
        for from in to_cold {
            self.passer_en_cold(name, &from);
        }
        for from in to_freeze {
            self.geler(name, &from);
        }
        Ok(())
    }

    /// Ramene chaque volume sous sa taille maximale, tous index confondus : le
    /// bucket dont le dernier evenement est le plus ancien part d'abord. De
    /// warm, il passe en cold si `coldPath` est ailleurs ; sinon il est gele.
    pub fn age_volumes(&self) -> Result<()> {
        let mut limites: BTreeMap<&str, u64> = BTreeMap::new();
        for c in self.per_index.values() {
            for v in [&c.home_volume, &c.cold_volume].into_iter().flatten() {
                limites.extend(v.max_bytes.map(|max| (v.nom.as_str(), max)));
            }
        }
        for (volume, max) in limites {
            let mut total = 0;
            let mut candidats = Vec::new();
            for (nom, buckets) in self.state.lock().unwrap().iter() {
                let Some(c) = self.per_index.get(nom) else {
                    continue;
                };
                let dans = |v: &Option<Volume>| v.as_ref().is_some_and(|v| v.nom == volume);
                for b in buckets {
                    let ici = match b.kind {
                        BucketKind::Hot | BucketKind::Warm => dans(&c.home_volume),
                        BucketKind::Cold => dans(&c.cold_volume),
                        BucketKind::Thawed => false,
                    };
                    if ici {
                        total += b.bytes;
                    }
                    if ici && b.kind != BucketKind::Hot {
                        let en_cold = b.kind == BucketKind::Warm && !dans(&c.cold_volume);
                        let date = b.date_de_gel();
                        candidats.push((date, nom.clone(), b.path.clone(), b.bytes, en_cold));
                    }
                }
            }
            candidats.sort();
            for (_, nom, chemin, octets, en_cold) in candidats {
                if total <= max {
                    break;
                }
                total -= octets;
                if en_cold {
                    self.passer_en_cold(&nom, &chemin);
                } else {
                    self.geler(&nom, &chemin);
                }
            }
        }
        Ok(())
    }

    /// Applique `action` a un bucket encore present, sous le verrou.
    fn avec<T>(
        &self,
        name: &str,
        path: &Path,
        action: impl FnOnce(&mut Vec<Bucket>, usize) -> T,
    ) -> Option<T> {
        let mut state = self.state.lock().unwrap();
        let buckets = state.get_mut(name)?;
        let pos = buckets.iter().position(|b| b.path == path)?;
        Some(action(buckets, pos))
    }

    /// Le bucket reste cherchable pendant tout le deplacement ; en cas d'echec
    /// il reste en warm.
    fn passer_en_cold(&self, name: &str, from: &Path) {
        if self.en_gel(from) {
            return;
        }
        let _garde = self.transferts.read().unwrap();
        if let Err(e) = self.essayer_en_cold(name, from) {
            tracing::warn!("bucket {} reste en warm : {e:#}", from.display());
        }
    }

    fn essayer_en_cold(&self, name: &str, from: &Path) -> Result<()> {
        let c = self.config_for(name);
        std::fs::create_dir_all(&c.cold_path)?;
        if meme_dossier(&c.home_path, &c.cold_path) {
            self.avec(name, from, |l, pos| l[pos].kind = BucketKind::Cold);
            return Ok(());
        }
        let target = destination(from, &c.cold_path)?;
        let nom = target.file_name().unwrap_or_default().to_string_lossy();
        let id = identifiant(&nom);
        let remplacer = |buckets: &mut Vec<Bucket>, pos: usize| -> Result<()> {
            let neuf = Bucket::open(&target, BucketKind::Cold, id.clone(), &self.schema)?;
            let cle = buckets[pos].cle;
            buckets[pos] = Bucket { cle, ..neuf };
            Ok(())
        };
        let renomme = self.avec(name, from, |buckets, pos| {
            if !renommer(from, &target) {
                return Ok(false);
            }
            remplacer(buckets, pos)
                .inspect_err(|_| {
                    renommer(&target, from);
                })
                .map(|_| true)
        });
        // Disparu entre-temps, ou renomme : rien de plus a faire.
        if renomme.transpose()?.unwrap_or(true) {
            return Ok(());
        }
        // Un autre disque : la copie dure, la recherche lit encore l'original.
        copier(from, &target)?;
        match self.avec(name, from, remplacer) {
            Some(Ok(())) => {
                if let Err(e) = enlever(from) {
                    tracing::warn!("l'original partira plus tard : {e:#}");
                }
                Ok(())
            }
            // Supprime entre-temps, ou copie illisible.
            issue => {
                enlever(&target)?;
                issue.unwrap_or(Ok(()))
            }
        }
    }

    /// Archive un bucket dans `coldToFrozenDir`, ou le confie a
    /// `coldToFrozenScript` ; sans l'un ni l'autre, le supprime. En cas d'echec
    /// il reste cherchable et le prochain passage recommence.
    fn geler(&self, name: &str, from: &Path) {
        let _garde = self.transferts.read().unwrap();
        if let Err(e) = self.essayer_de_geler(name, from) {
            tracing::warn!("gel de {} remis a plus tard : {e:#}", from.display());
        }
    }

    fn essayer_de_geler(&self, name: &str, from: &Path) -> Result<()> {
        let c = self.config_for(name);
        let target = match (&c.frozen_dir, &c.frozen_script) {
            (Some(dir), _) => destination(from, dir)?,
            (None, Some(script)) => return self.confier(script, name, from),
            (None, None) => return self.supprimer_gele(name, from),
        };
        let renomme = self.avec(name, from, |buckets, pos| {
            let fait = renommer(from, &target);
            if fait {
                buckets.remove(pos);
            }
            fait
        });
        if renomme != Some(false) {
            return Ok(());
        }
        copier(from, &target)?;
        // Un original encore ouvert garderait sa place sans servir : il part
        // avec son bucket ou l'archive est a refaire.
        if let Err(e) = self.supprimer_gele(name, from) {
            enlever(&target)?;
            return Err(e);
        }
        Ok(())
    }

    /// Supprime un bucket, sur le disque et dans la liste. Il change d'abord de
    /// nom : ce qui en resterait n'est plus lu.
    pub(super) fn supprimer_gele(&self, name: &str, from: &Path) -> Result<()> {
        let tmp = provisoire(from);
        vider(&tmp)?;
        let parti = self.avec(name, from, |buckets, pos| {
            let fait = renommer(from, &tmp);
            if fait {
                buckets.remove(pos);
            }
            fait
        });
        if parti == Some(false) {
            bail!("bucket encore utilise");
        }
        // Le bucket n'est plus lu ; `nettoyer` finira au besoin.
        if let Err(e) = vider(&tmp) {
            tracing::debug!("{e:#}");
        }
        Ok(())
    }

    /// Efface ce que des arrets brutaux ont laisse et reprend les buckets
    /// redevenus lisibles. Reserve au serveur : une commande qui lit les memes
    /// index pendant un deplacement ne doit rien effacer.
    pub fn nettoyer(&self) {
        // Une copie en cours porte aussi un nom provisoire.
        let Ok(_garde) = self.transferts.try_write() else {
            return;
        };
        let mut noms: BTreeSet<String> = self.per_index.keys().cloned().collect();
        noms.extend(self.index_names());
        for name in noms {
            let c = self.config_for(&name);
            for dir in [&c.home_path, &c.cold_path] {
                for (nom, chemin) in dossiers(dir) {
                    if nom.starts_with(TMP) {
                        if let Err(e) = vider(&chemin) {
                            tracing::debug!("{e:#}");
                        }
                    } else if let Some(jumeau) = self.jumeau(&name, &nom, &chemin) {
                        if superflue(&chemin, &jumeau) {
                            match enlever(&chemin) {
                                Ok(()) => tracing::info!("copie {} effacee", chemin.display()),
                                Err(e) => tracing::debug!("{e:#}"),
                            }
                        }
                    }
                }
            }
        }
        let illisibles = self.illisibles.lock().unwrap().clone();
        for (chemin, index) in illisibles {
            if self.repris(&index, &chemin) {
                self.illisibles.lock().unwrap().remove(&chemin);
            }
        }
    }

    /// Bucket en service dont ce repertoire, hors service, porte le nom.
    fn jumeau(&self, index: &str, nom: &str, chemin: &Path) -> Option<PathBuf> {
        if !nom.starts_with("db_") && !nom.starts_with("rb_") {
            return None;
        }
        let state = self.state.lock().unwrap();
        let l = state.get(index)?;
        if l.iter().any(|b| b.path == chemin) {
            return None;
        }
        let meme =
            |b: &&Bucket| b.path.file_name() == chemin.file_name() && b.kind != BucketKind::Thawed;
        l.iter().find(meme).map(|b| b.path.clone())
    }

    /// Un bucket illisible l'est-il encore ?
    fn repris(&self, index: &str, chemin: &Path) -> bool {
        if !chemin.exists() {
            return true;
        }
        let nom = chemin.file_name().unwrap_or_default().to_string_lossy();
        if self.avec(index, chemin, |_, _| ()).is_some() {
            return ouvrir(chemin).is_ok();
        }
        if self.jumeau(index, &nom, chemin).is_some() {
            return false;
        }
        let c = self.config_for(index);
        let genre = match chemin.parent() {
            Some(d) if d == c.cold_path => BucketKind::Cold,
            Some(d) if d == c.thawed_path => BucketKind::Thawed,
            _ => BucketKind::Warm,
        };
        let Ok(Some(b)) = self.charger(index, &nom, chemin, genre) else {
            return false;
        };
        tracing::info!("bucket {} de nouveau lisible", chemin.display());
        let mut state = self.state.lock().unwrap();
        state.entry(index.to_string()).or_default().push(b);
        true
    }

    /// Buckets que vise une recherche.
    pub(super) fn a_chercher(&self, req: &SearchRequest) -> Result<Vec<Vise>> {
        // Les evenements recents resident dans le writer non committe : on
        // commit avant d'interroger les index.
        self.commit()?;
        let vise = index_vises(req);
        let mut names = self.index_names();
        names.retain(|n| {
            vise(n)
                && match req.genre {
                    Genre::Tous => true,
                    g => self.config_for(n).metriques == (g == Genre::Metriques),
                }
        });
        let mut buckets = Vec::new();
        let secondaires = self.secondaires.lock().unwrap();
        let state = self.state.lock().unwrap();
        for name in names {
            for b in state.get(&name).into_iter().flatten() {
                let Some(rangs) = req.part.rangs(b.cle, b.docs) else {
                    continue;
                };
                // Un bucket hors de la periode n'est pas ouvert.
                if !secondaires.contains(&(name.clone(), b.id.clone()))
                    && req.earliest.is_none_or(|t| b.end_ms >= t)
                    && req.latest.is_none_or(|t| b.start_ms <= t)
                {
                    buckets.push(Vise {
                        index: name.clone(),
                        cle: b.cle,
                        chemin: b.path.clone(),
                        fin: b.end_ms,
                        rangs,
                    });
                }
            }
        }
        Ok(buckets)
    }

    /// Ouvre un bucket vise, la ou il est maintenant : il a pu rouler ou passer
    /// en cold. `None` s'il vient d'etre gele ou s'il est illisible, ce que la
    /// recherche signalera.
    pub(super) fn ouvrir_vise(&self, v: &Vise) -> Option<Searcher> {
        let mut chemin = v.chemin.clone();
        let mut essais = 0;
        loop {
            let e = match ouvrir(&chemin) {
                Ok(s) => return Some(s),
                Err(e) => e,
            };
            // Attend aussi la fin d'un deplacement en cours.
            let actuel = {
                let state = self.state.lock().unwrap();
                let l = state.get(&v.index)?;
                l.iter().find(|b| b.cle == v.cle)?.path.clone()
            };
            if actuel != chemin {
                chemin = actuel;
            } else if essais < 3 {
                essais += 1;
                std::thread::sleep(std::time::Duration::from_millis(20 * essais));
            } else {
                self.signaler(&v.index, &chemin, &e);
                return None;
            }
        }
    }
}

fn ouvrir(chemin: &Path) -> Result<Searcher> {
    let index = Index::open_in_dir(chemin)
        .with_context(|| format!("ouverture de l'index {}", chemin.display()))?;
    let lecteur: tantivy::IndexReader = index
        .reader_builder()
        .reload_policy(ReloadPolicy::Manual)
        .try_into()?;
    Ok(lecteur.searcher())
}

/// Index qu'une demande vise et a le droit de lire.
pub(super) fn index_vises(req: &SearchRequest) -> impl Fn(&str) -> bool {
    let ens = |l: &[String]| l.iter().cloned().collect::<BTreeSet<_>>();
    let mut demandes = ens(&req.indexes);
    if demandes.is_empty() {
        demandes.insert("*".into());
    }
    let (permis, interdits) = (ens(&req.permis), ens(&req.interdits));
    move |n| {
        crate::auth::index_permis(&demandes, n)
            && (permis.is_empty() || crate::auth::index_permis(&permis, n))
            && !crate::auth::index_permis(&interdits, n)
    }
}

/// Un passage en cold interrompu laisse le bucket dans les deux repertoires :
/// un seul sert. A contenu egal, l'original, qui part en dernier.
fn garder_un_seul(buckets: &mut Vec<Bucket>, b: Bucket) {
    let double = |a: &Bucket| {
        a.kind == BucketKind::Warm
            && b.kind == BucketKind::Cold
            && a.path.file_name() == b.path.file_name()
    };
    if let Some(pos) = buckets.iter().position(double) {
        let warm = &buckets[pos];
        if meme_dossier(&warm.path, &b.path) || contenue(&b.path, &warm.path) {
            return;
        }
        if contenue(&warm.path, &b.path) {
            buckets[pos] = b;
            return;
        }
    }
    buckets.push(b);
}

#[cfg(test)]
mod tests {
    use super::super::tests::{compter, event_at, test_dir};
    use super::*;

    /// Un magasin neuf, `main` regle par `regler`.
    fn magasin(nom: &str, regler: impl FnOnce(&mut IndexConfig)) -> IndexStore {
        let dir = test_dir(nom);
        let _ = std::fs::remove_dir_all(&dir);
        rouvrir(nom, regler)
    }

    fn rouvrir(nom: &str, regler: impl FnOnce(&mut IndexConfig)) -> IndexStore {
        let dir = test_dir(nom);
        let mut c = IndexConfig::defaut("main", &dir);
        regler(&mut c);
        let l = HashMap::from([("main".to_string(), c)]);
        IndexStore::open_with(&dir, BucketConfig::default(), l).unwrap()
    }

    /// Des buckets warm d'un evenement chacun, vieux de `jours`.
    fn anciens(store: &IndexStore, jours: &[i64]) {
        let now = crate::time::now_millis();
        for j in jours {
            let e = event_at(&format!("j{j}"), now - j * JOUR_MS);
            store.write_event("main", &e).unwrap();
            store.roll("main").unwrap();
        }
    }

    fn etats(store: &IndexStore) -> Vec<&'static str> {
        let l = store.bucket_summary("main").into_iter();
        let mut l: Vec<_> = l.filter(|b| b.4 > 0).map(|b| b.1).collect();
        l.sort_unstable();
        l
    }

    fn noms(dir: &Path) -> Vec<String> {
        dossiers(dir).into_iter().map(|d| d.0).collect()
    }

    fn copie_brute(de: &Path, vers: &Path) {
        std::fs::create_dir_all(vers).unwrap();
        for f in std::fs::read_dir(de).unwrap().flatten() {
            std::fs::copy(f.path(), vers.join(f.file_name())).unwrap();
        }
    }

    fn sur_deux_disques<T>(action: impl FnOnce() -> T) -> T {
        AUTRE_DISQUE.set(true);
        let r = action();
        AUTRE_DISQUE.set(false);
        r
    }

    #[test]
    fn une_archive_restauree_ne_chasse_aucun_bucket() {
        let store = magasin("cycle-restaure", |_| {});
        anciens(&store, &[3, 2, 1]);
        let occupe = store.taille("main");
        // La limite suffit aux trois buckets, pas a l'archive en plus.
        let limite = |c: &mut IndexConfig| c.max_total_bytes = occupe + 1000;
        let warm = store.immutable_buckets()[0].2.clone();
        drop(store);
        let thawed = test_dir("cycle-restaure").join("main/thaweddb");
        for n in 0..3 {
            copie_brute(&warm, &thawed.join(format!("db_2_1_{}", 90 + n)));
        }
        let store = rouvrir("cycle-restaure", limite);
        store.age_buckets("main").unwrap();
        assert_eq!(
            etats(&store),
            ["thawed", "thawed", "thawed", "warm", "warm", "warm"]
        );
    }

    #[test]
    fn des_dates_melangees_ne_font_pas_une_foule_de_buckets() {
        let store = magasin("cycle-melange", |_| {});
        let now = crate::time::now_millis();
        // Vif et vieux en alternance, puis six epoques, plus que de buckets hot.
        let l: Vec<Event> = (0..300)
            .map(|i| {
                let age = if i < 100 { i % 2 * 200 } else { i % 6 * 120 };
                event_at(&format!("n{i}"), now - age * JOUR_MS - i)
            })
            .collect();
        store.write(&l[..100]).unwrap();
        assert_eq!(etats(&store), ["hot", "hot"]);
        store.write(&l[100..]).unwrap();
        assert_eq!(etats(&store), ["hot"; 4], "trois et la quarantaine");
        assert_eq!(compter(&store), 300);
        for b in store.state.lock().unwrap()["main"].iter() {
            assert!(b.quarantaine() || b.end_ms - b.start_ms <= 90 * JOUR_MS);
        }
        // Tout se relit au redemarrage, chaque bucket dans son role.
        drop(store);
        let store = rouvrir("cycle-melange", |_| {});
        store.write(&l).unwrap();
        assert_eq!(etats(&store), ["hot"; 4]);
        assert_eq!(compter(&store), 600);
        store.roll("main").unwrap();
        assert_eq!(etats(&store), ["warm"; 4]);
        assert_eq!(compter(&store), 600);
    }

    #[test]
    fn un_bucket_hot_delaisse_cede_sa_place() {
        let store = magasin("cycle-delaisse", |c| c.max_hot = 1);
        let now = crate::time::now_millis();
        let ecrire = |age: i64| {
            let e = event_at("x", now - age * JOUR_MS);
            store.write_event("main", &e).unwrap();
        };
        ecrire(300);
        ecrire(100);
        assert_eq!(etats(&store), ["hot", "hot"], "trop petit : quarantaine");
        for b in store.state.lock().unwrap().get_mut("main").unwrap() {
            b.ecrit_ms -= 2 * JOUR_MS;
        }
        ecrire(0);
        assert_eq!(etats(&store), ["hot", "hot", "warm"]);
        assert_eq!(compter(&store), 3);
    }

    #[test]
    fn une_date_aberrante_ne_retient_pas_les_vieux_evenements() {
        let store = magasin("cycle-futur", |c| c.frozen_secs = 10 * 86_400);
        let now = crate::time::now_millis();
        for (raw, t) in [("vieux", now - 5 * JOUR_MS), ("futur", now + 900 * JOUR_MS)] {
            store.write_event("main", &event_at(raw, t)).unwrap();
        }
        assert_eq!(etats(&store), ["hot", "hot"], "a part des dates normales");
        store.roll("main").unwrap();
        store.age_buckets("main").unwrap();
        assert_eq!(compter(&store), 2);
        // Dix jours apres la derniere ecriture, plus rien ne reste.
        for b in store.state.lock().unwrap().get_mut("main").unwrap() {
            b.ecrit_ms -= 11 * JOUR_MS;
            b.end_ms = b.end_ms.max(now);
        }
        store.age_buckets("main").unwrap();
        assert_eq!(compter(&store), 0);
    }

    #[test]
    fn un_index_calme_perd_aussi_ses_vieux_evenements() {
        let store = magasin("cycle-calme", |c| c.frozen_secs = 10 * 86_400);
        let now = crate::time::now_millis();
        let e = event_at("vieux", now - 20 * JOUR_MS);
        store.write_event("main", &e).unwrap();
        store.age_buckets("main").unwrap();
        assert_eq!(compter(&store), 1, "une reprise de vieux fichiers continue");
        store.state.lock().unwrap().get_mut("main").unwrap()[0].ecrit_ms -= 2 * JOUR_MS;
        store.age_buckets("main").unwrap();
        assert_eq!(compter(&store), 0);
        assert!(noms(&test_dir("cycle-calme").join("main/db")).is_empty());
        // Sans evenement perime, seul `maxHotIdleSecs` fait rouler.
        let store = magasin("cycle-calme", |c| c.max_hot_idle_secs = 60);
        store.write_event("main", &event_at("x", now)).unwrap();
        store.age_buckets("main").unwrap();
        assert_eq!(etats(&store), ["hot"]);
        store.state.lock().unwrap().get_mut("main").unwrap()[0].ecrit_ms -= 61_000;
        store.age_buckets("main").unwrap();
        assert_eq!(etats(&store), ["warm"]);
    }

    #[test]
    fn un_passage_en_cold_vers_un_autre_disque_garde_tout() {
        let nom = "cycle-disques";
        let store = magasin(nom, |c| c.max_warm = 0);
        anciens(&store, &[2, 1]);
        let vises = store.a_chercher(&SearchRequest::default()).unwrap();
        sur_deux_disques(|| store.age_buckets("main").unwrap());
        assert_eq!(etats(&store), ["cold", "cold"]);
        assert_eq!(compter(&store), 2);
        // Une recherche deja lancee suit les buckets la ou ils sont partis.
        let lus = vises
            .iter()
            .map(|v| store.ouvrir_vise(v).unwrap().num_docs());
        assert_eq!(lus.sum::<u64>(), 2);
        let base = test_dir(nom).join("main");
        assert_eq!(noms(&base.join("db")).len(), 1, "le bucket hot vide");
        assert!(noms(&base.join("colddb"))
            .iter()
            .all(|n| n.starts_with("db_")));
        drop(store);
        assert_eq!(compter(&rouvrir(nom, |_| {})), 2);
    }

    #[test]
    fn un_arret_pendant_un_deplacement_ne_perd_ni_ne_double_rien() {
        let nom = "cycle-arret";
        let store = magasin(nom, |_| {});
        anciens(&store, &[3, 2, 1]);
        let warm: Vec<PathBuf> = store.immutable_buckets().into_iter().map(|b| b.2).collect();
        drop(store);
        let cold = test_dir(nom).join("main/colddb");
        let vers = |i: usize| cold.join(warm[i].file_name().unwrap());
        // 0 : copie finie, original encore la. 1 : copie coupee, comme en
        // laissait la version d'avant. 2 : copie en cours.
        copie_brute(&warm[0], &vers(0));
        copie_brute(&warm[1], &vers(1));
        for f in std::fs::read_dir(vers(1)).unwrap().flatten() {
            if f.file_name() != "meta.json" {
                let n = f.metadata().unwrap().len();
                let f = File::options().write(true).open(f.path()).unwrap();
                f.set_len(n / 2).unwrap();
            }
        }
        copie_brute(&warm[2], &provisoire(&vers(2)));
        let store = rouvrir(nom, |_| {});
        assert_eq!(compter(&store), 3);
        assert_eq!(noms(&cold).len(), 3, "ouvrir n'efface rien");
        store.nettoyer();
        assert_eq!(noms(&cold), [""; 0]);
        assert_eq!(compter(&store), 3);
        assert!(store.avis(&SearchRequest::default()).is_empty());
        drop(store);
        let store = rouvrir(nom, |c| c.max_warm = 0);
        store.age_buckets("main").unwrap();
        assert_eq!(etats(&store), ["cold"; 3]);
        assert_eq!(compter(&store), 3);
    }

    #[test]
    fn un_original_abime_laisse_la_place_a_sa_copie() {
        let nom = "cycle-original";
        let store = magasin(nom, |_| {});
        anciens(&store, &[1]);
        let warm = store.immutable_buckets()[0].2.clone();
        drop(store);
        // Un arret pendant la suppression de l'original.
        let copie = test_dir(nom)
            .join("main/colddb")
            .join(warm.file_name().unwrap());
        copie_brute(&warm, &copie);
        let f = std::fs::read_dir(&warm)
            .unwrap()
            .flatten()
            .map(|f| f.path());
        let store_file = f
            .into_iter()
            .find(|f| f.extension().is_some_and(|x| x == "store"));
        std::fs::remove_file(store_file.unwrap()).unwrap();
        let store = rouvrir(nom, |_| {});
        assert_eq!(etats(&store), ["cold"]);
        store.nettoyer();
        assert!(!warm.exists() && copie.exists());
        assert!(store.avis(&SearchRequest::default()).is_empty());
        assert_eq!(compter(&store), 1);
    }

    #[test]
    fn un_bucket_illisible_est_signale_sans_bloquer_les_autres() {
        let nom = "cycle-illisible";
        let store = magasin(nom, |_| {});
        anciens(&store, &[2, 1]);
        let warm = store.immutable_buckets()[0].2.clone();
        drop(store);
        let meta = std::fs::read(warm.join("meta.json")).unwrap();
        std::fs::write(warm.join("meta.json"), &meta[..10]).unwrap();
        let store = rouvrir(nom, |_| {});
        assert_eq!(compter(&store), 1);
        let demande = |index: &str| SearchRequest {
            indexes: vec![index.into()],
            ..Default::default()
        };
        assert_eq!(store.avis(&demande("main")).len(), 1);
        assert!(store.avis(&demande("autre")).is_empty());
        store.nettoyer();
        assert!(warm.exists(), "jamais efface");
        // Repare, il revient sans redemarrage.
        std::fs::write(warm.join("meta.json"), &meta).unwrap();
        store.nettoyer();
        assert!(store.avis(&demande("main")).is_empty());
        assert_eq!(compter(&store), 2);
        // Abime en marche : la recherche continue et le dit.
        std::fs::write(warm.join("meta.json"), &meta[..10]).unwrap();
        assert_eq!(compter(&store), 1);
        assert_eq!(store.avis(&demande("main")).len(), 1);
        std::fs::write(warm.join("meta.json"), &meta).unwrap();
        store.nettoyer();
        assert_eq!(compter(&store), 2);
        assert!(store.avis(&demande("main")).is_empty());
    }

    #[test]
    fn un_gel_manque_garde_le_bucket_cherchable() {
        let nom = "cycle-gel";
        let gel = test_dir(nom).join("gel");
        let regler = |c: &mut IndexConfig| {
            c.frozen_secs = 86_400;
            c.frozen_dir = Some(gel.clone());
        };
        let store = magasin(nom, regler);
        anciens(&store, &[5]);
        // Un fichier tient la place du dossier d'archives.
        std::fs::write(&gel, "x").unwrap();
        store.age_buckets("main").unwrap();
        assert_eq!(compter(&store), 1);
        std::fs::remove_file(&gel).unwrap();
        // Un autre bucket porte deja ce nom dans l'archive : il reste entier.
        let warm = store.immutable_buckets()[0].2.clone();
        let nom_warm = warm.file_name().unwrap().to_string_lossy().to_string();
        std::fs::create_dir_all(gel.join(&nom_warm)).unwrap();
        std::fs::write(gel.join(&nom_warm).join("autre"), "y").unwrap();
        sur_deux_disques(|| store.age_buckets("main").unwrap());
        assert_eq!(compter(&store), 0);
        assert!(!warm.exists());
        let second = format!("{nom_warm}-2");
        assert_eq!(noms(&gel), [nom_warm.clone(), second.clone()]);
        assert_eq!(
            std::fs::read(gel.join(&nom_warm).join("autre")).unwrap(),
            b"y"
        );
        // L'archive se restaure.
        copie_brute(
            &gel.join(&second),
            &test_dir(nom).join("main/thaweddb").join(&second),
        );
        drop(store);
        let store = rouvrir(nom, regler);
        assert_eq!(etats(&store), ["thawed"]);
        store.age_buckets("main").unwrap();
        assert_eq!(compter(&store), 1);
    }

    #[test]
    fn chaque_emplacement_a_sa_taille() {
        let nom = "cycle-tailles";
        let store = magasin(nom, |_| {});
        anciens(&store, &[5, 4, 3, 2, 1]);
        let un = store.taille("main") / 5;
        drop(store);
        // Deux buckets et demi en warm, un et demi en cold.
        let store = rouvrir(nom, |c| {
            c.max_home_bytes = un * 5 / 2;
            c.max_cold_bytes = un * 3 / 2;
        });
        store.age_buckets("main").unwrap();
        assert_eq!(etats(&store), ["cold", "cold", "cold", "warm", "warm"]);
        store.age_buckets("main").unwrap();
        assert_eq!(etats(&store), ["cold", "warm", "warm"]);
        let restent = store.bucket_summary("main").into_iter().filter(|b| b.4 > 0);
        let plus_vieux = restent.map(|b| b.2).min().unwrap();
        let age = crate::time::now_millis() - plus_vieux;
        assert_eq!(age / JOUR_MS, 3, "les plus anciens partent");
        store.age_buckets("main").unwrap();
        assert_eq!(etats(&store).len(), 3);
    }

    /// Un programme d'archivage dans `$SPLUNK_HOME/bin`.
    fn programme(home: &Path, windows: &str, unix: &str) -> ScriptDeGel {
        let (nom, texte) = match cfg!(windows) {
            true => ("gel.bat", format!("@echo off\r\n{windows}\r\n")),
            false => ("gel.sh", format!("#!/bin/sh\n{unix}\n")),
        };
        let f = home.join("bin").join(nom);
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::write(&f, texte).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        ScriptDeGel {
            commande: format!("\"$SPLUNK_HOME/bin/{nom}\""),
            home: home.to_path_buf(),
            etc: home.join("etc"),
        }
    }

    fn attendre_les_gels(store: &IndexStore, fini: impl Fn() -> bool) {
        let debut = std::time::Instant::now();
        while !fini() {
            assert!(debut.elapsed().as_secs() < 20);
            std::thread::sleep(std::time::Duration::from_millis(50));
            store.suivre_les_gels();
        }
    }

    #[test]
    fn un_script_archive_avant_la_suppression() {
        let nom = "cycle-script";
        let home = std::path::absolute(test_dir("cycle-script-home")).unwrap();
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("gel")).unwrap();
        let script = programme(
            &home,
            "xcopy /E /I /Q /Y %1 \"%SPLUNK_HOME%\\gel\\%~nx1\" >nul",
            "cp -r \"$1\" \"$SPLUNK_HOME/gel/\"",
        );
        let store = magasin(nom, |c| {
            c.frozen_secs = 86_400;
            c.frozen_script = Some(script);
        });
        anciens(&store, &[6, 5, 4, 3, 2]);
        store.age_buckets("main").unwrap();
        // Trois a la fois, et tout se cherche encore.
        assert_eq!(store.gels.lock().unwrap().len(), 3);
        assert_eq!(compter(&store), 5);
        store.age_buckets("main").unwrap();
        attendre_les_gels(&store, || {
            store.age_buckets("main").unwrap();
            compter(&store) == 0
        });
        assert!(store.gels.lock().unwrap().is_empty());
        let l = noms(&home.join("gel"));
        assert_eq!(l.len(), 5);
        assert!(home.join("gel").join(&l[0]).join("meta.json").is_file());
    }

    #[test]
    fn un_script_en_echec_ne_perd_rien() {
        let nom = "cycle-script-rate";
        let home = std::path::absolute(test_dir("cycle-script-rate-home")).unwrap();
        let rate = programme(&home, "exit /b 3", "exit 3");
        let absent = |commande: &str| ScriptDeGel {
            commande: commande.into(),
            ..rate.clone()
        };
        std::fs::write(home.join("ailleurs.sh"), "").unwrap();
        for script in [
            rate.clone(),
            absent("$SPLUNK_HOME/bin/absent.sh"),
            absent("$SPLUNK_HOME/ailleurs.sh"),
            absent("sh -c true"),
            absent("\"\""),
        ] {
            let store = magasin(nom, |c| {
                c.frozen_secs = 86_400;
                c.frozen_script = Some(script.clone());
            });
            anciens(&store, &[5]);
            store.age_buckets("main").unwrap();
            let rates = || {
                let l = store.gels.lock().unwrap();
                l.values().all(|g| matches!(g, gel::Gel::Rate(_)))
            };
            attendre_les_gels(&store, rates);
            store.age_buckets("main").unwrap();
            assert!(rates(), "pas de reprise immediate");
            assert_eq!(compter(&store), 1, "{}", script.commande);
        }
    }

    #[test]
    fn home_et_cold_au_meme_endroit_ne_se_detruisent_pas() {
        let nom = "cycle-meme";
        let meme = |c: &mut IndexConfig| {
            c.cold_path = c.home_path.parent().unwrap().join("autre/../db");
            c.max_warm = 0;
        };
        std::fs::create_dir_all(test_dir(nom)).unwrap();
        let store = magasin(nom, |_| {});
        anciens(&store, &[2, 1]);
        drop(store);
        std::fs::create_dir_all(test_dir(nom).join("main/autre")).unwrap();
        let store = rouvrir(nom, meme);
        for _ in 0..2 {
            store.nettoyer();
            store.age_buckets("main").unwrap();
            assert_eq!(compter(&store), 2);
        }
        assert_eq!(etats(&store), ["cold", "cold"]);
        drop(store);
        assert!(noms(&test_dir(nom).join("main/db"))
            .iter()
            .all(|n| !n.contains('-')));
        assert_eq!(compter(&rouvrir(nom, |_| {})), 2);
    }
}

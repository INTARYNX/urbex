//! Roles d'un cluster d'indexeurs : manager, pairs et search heads.
//!
//! Comme chez Splunk :
//! - le **manager** ne detient pas de donnees. Il connait les pairs par leurs
//!   battements, decide des copies manquantes (`replication_factor`) et
//!   designe pour chaque bucket la copie primaire ;
//! - un **pair** indexe, fait rouler ses buckets et les copie vers les pairs
//!   que le manager designe. Il ne repond a une recherche que pour ses copies
//!   primaires : aucun evenement n'est compte deux fois ;
//! - un **search head** demande au manager la liste des pairs, puis les
//!   interroge tous.

use crate::backend::{Compte, DemandeDeComptes, InfoBucket, SearchRequest};
use crate::config::ConfFile;
use crate::http::HttpClient;
use crate::index::{est_un_resume, EtendueDesResumes};
use crate::langage::resumes::{DemandeDeResumes, GroupesDeResumes};
use crate::tls::Confiance;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Signature des archives de bucket.
const MAGIC: &[u8; 5] = b"UPAK1";

/// Role du noeud (`mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Disabled,
    Manager,
    Peer,
    SearchHead,
}

/// Configuration du cluster (server.conf, [clustering]).
#[derive(Debug, Clone, Default)]
pub struct ClusterConfig {
    pub mode: Mode,
    pub manager_uri: String,
    /// Nombre de copies d'un bucket dans le cluster, original compris.
    pub replication_factor: usize,
    pub search_factor: usize,
    /// Secret partage des noeuds (`pass4SymmKey`).
    pub secret: Option<String>,
    /// Secondes entre deux battements.
    pub heartbeat_period: u64,
    /// Secondes sans battement avant de declarer un pair absent.
    pub heartbeat_timeout: i64,
    /// Adresse `hote:port` que le pair annonce aux search heads.
    pub adresse: Option<String>,
}

impl ClusterConfig {
    /// Lit `[clustering]` ; les anciens noms `master`, `slave` et
    /// `master_uri` restent acceptes, comme chez Splunk.
    pub fn lire(server: &ConfFile) -> Result<ClusterConfig> {
        let v = |cle: &str| {
            server
                .get("clustering", cle)
                .map(str::trim)
                .filter(|v| !v.is_empty())
        };
        let mode = match v("mode").unwrap_or("disabled") {
            "disabled" => Mode::Disabled,
            "manager" | "master" => Mode::Manager,
            "peer" | "slave" => Mode::Peer,
            "searchhead" => Mode::SearchHead,
            autre => bail!("server.conf [clustering] : mode inconnu '{autre}'"),
        };
        let nombre = |cle: &str, defaut: u64| -> Result<u64> {
            v(cle).map_or(Ok(defaut), |n| {
                n.parse()
                    .map_err(|_| anyhow!("server.conf [clustering] : {cle} invalide '{n}'"))
            })
        };
        let c = ClusterConfig {
            mode,
            manager_uri: v("manager_uri")
                .or(v("master_uri"))
                .unwrap_or_default()
                .to_string(),
            replication_factor: nombre("replication_factor", 3)? as usize,
            search_factor: nombre("search_factor", 2)? as usize,
            secret: v("pass4SymmKey")
                .or(server.get("general", "pass4SymmKey"))
                .map(str::to_string)
                .filter(|s| !s.is_empty()),
            heartbeat_period: nombre("heartbeat_period", 1)?.max(1),
            heartbeat_timeout: nombre("heartbeat_timeout", 60)? as i64,
            adresse: v("register_search_address").map(str::to_string),
        };
        if matches!(mode, Mode::Peer | Mode::SearchHead) && c.manager_uri.is_empty() {
            bail!("server.conf [clustering] : manager_uri est obligatoire dans ce mode");
        }
        if mode != Mode::Disabled && c.secret.is_none() {
            bail!("server.conf [clustering] : pass4SymmKey est obligatoire");
        }
        if mode == Mode::Manager && c.search_factor > c.replication_factor {
            bail!("server.conf [clustering] : search_factor depasse replication_factor");
        }
        Ok(c)
    }
}

/// Un bucket : index et identifiant, le meme sur tous les pairs.
pub type Cle = (String, String);

/// Ce qu'un pair dit au manager a chaque battement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Battement {
    pub guid: String,
    pub nom: String,
    /// Adresse de gestion : `https://hote:port`. Un hote vide est complete
    /// par l'adresse d'ou vient l'appel.
    pub uri: String,
    /// Buckets immuables que le pair detient.
    pub buckets: Vec<Cle>,
}

/// Copie demandee a un pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Copie {
    pub bucket: Cle,
    pub vers: Vec<String>,
}

/// Ce que le manager repond.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Consignes {
    /// Copies que le pair ne doit pas chercher : une autre est primaire.
    pub secondaires: Vec<Cle>,
    pub copies: Vec<Copie>,
}

/// Un pair connu du manager.
#[derive(Debug, Clone, Serialize)]
pub struct Pair {
    pub nom: String,
    pub uri: String,
    pub buckets: Vec<Cle>,
    pub vu_ms: i64,
}

/// Duree pendant laquelle une copie demandee n'est pas redemandee.
const ATTENTE_COPIE_MS: i64 = 60_000;

/// Etat du manager.
#[derive(Debug, Default)]
pub struct Registre {
    pairs: Mutex<BTreeMap<String, Pair>>,
    demandees: Mutex<HashMap<(Cle, String), i64>>,
}

impl Registre {
    /// Pairs vus recemment, par guid.
    pub fn actifs(&self, config: &ClusterConfig, ms: i64) -> BTreeMap<String, Pair> {
        let mut p = self.pairs.lock().unwrap().clone();
        p.retain(|_, p| ms - p.vu_ms <= config.heartbeat_timeout * 1000);
        p
    }

    pub fn tous(&self) -> BTreeMap<String, Pair> {
        self.pairs.lock().unwrap().clone()
    }

    /// Enregistre un battement et rend les consignes du pair.
    pub fn battre(&self, config: &ClusterConfig, b: Battement, ms: i64) -> Consignes {
        self.pairs.lock().unwrap().insert(
            b.guid.clone(),
            Pair {
                nom: b.nom,
                uri: b.uri,
                buckets: b.buckets.clone(),
                vu_ms: ms,
            },
        );
        let actifs = self.actifs(config, ms);
        let mut detenteurs: HashMap<&Cle, Vec<&String>> = HashMap::new();
        for (guid, p) in &actifs {
            for c in &p.buckets {
                detenteurs.entry(c).or_default().push(guid);
            }
        }
        let mut demandees = self.demandees.lock().unwrap();
        demandees.retain(|_, t| ms - *t < ATTENTE_COPIE_MS);
        let mut consignes = Consignes::default();
        for cle in &b.buckets {
            // L'original est primaire tant que son pair repond.
            let rang = |g: &String| (!cle.1.ends_with(g.as_str()), score(&cle.1, g));
            let ont = &detenteurs[cle];
            if ont.iter().min_by_key(|g| rang(g)) != Some(&&b.guid) {
                consignes.secondaires.push(cle.clone());
                continue;
            }
            let mut libres: Vec<&String> = actifs.keys().filter(|g| !ont.contains(g)).collect();
            libres.sort_by_key(|g| rang(g));
            let manquantes = config.replication_factor.saturating_sub(ont.len());
            let vers: Vec<String> = libres
                .into_iter()
                .take(manquantes)
                .filter(|g| demandees.insert((cle.clone(), g.to_string()), ms).is_none())
                .map(|g| actifs[g].uri.clone())
                .collect();
            if !vers.is_empty() {
                consignes.copies.push(Copie {
                    bucket: cle.clone(),
                    vers,
                });
            }
        }
        consignes
    }

    /// Oublie les copies demandees d'un bucket, pour les redemander.
    pub fn relancer(&self) {
        self.demandees.lock().unwrap().clear();
    }
}

/// Archive un repertoire dans un conteneur compact.
pub fn pack_dir(dir: &Path) -> Result<Vec<u8>> {
    let mut files = Vec::new();
    collect_files(dir, dir, &mut files)?;
    files.sort();

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(files.len() as u32).to_be_bytes());
    for rel in files {
        let name = rel.to_string_lossy().to_string();
        if name.len() > u16::MAX as usize {
            bail!("nom de fichier trop long pour l'archive : {name}");
        }
        let content = std::fs::read(dir.join(&rel))?;
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(content.len() as u64).to_be_bytes());
        out.extend_from_slice(&content);
    }
    Ok(out)
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else if path.is_file()
            // Chaque pair refait les siens.
            && !path.file_name().is_some_and(|n| est_un_resume(&n.to_string_lossy()))
        {
            out.push(path.strip_prefix(root)?.to_path_buf());
        }
    }
    Ok(())
}

/// Decompresse une archive dans un repertoire.
pub fn unpack_dir(bytes: &[u8], dest: &Path) -> Result<()> {
    if bytes.len() < 10 || &bytes[..5] != MAGIC {
        bail!("archive de bucket invalide");
    }
    let mut pos = 5usize;
    let count = read_u32(bytes, &mut pos)? as usize;
    std::fs::create_dir_all(dest)?;
    for _ in 0..count {
        let name_len = read_u16(bytes, &mut pos)? as usize;
        let name = std::str::from_utf8(
            bytes
                .get(pos..pos + name_len)
                .ok_or_else(|| anyhow!("archive tronquee"))?,
        )?
        .to_string();
        pos += name_len;
        let size = read_u64(bytes, &mut pos)?;
        let size = usize::try_from(size).map_err(|_| anyhow!("archive tronquee"))?;
        let fin = pos
            .checked_add(size)
            .ok_or_else(|| anyhow!("archive tronquee"))?;
        let content = bytes
            .get(pos..fin)
            .ok_or_else(|| anyhow!("archive tronquee"))?;
        pos = fin;
        // On refuse les chemins qui sortent du repertoire de destination :
        // chaque composante doit etre un nom simple (ni « .. », ni racine,
        // ni prefixe de lecteur). Un simple starts_with ne suffirait pas :
        // « dest/../ailleurs » commence bien par « dest » une fois compare
        // composante par composante.
        let nom_path = Path::new(&name);
        if name.is_empty()
            || !nom_path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            bail!("chemin invalide dans l'archive : {name}");
        }
        let path = dest.join(nom_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, content)?;
    }
    Ok(())
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32> {
    let slice = bytes
        .get(*pos..*pos + 4)
        .ok_or_else(|| anyhow!("archive tronquee"))?;
    *pos += 4;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Result<u16> {
    let slice = bytes
        .get(*pos..*pos + 2)
        .ok_or_else(|| anyhow!("archive tronquee"))?;
    *pos += 2;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let slice = bytes
        .get(*pos..*pos + 8)
        .ok_or_else(|| anyhow!("archive tronquee"))?;
    *pos += 8;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Ok(u64::from_be_bytes(buf))
}

/// Hachage FNV-1a 64 bits, stable entre processus et plates-formes.
pub(crate) fn hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Score de placement d'un pair pour un bucket.
fn score(bucket: &str, guid: &str) -> u64 {
    hash64(format!("{bucket}\0{guid}").as_bytes())
}

/// Client d'un autre noeud, qui s'identifie par le secret partage.
#[derive(Debug, Clone, Default)]
pub struct Reseau {
    pub secret: Option<String>,
    pub confiance: Confiance,
}

impl Reseau {
    fn client(&self, uri: &str) -> Result<HttpClient> {
        Ok(HttpClient::from_url(uri)?
            .with_token(self.secret.clone())
            .with_confiance(&self.confiance))
    }

    fn json<T: serde::de::DeserializeOwned>(
        &self,
        uri: &str,
        chemin: &str,
        corps: &impl Serialize,
    ) -> Result<T> {
        let r = self
            .client(uri)?
            .post_json(chemin, &serde_json::to_string(corps)?)?;
        if !(200..300).contains(&r.status) {
            bail!("{uri}{chemin} repond {} : {}", r.status, r.body_text());
        }
        Ok(serde_json::from_slice(&r.body)?)
    }

    /// Annonce un pair au manager.
    pub fn battre(&self, manager: &str, b: &Battement) -> Result<Consignes> {
        self.json(manager, "/services/cluster/manager/peers", b)
    }

    /// Adresses des pairs que le manager juge presents.
    pub fn pairs(&self, manager: &str) -> Result<Vec<String>> {
        self.json(manager, "/services/cluster/manager/generation", &())
    }

    /// Evenements d'un indexeur pour une recherche.
    pub fn chercher(&self, uri: &str, r: &SearchRequest) -> Result<Vec<crate::event::Event>> {
        self.json(uri, "/services/streams/search", r)
    }

    /// Buckets d'un indexeur, pour `dbinspect`.
    pub fn buckets(&self, uri: &str, r: &SearchRequest, examiner: bool) -> Result<Vec<InfoBucket>> {
        self.json(uri, "/services/streams/buckets", &(r, examiner))
    }

    /// Comptes d'un indexeur ; `None` s'il ne sait pas les donner.
    pub fn compter(&self, uri: &str, d: &DemandeDeComptes) -> Result<Option<Vec<Compte>>> {
        self.json(uri, "/services/streams/count", d)
    }

    /// Ce que rendent les resumes d'un indexeur ; `None` s'il est trop ancien
    /// pour en tenir.
    pub fn resumes(&self, uri: &str, d: &DemandeDeResumes) -> Result<Option<GroupesDeResumes>> {
        let chemin = "/services/streams/summaries";
        let r = self
            .client(uri)?
            .post_json(chemin, &serde_json::to_string(d)?)?;
        match r.status {
            404 => Ok(None),
            200..300 => GroupesDeResumes::relire(&r.body).map(Some),
            s => bail!("{uri}{chemin} repond {s} : {}", r.body_text()),
        }
    }

    /// Etendue des resumes d'un indexeur, pour chaque data model demande.
    pub fn etendues(
        &self,
        uri: &str,
        cibles: &[(SearchRequest, String)],
    ) -> Result<Vec<EtendueDesResumes>> {
        self.json(uri, "/services/streams/summaries/extent", &cibles)
    }

    /// Confie un paquet de connaissances a un indexeur, s'il ne l'a pas deja.
    /// Sans paquet, il oublie l'ancien.
    pub fn confier(&self, uri: &str, guid: &str, paquet: Option<&(String, Vec<u8>)>) -> Result<()> {
        let empreinte = paquet.map_or("none", |p| &p.0);
        let chemin = format!("/services/streams/bundle/{guid}/{empreinte}");
        let connu: bool = self.json(uri, &chemin, &())?;
        if let Some((_, octets)) = paquet.filter(|_| !connu) {
            let r = self.client(uri)?.put(&chemin, octets)?;
            if !(200..300).contains(&r.status) {
                bail!("{uri} refuse le paquet ({}) : {}", r.status, r.body_text());
            }
            tracing::info!("data models confies a {uri} ({} octets)", octets.len());
        }
        Ok(())
    }

    /// Copie un bucket vers un pair.
    pub fn envoyer(&self, uri: &str, cle: &Cle, archive: &[u8]) -> Result<()> {
        let chemin = format!("/services/cluster/peer/buckets/{}/{}", cle.0, cle.1);
        let r = self
            .client(uri)?
            .post(&chemin, "application/octet-stream", archive)?;
        if !(200..300).contains(&r.status) {
            bail!("{uri} refuse le bucket ({}) : {}", r.status, r.body_text());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_un_repertoire_et_le_restaure() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-cluster")
            .join("archive");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("meta.json"), b"schema-1").unwrap();
        std::fs::write(dir.join("sub/segment.bin"), b"contenu").unwrap();

        let archive = pack_dir(&dir).unwrap();
        let dest = dir.join("..").join("restore");
        let _ = std::fs::remove_dir_all(&dest);
        unpack_dir(&archive, &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("meta.json")).unwrap(), b"schema-1");
        assert_eq!(
            std::fs::read(dest.join("sub/segment.bin")).unwrap(),
            b"contenu"
        );
    }

    #[test]
    fn refuse_une_archive_invalide() {
        assert!(unpack_dir(b"pas une archive", Path::new(".")).is_err());
    }

    /// Construit une archive UPAK1 d'un seul fichier au nom impose.
    fn archive_avec(nom: &str, contenu: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"UPAK1");
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&(nom.len() as u16).to_be_bytes());
        out.extend_from_slice(nom.as_bytes());
        out.extend_from_slice(&(contenu.len() as u64).to_be_bytes());
        out.extend_from_slice(contenu);
        out
    }

    #[test]
    fn refuse_une_archive_qui_remonte_hors_de_la_destination() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-cluster/traversee");
        let _ = std::fs::remove_dir_all(&base);
        let dest = base.join("dest");
        let archive = archive_avec("../evade.txt", b"x");
        assert!(
            unpack_dir(&archive, &dest).is_err(),
            "un nom en .. doit etre refuse"
        );
        assert!(!base.join("evade.txt").exists());

        // Un chemin absolu est refuse aussi.
        let absolu = base.join("absolu.txt");
        let archive = archive_avec(&absolu.to_string_lossy(), b"x");
        assert!(unpack_dir(&archive, &dest).is_err());
        assert!(!absolu.exists());

        // Un nom simple reste accepte.
        let archive = archive_avec("sous/ok.txt", b"x");
        unpack_dir(&archive, &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("sous/ok.txt")).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&base);
    }

    fn config(rf: usize) -> ClusterConfig {
        ClusterConfig {
            mode: Mode::Manager,
            replication_factor: rf,
            heartbeat_timeout: 60,
            ..Default::default()
        }
    }

    fn battre(r: &Registre, rf: usize, guid: &str, buckets: &[&str], ms: i64) -> Consignes {
        let b = Battement {
            guid: guid.into(),
            nom: guid.into(),
            uri: format!("http://{guid}:8089"),
            buckets: buckets
                .iter()
                .map(|b| ("main".into(), b.to_string()))
                .collect(),
        };
        r.battre(&config(rf), b, ms)
    }

    #[test]
    fn le_manager_complete_les_copies_et_designe_la_primaire() {
        let r = Registre::default();
        for g in ["B", "C"] {
            assert_eq!(battre(&r, 2, g, &[], 0), Consignes::default());
        }
        let c = battre(&r, 2, "A", &["9_1_0_A"], 0);
        assert!(c.secondaires.is_empty());
        assert_eq!((c.copies.len(), c.copies[0].vers.len()), (1, 1));
        // Une copie en cours n'est pas redemandee.
        assert!(battre(&r, 2, "A", &["9_1_0_A"], 1000).copies.is_empty());
        let cible = if c.copies[0].vers[0].contains("//B") {
            "B"
        } else {
            "C"
        };
        let s = battre(&r, 2, cible, &["9_1_0_A"], 2000);
        assert_eq!(s.secondaires.len(), 1);
        assert!(battre(&r, 2, "A", &["9_1_0_A"], 70_000)
            .secondaires
            .is_empty());
        // Le pair d'origine disparait : la copie devient primaire, et une
        // nouvelle copie part vers le troisieme pair.
        let autre = if cible == "B" { "C" } else { "B" };
        battre(&r, 2, autre, &[], 140_000);
        let s = battre(&r, 2, cible, &["9_1_0_A"], 140_000);
        assert!(s.secondaires.is_empty());
        assert_eq!(s.copies[0].vers, [format!("http://{autre}:8089")]);
        assert_eq!(r.actifs(&config(2), 140_000).len(), 2);
        assert_eq!(r.tous().len(), 3);
    }

    #[test]
    fn le_mode_se_lit_avec_ses_anciens_noms() {
        let lire = |t: &str| ClusterConfig::lire(&crate::config::parse_conf(t));
        let c = lire("[general]\npass4SymmKey = g\n[clustering]\nmode = slave\nmaster_uri = https://m:8089\n").unwrap();
        assert_eq!(
            (c.mode, c.manager_uri.as_str()),
            (Mode::Peer, "https://m:8089")
        );
        assert_eq!((c.replication_factor, c.secret.as_deref()), (3, Some("g")));
        assert_eq!(lire("").unwrap().mode, Mode::Disabled);
        for faux in [
            "mode = peer\npass4SymmKey = x",
            "mode = manager",
            "mode = autre",
            "mode = manager\npass4SymmKey = x\nreplication_factor = 1\nsearch_factor = 2",
        ] {
            assert!(lire(&format!("[clustering]\n{faux}\n")).is_err(), "{faux}");
        }
    }
}

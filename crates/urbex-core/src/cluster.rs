//! Cluster d'indexeurs : replication des buckets entre noeuds.
//!
//! Comme chez Splunk, un indexeur peut etre « master » (il replic ses
//! buckets vers ses pairs) ou « pair » (il recoit les buckets du master). Le
//! facteur de replication (RF) dit combien de copies sont conservees sur les
//! pairs, le facteur de recherche (SF) combien de copies sont lues par une
//! recherche.
//!
//! La repartition est deterministe : pour chaque bucket, un hachage stable
//! (FNV-1a sur l'identifiant du bucket et l'adresse du pair) classe les pairs
//! et les RF premiers recoivent une copie. Un pair absent (arret pour une
//! mise a jour) est remplace par un pair joignable suivant ; la repartition
//! voulue est retablie au retour du pair par `rebalance()`.

use crate::http::HttpClient;
use crate::index::IndexStore;
use anyhow::{anyhow, bail, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Signature des archives de bucket.
const MAGIC: &[u8; 5] = b"UPAK1";

/// Configuration du cluster (server.conf, [clustering]).
#[derive(Debug, Clone)]
pub struct ClusterConfig {
    /// « master » ou « peer ».
    pub mode: String,
    /// URI du master (pour un pair).
    pub master_uri: Option<String>,
    /// Pairs vers lesquels replic (pour le master).
    pub peers: Vec<String>,
    /// Nombre de copies conservees sur les pairs (RF).
    pub replication_factor: u32,
    /// Nombre de copies lues par la recherche (SF).
    pub search_factor: u32,
    /// Site du noeud.
    pub site: String,
    /// Secret partage entre les noeuds du cluster (pass4SymmKey).
    pub secret: Option<String>,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        ClusterConfig {
            mode: "standalone".to_string(),
            master_uri: None,
            peers: Vec::new(),
            replication_factor: 1,
            search_factor: 1,
            site: "default".to_string(),
            secret: None,
        }
    }
}

impl ClusterConfig {
    /// Le noeud replic-t-il vers ses pairs ?
    pub fn is_master(&self) -> bool {
        self.mode.eq_ignore_ascii_case("master") && !self.peers.is_empty()
    }

    /// Le noeud est-il un pair d'un master ?
    pub fn is_peer(&self) -> bool {
        self.mode.eq_ignore_ascii_case("peer") && self.master_uri.is_some()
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
        } else if path.is_file() {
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
fn hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Score de placement d'un pair pour un bucket.
fn score(bucket_id: &str, peer: &str) -> u64 {
    hash64(format!("{bucket_id}\0{peer}").as_bytes())
}

/// Pairs uniques, dans l'ordre de configuration.
fn unique_peers(config: &ClusterConfig) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for peer in &config.peers {
        if seen.insert(peer.clone()) {
            out.push(peer.clone());
        }
    }
    out
}

/// Classe les pairs pour un bucket : les plus proches du hachage d'abord.
fn placement_order(config: &ClusterConfig, bucket_id: &str) -> Vec<String> {
    let mut scored: Vec<(u64, String)> = unique_peers(config)
        .into_iter()
        .map(|peer| (score(bucket_id, &peer), peer))
        .collect();
    scored.sort();
    scored.into_iter().map(|(_, peer)| peer).collect()
}

/// Pairs designes pour recevoir une copie d'un bucket, dans l'ordre.
///
/// Le facteur RF est plafonne au nombre de pairs ; 0 signifie aucune copie
/// distante.
pub fn choose_peers(config: &ClusterConfig, bucket_id: &str) -> Vec<String> {
    let order = placement_order(config, bucket_id);
    let count = (config.replication_factor as usize).min(order.len());
    order.into_iter().take(count).collect()
}

/// Replique un bucket vers les pairs du cluster.
///
/// Les RF pairs designes par le placement sont servis en priorite ; si un
/// pair est absent, les autres pairs joignables completent pour conserver le
/// nombre de copies. Renvoie la liste des pairs qui ont bien recu le bucket.
pub fn replicate_bucket(
    config: &ClusterConfig,
    index: &str,
    bucket_id: &str,
    dir: &Path,
) -> Result<Vec<String>> {
    if !config.is_master() {
        return Ok(Vec::new());
    }
    let order = placement_order(config, bucket_id);
    let wanted = (config.replication_factor as usize).min(order.len());
    if wanted == 0 {
        return Ok(Vec::new());
    }
    let targets: Vec<String> = order.iter().take(wanted).cloned().collect();
    let archive = pack_dir(dir)?;
    let token = config.secret.as_deref();
    let mut delivered = Vec::new();
    let send = |peer: &str, delivered: &mut Vec<String>| match send_bucket(
        peer, index, bucket_id, &archive, token,
    ) {
        Ok(()) => {
            tracing::info!("bucket {bucket_id} replique vers {peer}");
            delivered.push(peer.to_string());
        }
        Err(e) => tracing::warn!("replication vers {peer} impossible : {e:#}"),
    };
    for peer in &targets {
        if delivered.len() >= wanted {
            break;
        }
        send(peer, &mut delivered);
    }
    // Un pair designe peut etre arrete (rolling upgrade) : on complete avec
    // les pairs joignables suivants pour ne pas perdre de copie.
    if delivered.len() < wanted {
        for peer in &order {
            if delivered.len() >= wanted {
                break;
            }
            if targets.contains(peer) {
                continue;
            }
            send(peer, &mut delivered);
        }
    }
    Ok(delivered)
}

/// Envoie une archive de bucket a un pair.
pub fn send_bucket(
    peer: &str,
    index: &str,
    bucket_id: &str,
    archive: &[u8],
    token: Option<&str>,
) -> Result<()> {
    let client = HttpClient::from_url(peer)?.with_token(token.map(str::to_string));
    let path = format!("/services/cluster/replicate/{index}/{bucket_id}");
    let response = client.post(&path, "application/octet-stream", archive)?;
    if !(200..300).contains(&response.status) {
        bail!(
            "le pair {peer} a refuse le bucket ({}): {}",
            response.status,
            response.body_text()
        );
    }
    Ok(())
}

/// Demande a un pair la liste de ses buckets immuables (index, bucket).
pub fn peer_buckets(peer: &str, token: Option<&str>) -> Result<Vec<(String, String)>> {
    let client = HttpClient::from_url(peer)?.with_token(token.map(str::to_string));
    let response = client.get("/services/cluster/buckets")?;
    if !(200..300).contains(&response.status) {
        bail!(
            "inventaire du pair {peer} refuse ({}): {}",
            response.status,
            response.body_text()
        );
    }
    let value: Value = serde_json::from_slice(&response.body)
        .map_err(|e| anyhow!("inventaire du pair {peer} illisible : {e}"))?;
    let mut out = Vec::new();
    if let Some(rows) = value.get("buckets").and_then(Value::as_array) {
        for row in rows {
            let index = row.get("index").and_then(Value::as_str).unwrap_or("");
            let bucket = row.get("bucket").and_then(Value::as_str).unwrap_or("");
            if !index.is_empty() && !bucket.is_empty() {
                out.push((index.to_string(), bucket.to_string()));
            }
        }
    }
    Ok(out)
}

/// Demande a un pair de supprimer une copie de bucket.
pub fn delete_bucket_remote(
    peer: &str,
    index: &str,
    bucket_id: &str,
    token: Option<&str>,
) -> Result<()> {
    let client = HttpClient::from_url(peer)?.with_token(token.map(str::to_string));
    let path = format!("/services/cluster/replicate/{index}/{bucket_id}");
    let response = client.delete(&path)?;
    if !(200..300).contains(&response.status) {
        bail!(
            "le pair {peer} a refuse la suppression de {bucket_id} ({}): {}",
            response.status,
            response.body_text()
        );
    }
    Ok(())
}

/// Demande au master de rebalancer le cluster.
///
/// Utilise au demarrage d'un pair pour rattraper les buckets manques pendant
/// son arret.
pub fn demander_rebalance(master: &str, token: Option<&str>) -> Result<()> {
    let client = HttpClient::from_url(master)?.with_token(token.map(str::to_string));
    let response = client.post("/services/cluster/rebalance", "application/json", b"{}")?;
    if !(200..300).contains(&response.status) {
        bail!(
            "le master {master} a refuse la repartition ({}): {}",
            response.status,
            response.body_text()
        );
    }
    Ok(())
}

/// Demande a un pair ses evenements pour une recherche.
pub fn search_peer(
    peer: &str,
    req: &crate::backend::SearchRequest,
    token: Option<String>,
) -> Result<Vec<crate::event::Event>> {
    let client = HttpClient::from_url(peer)?.with_token(token);
    let response = client.post_json("/services/cluster/search", &serde_json::to_string(req)?)?;
    if !(200..300).contains(&response.status) {
        bail!(
            "la recherche sur le pair {peer} a echoue ({}): {}",
            response.status,
            response.body_text()
        );
    }
    Ok(serde_json::from_str(&response.body_text())?)
}

/// Liste les pairs du cluster.
pub fn peers(config: &ClusterConfig) -> Vec<String> {
    config.peers.clone()
}

/// Resultat d'un rebalancement.
#[derive(Debug, Clone, Default)]
pub struct RebalanceReport {
    /// Buckets immuables examines sur le master.
    pub buckets: usize,
    /// Copies confirmees sur les pairs a la fin du rebalancement.
    pub copies: usize,
    /// Copies envoyees.
    pub sent: usize,
    /// Copies supprimees (surcharge ou mauvais placement).
    pub deleted: usize,
    /// Pairs injoignables pendant l'operation.
    pub unavailable: Vec<String>,
}

fn oublier_peer(
    inventories: &mut HashMap<String, HashSet<(String, String)>>,
    unavailable: &mut Vec<String>,
    peer: &str,
) {
    inventories.remove(peer);
    if !unavailable.iter().any(|p| p == peer) {
        unavailable.push(peer.to_string());
    }
}

/// Retablit la repartition voulue des buckets immuables sur les pairs.
///
/// Pour chaque bucket du master : envoie aux pairs designes par le placement
/// ceux qui ne l'ont pas, complete avec d'autres pairs joignables si un pair
/// designe est absent, puis supprime les copies en trop chez les pairs
/// joignables.
pub fn rebalance(store: &IndexStore, config: &ClusterConfig) -> Result<RebalanceReport> {
    if !config.is_master() {
        bail!("le noeud n'est pas un master de cluster");
    }
    let token = config.secret.as_deref();
    let peers = unique_peers(config);
    let target = (config.replication_factor as usize).min(peers.len());
    let mut report = RebalanceReport::default();
    let mut inventories: HashMap<String, HashSet<(String, String)>> = HashMap::new();
    for peer in &peers {
        match peer_buckets(peer, token) {
            Ok(list) => {
                inventories.insert(peer.clone(), list.into_iter().collect());
            }
            Err(e) => {
                tracing::warn!("repartition : pair {peer} injoignable : {e:#}");
                report.unavailable.push(peer.clone());
            }
        }
    }
    let buckets = store.immutable_buckets();
    report.buckets = buckets.len();
    for (index, bucket_id, path) in buckets {
        let order = placement_order(config, &bucket_id);
        let desired: Vec<String> = order.iter().take(target).cloned().collect();
        let key = (index.clone(), bucket_id.clone());
        let mut archive: Option<Vec<u8>> = None;
        let mut kept: HashSet<String> = HashSet::new();

        // 1. Pairs designes presents : verifier ou envoyer la copie.
        for peer in &desired {
            if !inventories.contains_key(peer) {
                continue;
            }
            let has = inventories
                .get(peer)
                .map(|inv| inv.contains(&key))
                .unwrap_or(false);
            if has {
                kept.insert(peer.clone());
                continue;
            }
            if archive.is_none() {
                archive = Some(pack_dir(&path)?);
            }
            match send_bucket(peer, &index, &bucket_id, archive.as_ref().unwrap(), token) {
                Ok(()) => {
                    if let Some(inv) = inventories.get_mut(peer) {
                        inv.insert(key.clone());
                    }
                    kept.insert(peer.clone());
                    report.sent += 1;
                }
                Err(e) => {
                    tracing::warn!("repartition vers {peer} impossible : {e:#}");
                    oublier_peer(&mut inventories, &mut report.unavailable, peer);
                }
            }
        }

        // 2. Completer le facteur de replication avec d'autres pairs.
        if kept.len() < target {
            for peer in &order {
                if kept.len() >= target {
                    break;
                }
                if desired.contains(peer) || kept.contains(peer) {
                    continue;
                }
                let Some(inv) = inventories.get(peer) else {
                    continue;
                };
                if inv.contains(&key) {
                    kept.insert(peer.clone());
                    continue;
                }
                if archive.is_none() {
                    archive = Some(pack_dir(&path)?);
                }
                match send_bucket(peer, &index, &bucket_id, archive.as_ref().unwrap(), token) {
                    Ok(()) => {
                        if let Some(inv) = inventories.get_mut(peer) {
                            inv.insert(key.clone());
                        }
                        kept.insert(peer.clone());
                        report.sent += 1;
                    }
                    Err(e) => {
                        tracing::warn!("repartition vers {peer} impossible : {e:#}");
                        oublier_peer(&mut inventories, &mut report.unavailable, peer);
                    }
                }
            }
        }

        // 3. Supprimer les copies hors du jeu conserve.
        for peer in &peers {
            let has = inventories
                .get(peer)
                .map(|inv| inv.contains(&key))
                .unwrap_or(false);
            if !has || kept.contains(peer) {
                continue;
            }
            match delete_bucket_remote(peer, &index, &bucket_id, token) {
                Ok(()) => {
                    if let Some(inv) = inventories.get_mut(peer) {
                        inv.remove(&key);
                    }
                    report.deleted += 1;
                }
                Err(e) => {
                    tracing::warn!("suppression de {bucket_id} sur {peer} impossible : {e:#}")
                }
            }
        }
        report.copies += kept.len();
    }
    Ok(report)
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

    #[test]
    fn le_placement_repartit_les_copies_selon_le_facteur() {
        let config = ClusterConfig {
            mode: "master".into(),
            peers: vec![
                "http://p1:8089".into(),
                "http://p2:8089".into(),
                "http://p3:8089".into(),
            ],
            replication_factor: 1,
            ..Default::default()
        };
        let mut owners: HashMap<String, usize> = HashMap::new();
        for i in 0..60 {
            let id = format!("{}_{}_hot_v1_{i}", 1700000000 + i, 1700000100 + i);
            let chosen = choose_peers(&config, &id);
            assert_eq!(chosen.len(), 1, "RF=1 : une copie distante");
            *owners.entry(chosen[0].clone()).or_default() += 1;
        }
        assert_eq!(owners.len(), 3, "les trois pairs recoivent des buckets");

        // Le placement est stable et independant de l'ordre de la liste.
        let mut reversed = config.clone();
        reversed.peers.reverse();
        let id = "1700000000_1700000100_hot_v1_1";
        assert_eq!(choose_peers(&config, id), choose_peers(&reversed, id));

        // RF superieur au nombre de pairs : une seule copie par pair.
        let mut rf2 = config.clone();
        rf2.replication_factor = 2;
        let chosen = choose_peers(&rf2, id);
        assert_eq!(chosen.len(), 2);
        assert_ne!(chosen[0], chosen[1]);

        let mut rf10 = rf2.clone();
        rf10.replication_factor = 10;
        assert_eq!(choose_peers(&rf10, id).len(), 3);

        // RF nul : aucune copie distante.
        let mut rf0 = config.clone();
        rf0.replication_factor = 0;
        assert!(choose_peers(&rf0, id).is_empty());

        // Les doublons dans la liste des pairs sont ignores.
        let mut doubles = config.clone();
        doubles.peers.push("http://p1:8089".into());
        doubles.replication_factor = 10;
        assert_eq!(choose_peers(&doubles, id).len(), 3);
    }
}

//! Cluster d'indexeurs : replication des buckets entre noeuds.
//!
//! Comme chez Splunk, un indexer peut etre « master » (il replic ses
//! buckets vers ses pairs) ou « pair » (il recoit les buckets du master). Le
//! facteur de replication (RF) dit combien de copies sont conservees, le
//! facteur de recherche (SF) combien de copies sont lues par une recherche.

use crate::http::HttpClient;
use anyhow::{anyhow, bail, Result};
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
    /// Nombre de copies conservees.
    pub replication_factor: u32,
    /// Nombre de copies lues par la recherche.
    pub search_factor: u32,
    /// Site du noeud.
    pub site: String,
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

/// Replique un bucket vers les pairs du cluster.
/// Renvoie la liste des pairs qui ont bien recu le bucket.
pub fn replicate_bucket(
    config: &ClusterConfig,
    index: &str,
    bucket_id: &str,
    dir: &Path,
) -> Result<Vec<String>> {
    if !config.is_master() {
        return Ok(Vec::new());
    }
    let archive = pack_dir(dir)?;
    let mut delivered = Vec::new();
    for peer in &config.peers {
        match send_bucket(peer, index, bucket_id, &archive) {
            Ok(()) => {
                tracing::info!("bucket {bucket_id} replique vers {peer}");
                delivered.push(peer.clone());
            }
            Err(e) => tracing::warn!("replication vers {peer} impossible : {e:#}"),
        }
    }
    Ok(delivered)
}

/// Envoie une archive de bucket a un pair.
pub fn send_bucket(peer: &str, index: &str, bucket_id: &str, archive: &[u8]) -> Result<()> {
    let client = HttpClient::from_url(peer)?;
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

/// Demande a un pair les evenements correspondant a une recherche.
/// Renvoie le corps JSON de la reponse.
pub fn search_peer(peer: &str, body: &str, token: Option<String>) -> Result<String> {
    let client = HttpClient::from_url(peer)?.with_token(token);
    let response = client.post_json("/services/cluster/search", body)?;
    if !(200..300).contains(&response.status) {
        bail!(
            "la recherche sur le pair {peer} a echoue ({}): {}",
            response.status,
            response.body_text()
        );
    }
    Ok(response.body_text())
}

/// Liste les pairs du cluster.
pub fn peers(config: &ClusterConfig) -> Vec<String> {
    config.peers.clone()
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
}

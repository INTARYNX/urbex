//! Passwords of the `.conf` files, encrypted with the server secret.
//!
//! Splunk's `$7$` format: AES-256-GCM, key drawn from `etc/auth/splunk.secret`. A
//! password written in clear text is encrypted at the next start.

use crate::config::{ecrire_stanza, load_conf};
use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::Mac;
use std::path::Path;

type Chiffre = AesGcm<Aes256, U16>;

const PREFIXE: &str = "$7$";
const NONCE: usize = 16;

fn hasard<const N: usize>() -> Result<[u8; N]> {
    let mut o = [0u8; N];
    getrandom::fill(&mut o).map_err(|e| anyhow!("aleatoire indisponible : {e}"))?;
    Ok(o)
}

/// Server secret; drawn at random if it does not exist yet.
pub fn secret(etc: &Path) -> Result<String> {
    let fichier = etc.join("auth/splunk.secret");
    if !fichier.exists() {
        std::fs::create_dir_all(etc.join("auth"))?;
        let texte = STANDARD.encode(hasard::<192>()?);
        crate::tls::ecrire_prive(&fichier, &format!("{texte}\n"))?;
    }
    let texte = std::fs::read_to_string(&fichier)
        .with_context(|| format!("lecture de {}", fichier.display()))?;
    Ok(texte.trim().to_string())
}

/// PBKDF2-HMAC-SHA256, a single round: the secret is already long and random.
fn chiffre(secret: &str) -> Result<Chiffre> {
    let mut m = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .map_err(|e| anyhow!("secret inutilisable : {e}"))?;
    m.update(b"disk-encryption");
    m.update(&1u32.to_be_bytes());
    Ok(Chiffre::new(&m.finalize().into_bytes()))
}

pub fn chiffrer(secret: &str, clair: &str) -> Result<String> {
    let nonce = hasard::<NONCE>()?;
    let corps = chiffre(secret)?
        .encrypt(Nonce::from_slice(&nonce), clair.as_bytes())
        .map_err(|_| anyhow!("chiffrement impossible"))?;
    Ok(PREFIXE.to_string() + &STANDARD.encode([&nonce[..], &corps].concat()))
}

/// Returns the password in clear text; a text without the prefix already is.
pub fn dechiffrer(secret: &str, valeur: &str) -> Result<String> {
    let Some(b64) = valeur.strip_prefix(PREFIXE) else {
        return Ok(valeur.to_string());
    };
    let faux = || anyhow!("mot de passe chiffre par un autre splunk.secret, ou abime");
    let brut = STANDARD.decode(b64).map_err(|_| faux())?;
    if brut.len() < NONCE {
        bail!(faux());
    }
    let (nonce, corps) = brut.split_at(NONCE);
    let clair = chiffre(secret)?
        .decrypt(Nonce::from_slice(nonce), corps)
        .map_err(|_| faux())?;
    String::from_utf8(clair).map_err(|_| faux())
}

/// Encrypts the key `cle` still in clear text in a file, stanza by stanza.
pub fn proteger(secret: &str, fichier: &Path, cle: &str) -> Result<()> {
    if !fichier.exists() {
        return Ok(());
    }
    for (nom, mut cles) in load_conf(fichier)?.stanzas {
        let Some(p) = cles.get_mut(cle) else {
            continue;
        };
        if !p.is_empty() && !p.starts_with(PREFIXE) {
            *p = chiffrer(secret, p)?;
            ecrire_stanza(fichier, &nom, Some(&cles.into_iter().collect()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_mot_de_passe_en_clair_est_chiffre_sur_place() {
        let etc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-secrets");
        let _ = std::fs::remove_dir_all(&etc);
        std::fs::create_dir_all(&etc).unwrap();
        let s = secret(&etc).unwrap();
        assert_eq!(s, secret(&etc).unwrap());
        let f = etc.join("identities.conf");
        std::fs::write(&f, "[a]\nusername = lecteur\npassword = p:é=1\n").unwrap();
        proteger(&s, &f, "password").unwrap();
        let ecrit = std::fs::read_to_string(&f).unwrap();
        assert!(!ecrit.contains("p:é=1") && ecrit.contains("username = lecteur"));
        let conf = load_conf(&f).unwrap();
        let v = conf.get("a", "password").unwrap();
        assert_eq!(dechiffrer(&s, v).unwrap(), "p:é=1");
        assert!(dechiffrer("autre", v).is_err());
        proteger(&s, &f, "password").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), ecrit);
        assert_eq!(dechiffrer(&s, "clair").unwrap(), "clair");
    }
}

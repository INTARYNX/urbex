//! Utilitaires TLS partages : fournisseur cryptographique et racines.
//!
//! Le fournisseur `ring` est installe une seule fois par processus ; les
//! clients ajoutent leurs racines webpki et, en option, une autorite
//! personnalisee (CA interne ou certificat de test) fournie en PEM.

use anyhow::{anyhow, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::Arc;

/// Fournisseur cryptographique ring.
///
/// rustls 0.23.49 marque `ring::default_provider` comme obsolete (pas de
/// support post-quantique) mais c'est le seul fournisseur disponible sans
/// changer de crate cryptographique.
#[allow(deprecated)]
fn fournisseur() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Installe le fournisseur cryptographique ring. Idempotent.
#[allow(deprecated)]
pub fn installer_fournisseur() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Construit les racines de confiance : webpki, plus une CA PEM eventuelle.
pub fn racines(ca_pem: Option<&[u8]>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        let mut lecteur = std::io::Cursor::new(pem);
        for cert in rustls_pemfile::certs(&mut lecteur) {
            let cert = cert.map_err(|e| anyhow!("certificat CA illisible : {e}"))?;
            roots
                .add(cert)
                .map_err(|e| anyhow!("certificat CA refuse : {e}"))?;
        }
    }
    Ok(roots)
}

/// Configuration TLS cliente (verification par les racines webpki + CA).
pub fn config_client(ca_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>> {
    installer_fournisseur();
    let roots = racines(ca_pem)?;
    let config = ClientConfig::builder_with_provider(fournisseur())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("versions TLS non supportees : {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Configuration TLS serveur a partir d'un certificat et d'une cle DER.
pub fn config_serveur(
    cert: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig> {
    installer_fournisseur();
    let builder = ServerConfig::builder_with_provider(fournisseur())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("versions TLS non supportees : {e}"))?
        .with_no_client_auth();
    builder
        .with_single_cert(cert, key)
        .map_err(|e| anyhow!("certificat TLS refuse : {e}"))
}

/// Nom de serveur attendu par rustls.
pub fn nom_serveur(hote: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(hote.to_string())
        .map_err(|_| anyhow!("nom d'hote invalide pour TLS : {hote}"))
}

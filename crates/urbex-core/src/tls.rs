//! TLS: cryptographic provider, roots, certificate of the first start.
//!
//! The `ring` provider is installed only once per process; clients add their webpki
//! roots and, optionally, a custom authority (internal CA or test certificate)
//! supplied as PEM.

use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    SignatureScheme,
};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

/// What a client accepts from a server.
#[derive(Debug, Clone)]
pub struct Confiance {
    /// Authority added to the public roots, as PEM.
    pub autorite: Option<Vec<u8>>,
    /// False: the certificate is not verified (`sslVerifyServerCert = false`).
    pub verifier: bool,
}

impl Default for Confiance {
    fn default() -> Self {
        Confiance {
            autorite: None,
            verifier: true,
        }
    }
}

/// ring cryptographic provider.
///
/// rustls 0.23.49 marks `ring::default_provider` as deprecated (no post-quantum
/// support) but it is the only provider available without changing cryptographic
/// crate.
#[allow(deprecated)]
fn fournisseur() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Installs the ring cryptographic provider. Idempotent.
#[allow(deprecated)]
pub fn installer_fournisseur() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds the trusted roots: webpki, plus a PEM CA if any.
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

/// Configuration TLS cliente.
pub fn config_client(confiance: &Confiance) -> Result<Arc<ClientConfig>> {
    config_client_nomme(confiance, None)
}

/// The same, which presents a certificate (`clientCert`): PEM with its key.
pub fn config_client_nomme(confiance: &Confiance, moi: Option<&str>) -> Result<Arc<ClientConfig>> {
    installer_fournisseur();
    let builder = ClientConfig::builder_with_provider(fournisseur())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("versions TLS non supportees : {e}"))?;
    let builder = if confiance.verifier {
        builder.with_root_certificates(racines(confiance.autorite.as_deref())?)
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SansVerification(fournisseur())))
    };
    let Some(pem) = moi else {
        return Ok(Arc::new(builder.with_no_client_auth()));
    };
    refuser_cle_chiffree(pem)?;
    let certs = rustls_pemfile::certs(&mut pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let cle = rustls_pemfile::private_key(&mut pem.as_bytes())?
        .ok_or_else(|| anyhow!("pas de cle privee"))?;
    Ok(Arc::new(builder.with_client_auth_cert(certs, cle)?))
}

/// Accepts any certificate; the signature of the exchange is still checked.
#[derive(Debug)]
struct SansVerification(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for SansVerification {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algos = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algos)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algos = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Server TLS configuration from a certificate and a DER key.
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

/// What an encrypted port requires of its clients.
#[derive(Debug, Clone, Default)]
pub struct Exigences {
    /// `sslVersions`; empty: TLS 1.2 and 1.3.
    pub versions: String,
    /// Authority of the clients, as PEM: their certificate becomes mandatory.
    pub clients: Option<Vec<u8>>,
    /// `sslCommonNameToCheck` and `sslAltNameToCheck`: one of the names is enough.
    pub noms: Vec<String>,
    pub alternatifs: Vec<String>,
}

/// `sslVersions`: `tls1.2, tls1.3`, `*`, and `-tls1.2` to remove.
fn versions(v: &str) -> Result<Vec<&'static rustls::SupportedProtocolVersion>> {
    let (mut v2, mut v3) = (false, false);
    for mot in v.split(',').map(|m| m.trim().to_ascii_lowercase()) {
        let (oui, nom) = match mot.strip_prefix('-') {
            Some(n) => (false, n),
            None => (true, mot.as_str()),
        };
        match nom {
            "*" | "tls" => (v2, v3) = (oui, oui),
            "tls1.2" => v2 = oui,
            "tls1.3" => v3 = oui,
            // Too old: rustls does not speak them.
            "" | "ssl2" | "ssl3" | "tls1.0" | "tls1.1" => {}
            _ => bail!("version inconnue '{nom}'"),
        }
    }
    let mut out = Vec::new();
    if v3 {
        out.push(&rustls::version::TLS13);
    }
    if v2 {
        out.push(&rustls::version::TLS12);
    }
    if out.is_empty() {
        bail!("'{v}' ne laisse ni TLS 1.2 ni TLS 1.3");
    }
    Ok(out)
}

/// Configuration of an encrypted port; `pem` joins the certificate, its key and its
/// intermediates.
pub fn config_port(pem: &str, e: &Exigences) -> Result<Arc<ServerConfig>> {
    installer_fournisseur();
    refuser_cle_chiffree(pem)?;
    let certs = rustls_pemfile::certs(&mut pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let cle = rustls_pemfile::private_key(&mut pem.as_bytes())?
        .ok_or_else(|| anyhow!("pas de cle privee"))?;
    let choix = match e.versions.trim() {
        "" => "*",
        v => v,
    };
    let builder = ServerConfig::builder_with_provider(fournisseur())
        .with_protocol_versions(&versions(choix).context("sslVersions")?)?;
    let builder = match &e.clients {
        None => builder.with_no_client_auth(),
        Some(ca) => {
            let mut racines = RootCertStore::empty();
            for cert in rustls_pemfile::certs(&mut ca.as_slice()) {
                racines.add(cert?)?;
            }
            let base = WebPkiClientVerifier::builder_with_provider(racines.into(), fournisseur())
                .build()
                .context("autorite des clients")?;
            builder.with_client_cert_verifier(Arc::new(ClientNomme {
                base,
                noms: e.noms.clone(),
                alternatifs: e.alternatifs.clone(),
            }))
        }
    };
    Ok(Arc::new(
        builder
            .with_single_cert(certs, cle)
            .map_err(|e| anyhow!("certificat TLS refuse : {e}"))?,
    ))
}

/// Checks the certificate of a client, then its name if it is imposed.
#[derive(Debug)]
struct ClientNomme {
    base: Arc<dyn ClientCertVerifier>,
    noms: Vec<String>,
    alternatifs: Vec<String>,
}

impl ClientNomme {
    fn nom_permis(&self, cert: &[u8]) -> bool {
        if self.noms.is_empty() && self.alternatifs.is_empty() {
            return true;
        }
        let Ok((_, x)) = x509_parser::parse_x509_certificate(cert) else {
            return false;
        };
        let dans = |l: &[String], n: &str| l.iter().any(|a| a.eq_ignore_ascii_case(n));
        let commun = x
            .subject()
            .iter_common_name()
            .any(|n| n.as_str().is_ok_and(|n| dans(&self.noms, n)));
        let alternatif = x
            .subject_alternative_name()
            .ok()
            .flatten()
            .is_some_and(|s| {
                s.value.general_names.iter().any(|n| match n {
                    x509_parser::extensions::GeneralName::DNSName(n) => dans(&self.alternatifs, n),
                    _ => false,
                })
            });
        commun || alternatif
    }
}

impl ClientCertVerifier for ClientNomme {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.base.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        chaine: &[CertificateDer<'_>],
        maintenant: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let ok = self.base.verify_client_cert(cert, chaine, maintenant)?;
        match self.nom_permis(cert) {
            true => Ok(ok),
            false => Err(rustls::CertificateError::ApplicationVerificationFailure.into()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.base.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.base.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.base.supported_verify_schemes()
    }
}

/// Server name expected by rustls.
pub fn nom_serveur(hote: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(hote.to_string())
        .map_err(|_| anyhow!("nom d'hote invalide pour TLS : {hote}"))
}

/// Writes a file only its owner can read.
pub(crate) fn ecrire_prive(fichier: &Path, texte: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(fichier)
        .and_then(|mut f| f.write_all(texte.as_bytes()))
        .with_context(|| format!("ecriture de {}", fichier.display()))
}

/// `CERTIFICATE` block of a PEM file.
fn bloc_certificat(pem: &str) -> Option<&str> {
    const FIN: &str = "-----END CERTIFICATE-----";
    let debut = pem.find("-----BEGIN CERTIFICATE-----")?;
    let fin = debut + pem[debut..].find(FIN)? + FIN.len();
    Some(&pem[debut..fin])
}

fn parametres(nom: &str, jours: i64) -> rcgen::CertificateParams {
    use chrono::Datelike;
    let jour = |decalage: i64| {
        let d = chrono::Utc::now().date_naive() + chrono::Duration::days(decalage);
        rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8)
    };
    let mut p = rcgen::CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(rcgen::DnType::CommonName, nom);
    p.distinguished_name
        .push(rcgen::DnType::OrganizationName, "Urbex");
    p.not_before = jour(-1);
    p.not_after = jour(jours);
    p
}

/// Creates the server certificate next to an authority specific to the
/// installation, as Splunk does at the first start: `ca.pem` (authority and its
/// key), `cacert.pem` (authority alone) and `server.pem`.
///
/// A `ca.pem` already present signs the certificate: nodes that share the same one
/// trust each other.
pub fn creer_certificat(auth: &Path, noms: &[String]) -> Result<()> {
    std::fs::create_dir_all(auth)?;
    let ca = auth.join("ca.pem");
    if !ca.exists() {
        // The name carries a random draw: two authorities cannot be confused.
        let mut tirage = [0u8; 4];
        getrandom::fill(&mut tirage).map_err(|e| anyhow!("aleatoire indisponible : {e}"))?;
        let nom = format!("UrbexCA-{:08x}", u32::from_be_bytes(tirage));
        let mut p = parametres(&nom, 3650);
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cle = rcgen::KeyPair::generate()?;
        let cert = p.self_signed(&cle)?;
        ecrire_prive(&ca, &format!("{}{}", cert.pem(), cle.serialize_pem()))?;
    }
    let pem = std::fs::read_to_string(&ca)?;
    let autorite = bloc_certificat(&pem)
        .ok_or_else(|| anyhow!("{} : pas de certificat", ca.display()))?
        .to_string()
        + "\n";
    let cle = cle_du_pem(&pem).with_context(|| ca.display().to_string())?;
    let signataire = rcgen::Issuer::from_ca_cert_pem(&autorite, cle)
        .map_err(|e| anyhow!("{} : autorite inutilisable : {e}", ca.display()))?;
    let publique = auth.join("cacert.pem");
    if !publique.exists() {
        ecrire_prive(&publique, &autorite)?;
    }

    let mut p = parametres("UrbexServerDefaultCert", 3 * 365);
    for nom in noms {
        p.subject_alt_names.push(match nom.parse::<IpAddr>() {
            Ok(ip) => rcgen::SanType::IpAddress(ip),
            // A name that cannot be written in DNS identifies no host.
            Err(_) => match nom.as_str().try_into() {
                Ok(n) => rcgen::SanType::DnsName(n),
                Err(_) => continue,
            },
        });
    }
    p.use_authority_key_identifier_extension = true;
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cle = rcgen::KeyPair::generate()?;
    let cert = p.signed_by(&cle, &signataire)?;
    ecrire_prive(
        &auth.join("server.pem"),
        &format!("{}{}{autorite}", cert.pem(), cle.serialize_pem()),
    )
}

/// Creates a self-signed RSA certificate, followed by its key.
pub fn creer_certificat_rsa(chemin: &Path, nom: &str) -> Result<()> {
    use aws_lc_rs::encoding::AsDer;
    let c = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        .map_err(|_| anyhow!("creation d'une cle RSA impossible"))?;
    let der = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&c)
        .map_err(|_| anyhow!("cle RSA illisible"))?;
    let cle = rcgen::KeyPair::try_from(der.as_ref())?;
    let cert = parametres(nom, 3650).self_signed(&cle)?;
    ecrire_prive(chemin, &format!("{}{}", cert.pem(), cle.serialize_pem()))
}

/// Private key of a PEM; an encrypted key is refused.
fn cle_du_pem(pem: &str) -> Result<rcgen::KeyPair> {
    refuser_cle_chiffree(pem)?;
    let der = rustls_pemfile::private_key(&mut pem.as_bytes())?
        .ok_or_else(|| anyhow!("pas de cle privee"))?;
    rcgen::KeyPair::try_from(&der).map_err(|e| anyhow!("cle privee inutilisable : {e}"))
}

/// Splunk encrypts its keys with `sslPassword`, which urbex cannot read.
pub fn refuser_cle_chiffree(pem: &str) -> Result<()> {
    if pem.contains("ENCRYPTED") {
        bail!(
            "la cle privee est chiffree ; la dechiffrer avec 'openssl pkey', \
             ou retirer le fichier pour qu'urbex en cree un autre"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssl_versions_suit_les_mots_de_splunk() {
        let n = |v: &str| versions(v).map(|l| l.len()).unwrap_or(0);
        for (v, attendu) in [
            ("*", 2),
            ("tls", 2),
            ("tls1.2", 1),
            ("*, -tls1.2", 1),
            ("ssl3, tls1.0", 0),
            ("tls9", 0),
        ] {
            assert_eq!(n(v), attendu, "{v}");
        }
    }

    #[test]
    fn une_autorite_partagee_signe_les_deux_noeuds() {
        let rep = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tls");
        let _ = std::fs::remove_dir_all(&rep);
        let (a, b) = (rep.join("a"), rep.join("b"));
        let noms = ["localhost".to_string(), "127.0.0.1".into(), "un nom".into()];
        creer_certificat(&a, &noms).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::copy(a.join("ca.pem"), b.join("ca.pem")).unwrap();
        creer_certificat(&b, &noms).unwrap();
        let lire = |f: std::path::PathBuf| std::fs::read_to_string(f).unwrap();
        assert_eq!(lire(a.join("cacert.pem")), lire(b.join("cacert.pem")));
        assert!(!lire(a.join("cacert.pem")).contains("PRIVATE"));
        assert_ne!(lire(a.join("server.pem")), lire(b.join("server.pem")));

        std::fs::write(b.join("ca.pem"), "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n").unwrap();
        std::fs::remove_file(b.join("server.pem")).unwrap();
        let e = format!("{:#}", creer_certificat(&b, &noms).unwrap_err());
        assert!(e.contains("chiffree"), "{e}");
    }
}

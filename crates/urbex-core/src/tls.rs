//! TLS : fournisseur cryptographique, racines, certificat du premier demarrage.
//!
//! Le fournisseur `ring` est installe une seule fois par processus ; les
//! clients ajoutent leurs racines webpki et, en option, une autorite
//! personnalisee (CA interne ou certificat de test) fournie en PEM.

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

/// Ce qu'un client accepte d'un serveur.
#[derive(Debug, Clone)]
pub struct Confiance {
    /// Autorite ajoutee aux racines publiques, en PEM.
    pub autorite: Option<Vec<u8>>,
    /// Faux : le certificat n'est pas verifie (`sslVerifyServerCert = false`).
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

/// Configuration TLS cliente.
pub fn config_client(confiance: &Confiance) -> Result<Arc<ClientConfig>> {
    config_client_nomme(confiance, None)
}

/// La meme, qui presente un certificat (`clientCert`) : PEM avec sa cle.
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

/// Accepte tout certificat ; la signature de l'echange reste controlee.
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

/// Ce qu'un port chiffre exige de ses clients.
#[derive(Debug, Clone, Default)]
pub struct Exigences {
    /// `sslVersions` ; vide : TLS 1.2 et 1.3.
    pub versions: String,
    /// Autorite des clients, en PEM : leur certificat devient obligatoire.
    pub clients: Option<Vec<u8>>,
    /// `sslCommonNameToCheck` et `sslAltNameToCheck` : un des noms suffit.
    pub noms: Vec<String>,
    pub alternatifs: Vec<String>,
}

/// `sslVersions` : `tls1.2, tls1.3`, `*`, et `-tls1.2` pour retirer.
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
            // Trop anciennes : rustls ne les parle pas.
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

/// Configuration d'un port chiffre ; `pem` reunit le certificat, sa cle et
/// ses intermediaires.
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

/// Verifie le certificat d'un client, puis son nom s'il est impose.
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

/// Nom de serveur attendu par rustls.
pub fn nom_serveur(hote: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(hote.to_string())
        .map_err(|_| anyhow!("nom d'hote invalide pour TLS : {hote}"))
}

/// Ecrit un fichier que seul son proprietaire peut lire.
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

/// Bloc `CERTIFICATE` d'un fichier PEM.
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

/// Cree le certificat du serveur a cote d'une autorite propre a
/// l'installation, comme Splunk au premier demarrage : `ca.pem` (autorite et
/// sa cle), `cacert.pem` (autorite seule) et `server.pem`.
///
/// Un `ca.pem` deja present signe le certificat : des noeuds qui partagent
/// le meme se font confiance.
pub fn creer_certificat(auth: &Path, noms: &[String]) -> Result<()> {
    std::fs::create_dir_all(auth)?;
    let ca = auth.join("ca.pem");
    if !ca.exists() {
        // Le nom porte un tirage : deux autorites ne se confondent pas.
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
            // Un nom qui ne s'ecrit pas en DNS n'identifie aucun hote.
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

/// Cree un certificat RSA qui se signe lui-meme, suivi de sa cle.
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

/// Cle privee d'un PEM ; une cle chiffree est refusee.
fn cle_du_pem(pem: &str) -> Result<rcgen::KeyPair> {
    refuser_cle_chiffree(pem)?;
    let der = rustls_pemfile::private_key(&mut pem.as_bytes())?
        .ok_or_else(|| anyhow!("pas de cle privee"))?;
    rcgen::KeyPair::try_from(&der).map_err(|e| anyhow!("cle privee inutilisable : {e}"))
}

/// Splunk chiffre ses cles avec `sslPassword`, qu'urbex ne sait pas lire.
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

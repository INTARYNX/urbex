//! Connexion par un fournisseur d'identite SAML 2.0, avec les cles
//! d'`authentication.conf` de Splunk.
//!
//! Ce serveur envoie une demande, et n'accepte qu'une reponse signee, a son
//! nom, encore valable, et a cette demande-la. Une reponse que personne n'a
//! demandee est refusee, ce que Splunk permet.

pub mod signature;

use crate::annuaire::{noms, CONF};
use crate::config::{booleen, ConfFile, ConfTree};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use roxmltree::{Document, Node};
use signature::{echapper, enfants, seul, texte, Attendu, Signataire, DSIG};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

const PROTOCOLE: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const METADONNEES: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const SUCCES: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const PORTEUR: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

/// Dossier des certificats du fournisseur, sous `etc`.
pub const CERTIFICATS: &str = "auth/idpCerts";
/// Stanza des roles, quel que soit le nom de celle des reglages.
pub const ROLES: &str = "roleMap_SAML";
const ATTRIBUTS: &str = "authenticationResponseAttrMap_SAML";

/// Ce que `authentication.conf` dit du fournisseur d'identite.
#[derive(Debug)]
pub struct Fournisseur {
    pub nom: String,
    entite: String,
    emetteur: String,
    adresse: String,
    redirection: bool,
    /// Adresse du front, sans `/` final.
    pub public: String,
    ecart_ms: i64,
    attendu: Attendu,
    /// La reponse entiere doit etre signee, pas seulement son assertion.
    entiere: bool,
    signataire: Option<Signataire>,
    certificat: Option<Vec<u8>>,
    format_du_nom: String,
    attribut_role: String,
    attribut_nom: String,
    attribut_courriel: String,
    exclus: BTreeSet<String>,
    roles: BTreeMap<String, BTreeSet<String>>,
    meme_nom: bool,
    sans_meme_nom: BTreeSet<String>,
    defaut: String,
}

/// Une demande a faire porter par le navigateur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Demande {
    pub adresse: String,
    /// Champs d'un formulaire a poster ; vide : une simple redirection.
    pub champs: Vec<(String, String)>,
}

/// Une personne reconnue par le fournisseur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Personne {
    pub nom: String,
    pub nom_complet: String,
    pub email: String,
    pub groupes: BTreeSet<String>,
    /// Fin de session voulue par le fournisseur, en millisecondes.
    pub fin: Option<i64>,
    /// Demande a laquelle il repond.
    pub demande: String,
}

/// Ce que disent les metadonnees d'un fournisseur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadonnees {
    pub emetteur: String,
    pub adresse: String,
    pub redirection: bool,
    pub signer: bool,
    /// Certificats, en DER.
    pub certificats: Vec<Vec<u8>>,
}

/// Certificat qui signe les demandes si celui du serveur n'est pas en RSA,
/// seul format que les fournisseurs acceptent tous. Cree au premier besoin.
const A_SIGNER: &str = "auth/saml.pem";

pub fn est_saml(conf: &ConfFile) -> bool {
    let genre = conf.valeur("authentication", "authType");
    genre.is_some_and(|g| g.trim().eq_ignore_ascii_case("SAML"))
}

/// Le fournisseur en service. Des reglages illisibles sont dits, et la
/// connexion par SAML fermee.
pub fn en_service(arbre: &ConfTree, etc: &Path) -> Option<Fournisseur> {
    let conf = arbre.merged(CONF);
    let nom = est_saml(&conf).then(|| noms(&conf).into_iter().next())??;
    Fournisseur::lire(arbre, etc, &nom)
        .map_err(|e| tracing::error!("{CONF} [{nom}] : SAML ferme : {e:#}"))
        .ok()
}

fn date(ms: i64) -> String {
    let d = chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default();
    d.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn instant(n: Node, nom: &str) -> Result<Option<i64>> {
    let Some(v) = n.attribute(nom) else {
        return Ok(None);
    };
    let d = chrono::DateTime::parse_from_rfc3339(v.trim());
    let d = d.map_err(|_| anyhow!("{nom}: '{v}' is not a date"))?;
    Ok(Some(d.timestamp_millis()))
}

fn liste(v: &str, separateurs: &[char]) -> Vec<String> {
    let l = v.split(separateurs).map(|x| x.trim().to_string());
    l.filter(|x| !x.is_empty()).collect()
}

/// Les seules adresses vers lesquelles envoyer un navigateur.
fn adresse_web(cle: &str, v: String) -> Result<String> {
    let suite = v.strip_prefix("https://").or(v.strip_prefix("http://"));
    let propre = |s: &str| !s.is_empty() && !s.contains(|c: char| c.is_whitespace() || c == '"');
    match suite.is_some_and(propre) {
        true => Ok(v),
        false => bail!("{cle}: '{v}' is not an http or https address."),
    }
}

/// Certificats d'un fichier, ou de tous ceux d'un dossier.
fn certificats(chemin: &Path) -> Result<Vec<Vec<u8>>> {
    let mut a_voir = vec![chemin.to_path_buf()];
    let mut out = Vec::new();
    while let Some(p) = a_voir.pop() {
        if p.is_dir() {
            for e in std::fs::read_dir(&p)? {
                a_voir.push(e?.path());
            }
            continue;
        }
        let dit = || format!("idpCertPath: {}", p.display());
        let pem = std::fs::read(&p).with_context(dit)?;
        for c in rustls_pemfile::certs(&mut pem.as_slice()) {
            out.push(c.with_context(dit)?.to_vec());
        }
    }
    Ok(out)
}

impl Fournisseur {
    pub fn lire(arbre: &ConfTree, etc: &Path, nom: &str) -> Result<Fournisseur> {
        let conf = arbre.merged(CONF);
        if !conf.stanzas.contains_key(nom) {
            bail!("The strategy '{nom}' does not exist.");
        }
        let de = |s: &str, cle: &str| conf.valeur(s, cle).unwrap_or_default().trim().to_string();
        let v = |cle: &str| de(nom, cle);
        let voulu = |cle: &str| match v(cle) {
            x if x.is_empty() => Err(anyhow!(
                "The following required arguments are missing: {cle}."
            )),
            x => Ok(x),
        };
        let vrai = |cle: &str, defaut: bool| match v(cle) {
            x if x.is_empty() => defaut,
            x => booleen(&x),
        };
        if !vrai("signedAssertion", true) {
            bail!("signedAssertion = false is refused: anyone could sign in as anyone.");
        }
        let mut public = voulu("fqdn")?;
        if !public.contains("://") {
            public = format!("https://{public}");
        }
        let mut public = adresse_web("fqdn", public)?
            .trim_end_matches('/')
            .to_string();
        match v("redirectPort").as_str() {
            "" | "0" => {}
            p if p.parse::<u16>().is_ok() => public = format!("{public}:{p}"),
            p => bail!("redirectPort: '{p}' is not a port."),
        }
        let racine = etc.join(CERTIFICATS);
        let chemin = v("idpCertPath");
        if Path::new(&chemin).components().any(|c| {
            !matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        }) {
            bail!("idpCertPath is relative to $SPLUNK_HOME/etc/auth/idpCerts.");
        }
        let lus = certificats(&match chemin.is_empty() {
            true => racine,
            false => racine.join(&chemin),
        })?;
        let cles = lus
            .iter()
            .map(|c| signature::cle_publique(c))
            .collect::<Result<Vec<_>>>()
            .context("idpCertPath")?;
        if cles.is_empty() {
            bail!("idpCertPath: no certificate of the identity provider was found.");
        }
        let ou = |x: String, defaut: &str| if x.is_empty() { defaut.into() } else { x };
        let (signataire, certificat) = match vrai("signAuthnRequest", true) {
            false => (None, None),
            true => {
                let home = etc.parent().unwrap_or(etc).to_string_lossy().into_owned();
                let ouvrir = |p: &Path| -> Result<(String, Signataire)> {
                    let dit = || format!("signAuthnRequest: {}", p.display());
                    let pem = std::fs::read_to_string(p).with_context(dit)?;
                    let s = Signataire::lire(&pem, &v("signatureAlgorithm")).with_context(dit)?;
                    Ok((pem, s))
                };
                let chemin = |p: &str| PathBuf::from(p.trim().replace("$SPLUNK_HOME", &home));
                let serveur = arbre.merged("server.conf");
                let serveur = serveur.valeur("sslConfig", "serverCert");
                let du_serveur = || {
                    let r = ouvrir(&chemin(serveur?)).ok()?;
                    matches!(r.1, Signataire::Rsa(..)).then_some(r)
                };
                let (pem, s) = match v("clientCert") {
                    p if !p.is_empty() => ouvrir(&chemin(&p))?,
                    _ => match du_serveur() {
                        Some(r) => r,
                        None => {
                            let p = etc.join(A_SIGNER);
                            if !p.exists() {
                                crate::tls::creer_certificat_rsa(&p, "UrbexSAML")?;
                            }
                            ouvrir(&p)?
                        }
                    },
                };
                let c = rustls_pemfile::certs(&mut pem.as_bytes()).next();
                (Some(s), c.transpose()?.map(|c| c.to_vec()))
            }
        };
        let redirection = match v("ssoBinding").to_lowercase().replace('-', "").as_str() {
            "" | "httppost" => false,
            "httpredirect" => true,
            x => bail!("ssoBinding: '{x}' is not supported."),
        };
        let mut roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (role, groupes) in conf.cles(ROLES) {
            for g in liste(groupes, &[';']) {
                roles.entry(g).or_default().insert(role.to_string());
            }
        }
        let ensemble = |cle: &str| liste(&v(cle), &[',']).into_iter().collect::<BTreeSet<_>>();
        Ok(Fournisseur {
            nom: nom.to_string(),
            entite: voulu("entityId")?,
            emetteur: voulu("issuerId")?,
            adresse: adresse_web("idpSSOUrl", voulu("idpSSOUrl")?)?,
            redirection,
            public,
            ecart_ms: ou(v("assertionTimeSkew"), "120")
                .parse::<u32>()
                .map(|s| i64::from(s) * 1000)
                .map_err(|_| anyhow!("assertionTimeSkew is not a number of seconds."))?,
            attendu: Attendu {
                cles,
                signatures: liste(
                    &ou(
                        v("inboundSignatureAlgorithm"),
                        "RSA-SHA256;RSA-SHA384;RSA-SHA512",
                    ),
                    &[';'],
                ),
                empreintes: liste(
                    &ou(v("inboundDigestMethod"), "SHA256;SHA384;SHA512"),
                    &[';'],
                ),
            },
            entiere: !vrai("allowPartialSignatures", true),
            signataire,
            certificat,
            format_du_nom: v("nameIdFormat"),
            attribut_role: ou(de(ATTRIBUTS, "role"), "role"),
            attribut_nom: ou(de(ATTRIBUTS, "realName"), "realName"),
            attribut_courriel: ou(de(ATTRIBUTS, "mail"), "mail"),
            exclus: ensemble("excludedUsers")
                .into_iter()
                .map(|u| u.to_lowercase())
                .collect(),
            roles,
            meme_nom: vrai("enableAutoMappedRoles", true),
            sans_meme_nom: match ensemble("excludedAutoMappedRoles") {
                l if l.is_empty() => ["admin", "power"].map(String::from).into(),
                l => l,
            },
            defaut: v("defaultRoleIfMissing"),
        })
    }

    /// Adresse ou le fournisseur renvoie le navigateur.
    pub fn retour(&self) -> String {
        format!("{}/saml/acs", self.public)
    }

    /// Demande de connexion `id`.
    pub fn demander(&self, id: &str, ms: i64) -> Result<Demande> {
        // Ecrit d'emblee en forme canonique : la signature porte dessus.
        let politique = match self.format_du_nom.as_str() {
            "" => "<samlp:NameIDPolicy AllowCreate=\"true\"></samlp:NameIDPolicy>".to_string(),
            f => format!(
                "<samlp:NameIDPolicy AllowCreate=\"true\" Format=\"{}\"></samlp:NameIDPolicy>",
                echapper(f, true)
            ),
        };
        let ecrire = |signature: &str| {
            format!(
                "<samlp:AuthnRequest xmlns:samlp=\"{PROTOCOLE}\" AssertionConsumerServiceURL=\"{}\" \
                 Destination=\"{}\" ID=\"{id}\" IssueInstant=\"{}\" ProtocolBinding=\"{POST}\" Version=\"2.0\">\
                 <saml:Issuer xmlns:saml=\"{ASSERTION}\">{}</saml:Issuer>{signature}{politique}</samlp:AuthnRequest>",
                echapper(&self.retour(), true),
                echapper(&self.adresse, true),
                date(ms),
                echapper(&self.entite, false),
            )
        };
        if !self.redirection {
            let xml = match &self.signataire {
                None => ecrire(""),
                Some(s) => ecrire(&s.envelopper(id, &ecrire(""))?),
            };
            return Ok(Demande {
                adresse: self.adresse.clone(),
                champs: vec![("SAMLRequest".into(), STANDARD.encode(xml))],
            });
        }
        let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(ecrire("").as_bytes())?;
        let mut l = format!("SAMLRequest={}", coder(&STANDARD.encode(z.finish()?)));
        if let Some(s) = &self.signataire {
            l += &format!("&SigAlg={}", coder(s.algorithme()));
            let valeur = STANDARD.encode(s.signer(l.as_bytes())?);
            l += &format!("&Signature={}", coder(&valeur));
        }
        let lien = if self.adresse.contains('?') { '&' } else { '?' };
        Ok(Demande {
            adresse: format!("{}{lien}{l}", self.adresse),
            champs: Vec::new(),
        })
    }

    /// Verifie une reponse, en base64. L'appelant verifie encore la demande.
    pub fn recevoir(&self, reponse: &str, ms: i64) -> Result<Personne> {
        let compact: String = reponse.split_ascii_whitespace().collect();
        let xml = STANDARD.decode(compact).context("SAMLResponse")?;
        let xml = String::from_utf8(xml).context("SAMLResponse")?;
        // Sans DTD, donc sans entites.
        let doc = Document::parse(&xml).context("SAMLResponse")?;
        let r = doc.root_element();
        if !r.has_tag_name((PROTOCOLE, "Response")) {
            bail!("this is not a SAML response");
        }
        let retour = self.retour();
        if r.attribute("Destination").is_some_and(|d| d != retour) {
            bail!("the response is meant for another address");
        }
        let statut = seul(seul(r, PROTOCOLE, "Status")?, PROTOCOLE, "StatusCode")?;
        if statut.attribute("Value") != Some(SUCCES) {
            let dedans = enfants(statut, PROTOCOLE, "StatusCode").next();
            let code = dedans.unwrap_or(statut).attribute("Value");
            bail!("the identity provider answered {}", code.unwrap_or("?"));
        }
        if enfants(r, ASSERTION, "EncryptedAssertion").next().is_some() {
            bail!("encrypted assertions are not supported");
        }
        let a = seul(r, ASSERTION, "Assertion")?;
        let toute = signature::verifier(&doc, r, &self.attendu).context("response")?;
        let seule = signature::verifier(&doc, a, &self.attendu).context("assertion")?;
        match (toute, seule) {
            (true, _) => {}
            (false, true) if !self.entiere => {}
            (false, true) => bail!("the whole response must be signed"),
            (false, false) => bail!("the response is not signed"),
        }
        // A partir d'ici, tout se lit dans l'assertion, signee dans les deux cas.
        if texte(seul(a, ASSERTION, "Issuer")?)? != self.emetteur {
            bail!("the assertion comes from another issuer than issuerId");
        }
        let encore = |n: Node| -> Result<Option<i64>> {
            if instant(n, "NotBefore")?.is_some_and(|t| t > ms + self.ecart_ms) {
                bail!("the assertion is not valid yet: check the clocks");
            }
            let fin = instant(n, "NotOnOrAfter")?;
            if fin.is_some_and(|t| t <= ms - self.ecart_ms) {
                bail!("the assertion has expired: check the clocks");
            }
            Ok(fin)
        };
        let conditions = seul(a, ASSERTION, "Conditions")?;
        encore(conditions)?;
        let mut public = enfants(conditions, ASSERTION, "AudienceRestriction").peekable();
        if public.peek().is_none() {
            bail!("the assertion does not say for whom it is");
        }
        for p in public {
            let mut l = enfants(p, ASSERTION, "Audience");
            if !l.any(|x| texte(x).is_ok_and(|t| t == self.entite)) {
                bail!("the assertion is meant for another service than entityId");
            }
        }
        let sujet = seul(a, ASSERTION, "Subject")?;
        let mut demande = None;
        for c in enfants(sujet, ASSERTION, "SubjectConfirmation") {
            let Some(d) = enfants(c, ASSERTION, "SubjectConfirmationData").next() else {
                continue;
            };
            if c.attribute("Method") == Some(PORTEUR)
                && d.attribute("Recipient") == Some(&retour)
                && encore(d)?.is_some()
            {
                demande = d.attribute("InResponseTo");
            }
        }
        let demande = demande.filter(|d| !d.is_empty()).ok_or_else(|| {
            anyhow!("the assertion answers no request, or is meant for another address")
        })?;
        if r.attribute("InResponseTo").is_some_and(|d| d != demande) {
            bail!("the response and its assertion answer different requests");
        }
        let session = enfants(a, ASSERTION, "AuthnStatement").next();
        let session = session.ok_or_else(|| anyhow!("the assertion states no sign-in"))?;
        let mut p = Personne {
            nom: texte(seul(sujet, ASSERTION, "NameID")?)?.to_lowercase(),
            nom_complet: String::new(),
            email: String::new(),
            groupes: BTreeSet::new(),
            fin: instant(session, "SessionNotOnOrAfter")?,
            demande: demande.to_string(),
        };
        if self.exclus.contains(&p.nom) {
            bail!("'{}' is one of the excludedUsers", p.nom);
        }
        for e in enfants(a, ASSERTION, "AttributeStatement") {
            for x in enfants(e, ASSERTION, "Attribute") {
                let nom = x.attribute("Name").unwrap_or_default();
                let l: Vec<String> = enfants(x, ASSERTION, "AttributeValue")
                    .map(texte)
                    .collect::<Result<_>>()?;
                let mut l = l.into_iter().filter(|v| !v.is_empty());
                if nom == self.attribut_role {
                    p.groupes.extend(l);
                } else if nom == self.attribut_nom {
                    p.nom_complet = l.next().unwrap_or_default();
                } else if nom == self.attribut_courriel {
                    p.email = l.next().unwrap_or_default();
                }
            }
        }
        Ok(p)
    }

    /// Roles que donnent des groupes, parmi ceux qui existent.
    pub fn roles<'a>(
        &self,
        groupes: impl IntoIterator<Item = &'a String>,
        connu: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let mut out = BTreeSet::new();
        let mut vide = true;
        for g in groupes {
            vide = false;
            match self.roles.get(g) {
                Some(l) => out.extend(l.iter().cloned()),
                None if self.meme_nom && connu(g) && !self.sans_meme_nom.contains(g) => {
                    out.insert(g.clone());
                }
                None => {}
            }
        }
        if vide && self.meme_nom && !self.defaut.is_empty() {
            out.insert(self.defaut.clone());
        }
        out.into_iter().filter(|r| connu(r)).collect()
    }

    /// Metadonnees de ce serveur, a donner au fournisseur.
    pub fn metadonnees(&self) -> String {
        let cle = self.certificat.as_ref().map(|c| {
            format!(
                "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{DSIG}\"><ds:X509Data>\
                 <ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
                STANDARD.encode(c)
            )
        });
        format!(
            "<md:EntityDescriptor xmlns:md=\"{METADONNEES}\" entityID=\"{}\"><md:SPSSODescriptor \
             AuthnRequestsSigned=\"{}\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"{PROTOCOLE}\">{}\
             <md:AssertionConsumerService Binding=\"{POST}\" Location=\"{}\" index=\"0\"/>\
             </md:SPSSODescriptor></md:EntityDescriptor>",
            echapper(&self.entite, true),
            self.signataire.is_some(),
            cle.unwrap_or_default(),
            echapper(&self.retour(), true),
        )
    }
}

/// Lit les metadonnees d'un fournisseur.
pub fn lire_metadonnees(xml: &str) -> Result<Metadonnees> {
    let doc = Document::parse(xml.trim_start_matches('\u{feff}').trim())
        .context("These metadata are not valid XML")?;
    let fournisseurs = doc
        .descendants()
        .filter(|n| n.has_tag_name((METADONNEES, "IDPSSODescriptor")));
    let l: Vec<Node> = fournisseurs.collect();
    let [f] = l.as_slice() else {
        bail!(
            "These metadata describe {} identity providers instead of one.",
            l.len()
        );
    };
    let f = *f;
    let entite = f.ancestors().find_map(|n| n.attribute("entityID"));
    let service = |liaison: &str| {
        let mut l = enfants(f, METADONNEES, "SingleSignOnService");
        l.find(|s| s.attribute("Binding") == Some(liaison))?
            .attribute("Location")
    };
    let (adresse, redirection) = match (service(POST), service(REDIRECT)) {
        (Some(a), _) => (a, false),
        (_, Some(a)) => (a, true),
        _ => bail!("These metadata give no sign-in address (HTTP-POST or HTTP-Redirect)."),
    };
    let mut certificats = Vec::new();
    for k in enfants(f, METADONNEES, "KeyDescriptor") {
        if k.attribute("use").is_some_and(|u| u != "signing") {
            continue;
        }
        let l = k
            .descendants()
            .filter(|n| n.has_tag_name((DSIG, "X509Certificate")));
        for c in l {
            let t: String = texte(c)?.split_ascii_whitespace().collect();
            let c = STANDARD.decode(t).context("X509Certificate")?;
            signature::cle_publique(&c)?;
            certificats.push(c);
        }
    }
    if certificats.is_empty() {
        bail!("These metadata hold no signing certificate.");
    }
    Ok(Metadonnees {
        emetteur: entite
            .ok_or_else(|| anyhow!("These metadata have no entityID."))?
            .to_string(),
        adresse: adresse_web("SingleSignOnService", adresse.to_string())?,
        redirection,
        signer: f.attribute("WantAuthnRequestsSigned").is_some_and(booleen),
        certificats,
    })
}

fn coder(t: &str) -> String {
    t.bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

/// Un certificat en PEM.
pub fn pem(der: &[u8]) -> String {
    let b = STANDARD.encode(der);
    let l: Vec<&str> = (0..b.len())
        .step_by(64)
        .map(|i| &b[i..(i + 64).min(b.len())])
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        l.join("\n")
    )
}

#[cfg(test)]
mod essais;

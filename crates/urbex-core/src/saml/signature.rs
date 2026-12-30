//! Signatures XML des messages SAML, dans le seul profil qu'ils emploient :
//! une reference a l'element qui porte la signature, sa forme canonique
//! exclusive, et RSA. Tout autre montage est refuse.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::signature as sig;
use roxmltree::{Document, Node};
use std::collections::BTreeMap;

pub const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPPEE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// Empreintes et signatures admises, par le nom que leur donne Splunk.
const EMPREINTES: &[(&str, &str)] = &[
    ("SHA256", "http://www.w3.org/2001/04/xmlenc#sha256"),
    ("SHA384", "http://www.w3.org/2001/04/xmldsig-more#sha384"),
    ("SHA512", "http://www.w3.org/2001/04/xmlenc#sha512"),
];
const SIGNATURES: &[(&str, &str)] = &[
    (
        "RSA-SHA256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    ),
    (
        "RSA-SHA384",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    ),
    (
        "RSA-SHA512",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    ),
];
const ECDSA_256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const ECDSA_384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

pub fn echapper(t: &str, attribut: bool) -> String {
    let mut out = String::with_capacity(t.len());
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '\r' => out.push_str("&#xD;"),
            '>' if !attribut => out.push_str("&gt;"),
            '"' if attribut => out.push_str("&quot;"),
            '\t' if attribut => out.push_str("&#x9;"),
            '\n' if attribut => out.push_str("&#xA;"),
            c => out.push(c),
        }
    }
    out
}

/// Nom d'un element tel qu'il est ecrit : roxmltree ne garde pas le prefixe.
fn nom_ecrit<'a>(doc: &'a Document, n: Node) -> &'a str {
    let t = &doc.input_text()[n.range().start + 1..];
    let fin = t.find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'));
    &t[..fin.unwrap_or(t.len())]
}

fn prefixe(nom: &str) -> &str {
    nom.split_once(':').map_or("", |(p, _)| p)
}

/// Forme canonique exclusive, sans commentaires. `sans` est retire ;
/// `inclus` sont les prefixes d'`InclusiveNamespaces`.
pub fn canoniser(doc: &Document, n: Node, sans: Option<Node>, inclus: &[&str]) -> String {
    let mut out = String::new();
    ecrire(doc, n, sans, inclus, &BTreeMap::new(), &mut out);
    out
}

fn ecrire(
    doc: &Document,
    n: Node,
    sans: Option<Node>,
    inclus: &[&str],
    rendus: &BTreeMap<String, String>,
    out: &mut String,
) {
    if sans == Some(n) {
        return;
    }
    if n.is_text() {
        out.push_str(&echapper(n.text().unwrap_or_default(), false));
    } else if let Some(pi) = n.pi() {
        out.push_str("<?");
        out.push_str(pi.target);
        if let Some(v) = pi.value {
            out.push(' ');
            out.push_str(v);
        }
        out.push_str("?>");
    }
    if !n.is_element() {
        return;
    }
    let nom = nom_ecrit(doc, n);
    // Les espaces de noms employes ici, et ceux qu'impose `PrefixList`.
    let mut voulus: BTreeMap<String, String> = BTreeMap::new();
    let espace = n.tag_name().namespace().unwrap_or_default();
    voulus.insert(prefixe(nom).to_string(), espace.to_string());
    let mut attributs: Vec<(&str, &str, &str, &str)> = n
        .attributes()
        .map(|a| {
            let ecrit = &doc.input_text()[a.range_qname()];
            (
                a.namespace().unwrap_or_default(),
                a.name(),
                ecrit,
                a.value(),
            )
        })
        .collect();
    for (uri, _, ecrit, _) in &attributs {
        let p = prefixe(ecrit);
        if !p.is_empty() {
            voulus.insert(p.to_string(), uri.to_string());
        }
    }
    for p in inclus {
        let (cle, nom) = match *p {
            "#default" => ("", None),
            p => (p, Some(p)),
        };
        if let Some(uri) = n.lookup_namespace_uri(nom) {
            voulus.insert(cle.to_string(), uri.to_string());
        }
    }
    voulus.remove("xml");
    let mut suite = rendus.clone();
    out.push('<');
    out.push_str(nom);
    for (p, uri) in voulus {
        if rendus.get(&p).map_or("", String::as_str) == uri {
            continue;
        }
        let attribut = if p.is_empty() {
            "xmlns".to_string()
        } else {
            format!("xmlns:{p}")
        };
        out.push_str(&format!(" {attribut}=\"{}\"", echapper(&uri, true)));
        suite.insert(p, uri);
    }
    attributs.sort_by_key(|(uri, nom, ..)| (*uri, *nom));
    for (_, _, ecrit, v) in attributs {
        out.push_str(&format!(" {ecrit}=\"{}\"", echapper(v, true)));
    }
    out.push('>');
    for e in n.children() {
        ecrire(doc, e, sans, inclus, &suite, out);
    }
    out.push_str("</");
    out.push_str(nom);
    out.push('>');
}

/// Enfants d'un nom et d'un espace de noms donnes.
pub fn enfants<'a, 'i>(
    n: Node<'a, 'i>,
    espace: &'static str,
    nom: &'static str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    n.children().filter(move |e| e.has_tag_name((espace, nom)))
}

/// Le seul enfant de ce nom.
pub fn seul<'a, 'i>(
    n: Node<'a, 'i>,
    espace: &'static str,
    nom: &'static str,
) -> Result<Node<'a, 'i>> {
    let mut l = enfants(n, espace, nom);
    match (l.next(), l.next()) {
        (Some(e), None) => Ok(e),
        (None, _) => bail!("<{nom}> is missing"),
        _ => bail!("several <{nom}>"),
    }
}

/// Tout le texte d'un element. Un commentaire ne le coupe pas, comme dans la
/// forme signee ; un element a l'interieur est refuse.
pub fn texte(n: Node) -> Result<String> {
    if n.children().any(|e| e.is_element()) {
        bail!("<{}> should only hold text", n.tag_name().name());
    }
    let l = n.children().filter(|e| e.is_text());
    let t: String = l.filter_map(|e| e.text()).collect();
    Ok(t.trim().to_string())
}

fn base64(n: Node) -> Result<Vec<u8>> {
    let t: String = texte(n)?.split_ascii_whitespace().collect();
    STANDARD
        .decode(t)
        .with_context(|| format!("<{}>", n.tag_name().name()))
}

/// Ce que ce serveur accepte d'une signature.
#[derive(Debug, Clone)]
pub struct Attendu {
    /// Cles publiques RSA, en PKCS#1.
    pub cles: Vec<Vec<u8>>,
    /// Noms de Splunk : `RSA-SHA256`, `SHA256`…
    pub signatures: Vec<String>,
    pub empreintes: Vec<String>,
}

fn admis(table: &'static [(&str, &str)], uri: &str, permis: &[String]) -> Result<&'static str> {
    let (nom, _) = table
        .iter()
        .find(|(_, u)| *u == uri)
        .ok_or_else(|| anyhow!("the algorithm {uri} is not supported"))?;
    if !permis.iter().any(|p| p.eq_ignore_ascii_case(nom)) {
        bail!("the algorithm {nom} is not allowed by the settings");
    }
    Ok(nom)
}

pub fn empreinte(nom: &str, octets: &[u8]) -> Vec<u8> {
    use ring::digest;
    let a = match nom {
        "SHA512" => &digest::SHA512,
        "SHA384" => &digest::SHA384,
        _ => &digest::SHA256,
    };
    digest::digest(a, octets).as_ref().to_vec()
}

/// Verifie que `element` est signe en entier. `Ok(false)` : il ne porte pas de
/// signature. Ce qui est lu ensuite doit l'etre dans cet element-la.
pub fn verifier(doc: &Document, element: Node, attendu: &Attendu) -> Result<bool> {
    if enfants(element, DSIG, "Signature").next().is_none() {
        return Ok(false);
    }
    let signature = seul(element, DSIG, "Signature")?;
    let infos = seul(signature, DSIG, "SignedInfo")?;
    let algorithme = |n: Node| n.attribute("Algorithm").unwrap_or_default().to_string();
    if algorithme(seul(infos, DSIG, "CanonicalizationMethod")?) != EXC_C14N {
        bail!("only the exclusive canonical form is supported");
    }
    let reference = seul(infos, DSIG, "Reference")?;
    let id = element.attribute("ID").filter(|i| !i.is_empty());
    let id = id.ok_or_else(|| anyhow!("the signed element has no ID"))?;
    if reference.attribute("URI") != Some(&format!("#{id}")) {
        bail!("the signature covers another element");
    }
    // Deux elements du meme nom : on ne saurait pas lequel est signe.
    let homonymes = doc.descendants().filter(|n| {
        n.attributes()
            .any(|a| a.name().eq_ignore_ascii_case("id") && a.value() == id)
    });
    if homonymes.count() != 1 {
        bail!("the ID of the signed element is not unique");
    }
    let mut inclus: Vec<&str> = Vec::new();
    let mut enveloppee = false;
    for t in enfants(seul(reference, DSIG, "Transforms")?, DSIG, "Transform") {
        match t.attribute("Algorithm").unwrap_or_default() {
            ENVELOPPEE => enveloppee = true,
            EXC_C14N => inclus = prefixes(t),
            autre => bail!("the transform {autre} is not supported"),
        }
    }
    if !enveloppee {
        bail!("the signature does not declare itself enveloped");
    }
    let methode = algorithme(seul(reference, DSIG, "DigestMethod")?);
    let nom = admis(EMPREINTES, &methode, &attendu.empreintes)?;
    let contenu = canoniser(doc, element, Some(signature), &inclus);
    if empreinte(nom, contenu.as_bytes()) != base64(seul(reference, DSIG, "DigestValue")?)? {
        bail!("the message was changed after its signature");
    }
    let methode = algorithme(seul(infos, DSIG, "SignatureMethod")?);
    let algo: &dyn sig::VerificationAlgorithm =
        match admis(SIGNATURES, &methode, &attendu.signatures)? {
            "RSA-SHA512" => &sig::RSA_PKCS1_2048_8192_SHA512,
            "RSA-SHA384" => &sig::RSA_PKCS1_2048_8192_SHA384,
            _ => &sig::RSA_PKCS1_2048_8192_SHA256,
        };
    let inclus = prefixes(seul(infos, DSIG, "CanonicalizationMethod")?);
    let signe = canoniser(doc, infos, None, &inclus);
    let valeur = base64(seul(signature, DSIG, "SignatureValue")?)?;
    let bonne = attendu.cles.iter().any(|c| {
        let cle = sig::UnparsedPublicKey::new(algo, c);
        cle.verify(signe.as_bytes(), &valeur).is_ok()
    });
    match bonne {
        true => Ok(true),
        false => bail!("the signature matches no certificate of the identity provider"),
    }
}

fn prefixes<'a>(n: Node<'a, '_>) -> Vec<&'a str> {
    let l = enfants(n, EXC_C14N, "InclusiveNamespaces").next();
    let l = l.and_then(|e| e.attribute("PrefixList"));
    l.unwrap_or_default().split_ascii_whitespace().collect()
}

/// Cle publique RSA d'un certificat, en PKCS#1.
pub fn cle_publique(certificat: &[u8]) -> Result<Vec<u8>> {
    let (_, c) = x509_parser::parse_x509_certificate(certificat)
        .map_err(|e| anyhow!("unreadable certificate: {e}"))?;
    let cle = c.public_key();
    match cle.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(_)) => Ok(cle.subject_public_key.data.to_vec()),
        _ => bail!("only RSA certificates are supported"),
    }
}

/// La cle de ce serveur, qui signe ses demandes.
pub enum Signataire {
    Rsa(sig::RsaKeyPair, &'static str),
    Ecdsa(sig::EcdsaKeyPair, &'static str),
}

impl std::fmt::Debug for Signataire {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Signataire")
    }
}

impl Signataire {
    /// `algorithme` : `signatureAlgorithm`, pour une cle RSA.
    pub fn lire(pem: &str, algorithme: &str) -> Result<Signataire> {
        let cle = rustls_pemfile::private_key(&mut pem.as_bytes())?
            .ok_or_else(|| anyhow!("no private key"))?;
        let der = cle.secret_der();
        let rsa = sig::RsaKeyPair::from_pkcs8(der).or_else(|_| sig::RsaKeyPair::from_der(der));
        if let Ok(c) = rsa {
            let nom = match algorithme {
                "" => "RSA-SHA256",
                a => SIGNATURES
                    .iter()
                    .map(|(n, _)| *n)
                    .find(|n| n.eq_ignore_ascii_case(a))
                    .ok_or_else(|| anyhow!("signatureAlgorithm: '{a}' is not supported"))?,
            };
            return Ok(Signataire::Rsa(c, nom));
        }
        let hasard = ring::rand::SystemRandom::new();
        [
            (&sig::ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_256),
            (&sig::ECDSA_P384_SHA384_FIXED_SIGNING, ECDSA_384),
        ]
        .into_iter()
        .find_map(|(courbe, uri)| {
            let c = sig::EcdsaKeyPair::from_pkcs8(courbe, der, &hasard).ok()?;
            Some(Signataire::Ecdsa(c, uri))
        })
        .ok_or_else(|| anyhow!("this private key cannot sign: use RSA, ECDSA P-256 or P-384"))
    }

    pub fn algorithme(&self) -> &'static str {
        match self {
            Signataire::Ecdsa(_, uri) => uri,
            Signataire::Rsa(_, nom) => {
                let l = SIGNATURES.iter().find(|(n, _)| n == nom);
                l.map_or("", |(_, uri)| uri)
            }
        }
    }

    pub fn signer(&self, octets: &[u8]) -> Result<Vec<u8>> {
        let hasard = ring::rand::SystemRandom::new();
        match self {
            Signataire::Ecdsa(c, _) => {
                let s = c.sign(&hasard, octets);
                Ok(s.map_err(|_| anyhow!("signature failed"))?
                    .as_ref()
                    .to_vec())
            }
            Signataire::Rsa(c, nom) => {
                let algo: &'static dyn sig::RsaEncoding = match *nom {
                    "RSA-SHA512" => &sig::RSA_PKCS1_SHA512,
                    "RSA-SHA384" => &sig::RSA_PKCS1_SHA384,
                    _ => &sig::RSA_PKCS1_SHA256,
                };
                let mut out = vec![0; c.public().modulus_len()];
                c.sign(algo, &hasard, octets, &mut out)
                    .map_err(|_| anyhow!("signature failed"))?;
                Ok(out)
            }
        }
    }

    /// Element `<ds:Signature>` d'un message deja ecrit en forme canonique.
    pub fn envelopper(&self, id: &str, canonique: &str) -> Result<String> {
        let d = STANDARD.encode(empreinte("SHA256", canonique.as_bytes()));
        let infos = |espace: &str| {
            format!(
                "<ds:SignedInfo{espace}><ds:CanonicalizationMethod Algorithm=\"{EXC_C14N}\"></ds:CanonicalizationMethod>\
                 <ds:SignatureMethod Algorithm=\"{}\"></ds:SignatureMethod><ds:Reference URI=\"#{id}\"><ds:Transforms>\
                 <ds:Transform Algorithm=\"{ENVELOPPEE}\"></ds:Transform><ds:Transform Algorithm=\"{EXC_C14N}\"></ds:Transform>\
                 </ds:Transforms><ds:DigestMethod Algorithm=\"{}\"></ds:DigestMethod><ds:DigestValue>{d}</ds:DigestValue>\
                 </ds:Reference></ds:SignedInfo>",
                self.algorithme(),
                EMPREINTES[0].1,
            )
        };
        // `SignedInfo` se signe seul : il porte alors son espace de noms.
        let espace = format!(" xmlns:ds=\"{DSIG}\"");
        let valeur = STANDARD.encode(self.signer(infos(&espace).as_bytes())?);
        Ok(format!(
            "<ds:Signature{espace}>{}<ds:SignatureValue>{valeur}</ds:SignatureValue></ds:Signature>",
            infos("")
        ))
    }
}

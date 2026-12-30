use super::signature::{canoniser, Signataire};
use super::*;

/// Certificat et cle qui ne servent qu'ici.
const PEM: &str = include_str!("essai.pem");
const ICI: &str = "https://urbex.example.org";
const MAINTENANT: i64 = 1_800_000_000_000;

/// Formes canoniques calculees par libxml2.
#[test]
fn la_forme_canonique_est_celle_de_libxml2() {
    let l: Vec<(String, String, i64, String)> =
        serde_json::from_str(include_str!("c14n.json")).unwrap();
    assert!(l.len() > 8);
    for (xml, inclus, rang, attendu) in l {
        let doc = Document::parse(&xml).unwrap();
        let racine = doc.root_element();
        let n = match rang {
            -1 => racine,
            // lxml compte aussi les instructions et les commentaires.
            r => racine
                .children()
                .filter(|n| !n.is_text())
                .nth(r as usize)
                .unwrap(),
        };
        let inclus: Vec<&str> = inclus.split_whitespace().collect();
        assert_eq!(canoniser(&doc, n, None, &inclus), attendu, "{xml} {rang}");
    }
}

fn installation(nom: &str, conf: &str) -> Result<Fournisseur> {
    let etc = std::env::temp_dir().join(format!("urbex-saml-{nom}-{}", std::process::id()));
    std::fs::create_dir_all(etc.join(CERTIFICATS)).unwrap();
    std::fs::create_dir_all(etc.join("system/local")).unwrap();
    std::fs::write(etc.join("auth/server.pem"), PEM).unwrap();
    std::fs::write(etc.join(CERTIFICATS).join("idp.pem"), PEM).unwrap();
    let base = format!(
        "[authentication]\nauthType = SAML\nauthSettings = idp\n[idp]\nentityId = urbex\nissuerId = https://idp/a\n\
         idpSSOUrl = https://idp/sso\nfqdn = {ICI}\nexcludedUsers = Root\n\
         [roleMap_SAML]\npower = exploitants;autres\n"
    );
    let serveur = "[sslConfig]\nserverCert = $SPLUNK_HOME/etc/auth/server.pem\n"
        .replace("$SPLUNK_HOME/etc", &etc.to_string_lossy());
    std::fs::write(etc.join("system/local/server.conf"), serveur).unwrap();
    let texte = base.replace("[idp]\n", &format!("[idp]\n{conf}\n"));
    std::fs::write(etc.join("system/local").join(CONF), texte).unwrap();
    let arbre = ConfTree::load_etc(&etc)?;
    let f = Fournisseur::lire(&arbre, &etc, "idp");
    let _ = std::fs::remove_dir_all(&etc);
    f
}

/// Une reponse bien formee, dont chaque morceau se change.
#[derive(Clone)]
struct Reponse {
    emetteur: &'static str,
    public: &'static str,
    destinataire: String,
    demande: &'static str,
    nom: &'static str,
    avant: i64,
    apres: i64,
    signe_assertion: bool,
    signe_reponse: bool,
}

impl Default for Reponse {
    fn default() -> Self {
        Reponse {
            emetteur: "https://idp/a",
            public: "urbex",
            destinataire: format!("{ICI}/saml/acs"),
            demande: "_demande",
            nom: "Alice@Example.org",
            avant: MAINTENANT - 60_000,
            apres: MAINTENANT + 60_000,
            signe_assertion: true,
            signe_reponse: false,
        }
    }
}

impl Reponse {
    fn xml(&self) -> String {
        let s = Signataire::lire(PEM, "").unwrap();
        let (avant, apres) = (date(self.avant), date(self.apres));
        let assertion = |signature: &str| {
            format!(
                "<saml:Assertion xmlns:saml=\"{ASSERTION}\" ID=\"_a\" IssueInstant=\"{avant}\" Version=\"2.0\">\
                 <saml:Issuer>{}</saml:Issuer>{signature}<saml:Subject><saml:NameID>{}</saml:NameID>\
                 <saml:SubjectConfirmation Method=\"{PORTEUR}\"><saml:SubjectConfirmationData InResponseTo=\"{}\" \
                 NotOnOrAfter=\"{apres}\" Recipient=\"{}\"></saml:SubjectConfirmationData></saml:SubjectConfirmation>\
                 </saml:Subject><saml:Conditions NotBefore=\"{avant}\" NotOnOrAfter=\"{apres}\"><saml:AudienceRestriction>\
                 <saml:Audience>{}</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
                 <saml:AuthnStatement AuthnInstant=\"{avant}\"></saml:AuthnStatement><saml:AttributeStatement>\
                 <saml:Attribute Name=\"role\"><saml:AttributeValue>exploitants</saml:AttributeValue>\
                 <saml:AttributeValue>user</saml:AttributeValue></saml:Attribute><saml:Attribute Name=\"mail\">\
                 <saml:AttributeValue>a@b.c</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>",
                self.emetteur, self.nom, self.demande, self.destinataire, self.public
            )
        };
        let a = match self.signe_assertion {
            true => assertion(&s.envelopper("_a", &assertion("")).unwrap()),
            false => assertion(""),
        };
        let reponse = |signature: &str| {
            format!(
                "<samlp:Response xmlns:samlp=\"{PROTOCOLE}\" Destination=\"{ICI}/saml/acs\" ID=\"_r\" \
                 InResponseTo=\"_demande\" Version=\"2.0\">{signature}<samlp:Status><samlp:StatusCode Value=\"{SUCCES}\">\
                 </samlp:StatusCode></samlp:Status>{a}</samlp:Response>"
            )
        };
        match self.signe_reponse {
            true => reponse(&s.envelopper("_r", &reponse("")).unwrap()),
            false => reponse(""),
        }
    }
}

fn recevoir(f: &Fournisseur, xml: &str) -> Result<Personne> {
    f.recevoir(&STANDARD.encode(xml), MAINTENANT)
}

#[test]
fn une_reponse_signee_donne_une_personne_et_ses_roles() {
    let f = installation("bon", "").unwrap();
    for (assertion, reponse) in [(true, false), (false, true), (true, true)] {
        let r = Reponse {
            signe_assertion: assertion,
            signe_reponse: reponse,
            ..Default::default()
        };
        let p = recevoir(&f, &r.xml()).unwrap();
        assert_eq!(
            (p.nom.as_str(), p.email.as_str()),
            ("alice@example.org", "a@b.c")
        );
        assert_eq!(p.demande, "_demande");
        let connus = |r: &str| ["user", "power", "admin"].contains(&r);
        assert_eq!(f.roles(&p.groupes, connus), ["power", "user"]);
        // `admin` et `power` ne se donnent que par la table.
        assert!(f.roles(&["admin".to_string()], connus).is_empty());
        assert!(f.roles(&["inconnu".to_string()], connus).is_empty());
    }
}

#[test]
fn une_reponse_douteuse_est_refusee() {
    let f = installation("faux", "").unwrap();
    let bon = Reponse::default();
    let refuse = |quoi: &str, xml: &str, attendu: &str| {
        let e = match recevoir(&f, xml) {
            Ok(p) => panic!("{quoi} : accepte {p:?}"),
            Err(e) => format!("{e:#}"),
        };
        assert!(e.contains(attendu), "{quoi} : {e}");
    };
    let cas = |quoi: &str, r: Reponse, attendu: &str| refuse(quoi, &r.xml(), attendu);
    let b = || bon.clone();
    cas(
        "sans signature",
        Reponse {
            signe_assertion: false,
            ..b()
        },
        "not signed",
    );
    cas(
        "emetteur",
        Reponse {
            emetteur: "https://autre",
            ..b()
        },
        "issuerId",
    );
    cas(
        "public",
        Reponse {
            public: "autre",
            ..b()
        },
        "entityId",
    );
    cas(
        "adresse",
        Reponse {
            destinataire: "https://autre/saml/acs".into(),
            ..b()
        },
        "another address",
    );
    cas("sans demande", Reponse { demande: "", ..b() }, "no request");
    cas(
        "autre demande",
        Reponse {
            demande: "_autre",
            ..b()
        },
        "different requests",
    );
    cas(
        "perimee",
        Reponse {
            apres: MAINTENANT - 121_000,
            ..b()
        },
        "expired",
    );
    cas(
        "future",
        Reponse {
            avant: MAINTENANT + 121_000,
            ..b()
        },
        "not valid yet",
    );
    cas("exclu", Reponse { nom: "root", ..b() }, "excludedUsers");
    // L'ecart d'horloge admis.
    let presque = Reponse {
        apres: MAINTENANT - 100_000,
        ..b()
    };
    recevoir(&f, &presque.xml()).unwrap();

    let xml = bon.xml();
    refuse(
        "nom change",
        &xml.replace("Alice@", "Mallory@"),
        "changed after",
    );
    refuse(
        "role change",
        &xml.replace(">user<", ">admin<"),
        "changed after",
    );
    // Un commentaire ne coupe pas le nom : la forme signee l'ignore.
    let coupe = xml.replace("Alice@Example.org", "Alice@<!-- x -->Example.org");
    assert_eq!(recevoir(&f, &coupe).unwrap().nom, "alice@example.org");
    refuse(
        "signature abimee",
        &xml.replace("<ds:SignatureValue>", "<ds:SignatureValue>AAAA"),
        "matches no",
    );
    let md5 = xml.replace("xmldsig-more#rsa-sha256", "xmldsig-more#rsa-md5");
    refuse("algorithme", &md5, "not supported");
    let sha1 = xml.replace("2001/04/xmlenc#sha256", "2000/09/xmldsig#sha1");
    refuse("empreinte", &sha1, "not supported");
    refuse(
        "echec",
        &xml.replace(SUCCES, "urn:x:AuthnFailed"),
        "AuthnFailed",
    );
    let entites = format!("<!DOCTYPE r [<!ENTITY x \"y\">]>{xml}");
    refuse("DTD", &entites, "SAMLResponse");
    refuse("autre message", "<a/>", "not a SAML response");

    // L'assertion signee est gardee, une fausse prend sa place.
    let i = xml.find("<saml:Assertion").unwrap();
    let j = xml.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let vraie = &xml[i..j];
    let sans = Reponse {
        nom: "mallory",
        signe_assertion: false,
        ..b()
    }
    .xml();
    let k = sans.find("<saml:Assertion").unwrap();
    let l = sans.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let fausse = &sans[k..l];
    let autour = |corps: &str| format!("{}{corps}{}", &xml[..i], &xml[j..]);
    refuse(
        "deux assertions",
        &autour(&format!("{fausse}{vraie}")),
        "several",
    );
    refuse(
        "vraie cachee",
        &autour(&format!("{fausse}<x>{vraie}</x>")),
        "not signed",
    );
    let ds = vraie.find("<ds:Signature ").unwrap();
    let fs = vraie.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let volee = &vraie[ds..fs];
    let greffe = fausse.replacen("</saml:Issuer>", &format!("</saml:Issuer>{volee}"), 1);
    refuse("signature volee", &autour(&greffe), "changed after");
    let objet = volee.replace(
        "</ds:Signature>",
        &format!("<ds:Object>{vraie}</ds:Object></ds:Signature>"),
    );
    let greffe = fausse.replacen("</saml:Issuer>", &format!("</saml:Issuer>{objet}"), 1);
    refuse("vraie dans la signature", &autour(&greffe), "not unique");
    let renomme = greffe.replacen("ID=\"_a\"", "ID=\"_b\"", 1);
    refuse("autre ID", &autour(&renomme), "another element");

    let f = installation("entiere", "allowPartialSignatures = false").unwrap();
    assert!(recevoir(&f, &xml).is_err());
    let entiere = Reponse {
        signe_reponse: true,
        ..b()
    };
    recevoir(&f, &entiere.xml()).unwrap();
}

#[test]
fn les_reglages_dangereux_sont_refuses() {
    for (conf, attendu) in [
        ("signedAssertion = false", "signedAssertion"),
        ("idpCertPath = ../../passwd", "idpCertPath"),
        ("idpCertPath = nul.pem", "idpCertPath"),
        ("ssoBinding = SOAP", "ssoBinding"),
        ("redirectPort = x", "redirectPort"),
    ] {
        let e = installation("reglages", conf).expect_err(conf);
        assert!(format!("{e:#}").contains(attendu), "{conf} : {e:#}");
    }
    assert!(adresse_web("idpSSOUrl", "javascript:alert(1)".into()).is_err());
}

/// Sa propre demande signee passe la verification qu'il applique aux autres.
#[test]
fn une_demande_est_signee() {
    let f = installation("demande", "").unwrap();
    let d = f.demander("_id", MAINTENANT).unwrap();
    assert_eq!(d.adresse, "https://idp/sso");
    let xml = String::from_utf8(STANDARD.decode(&d.champs[0].1).unwrap()).unwrap();
    let doc = Document::parse(&xml).unwrap();
    assert!(signature::verifier(&doc, doc.root_element(), &f.attendu).unwrap());

    let f = installation("redirection", "ssoBinding = HTTP-Redirect").unwrap();
    let d = f.demander("_id", MAINTENANT).unwrap();
    assert!(
        d.champs.is_empty() && d.adresse.contains("&SigAlg=") && d.adresse.contains("&Signature=")
    );

    // Les metadonnees de ce serveur portent son certificat.
    let m = f.metadonnees();
    let doc = Document::parse(&m).unwrap();
    let n = doc
        .descendants()
        .find(|n| n.has_tag_name((DSIG, "X509Certificate")));
    assert!(n.is_some());
}

/// Le certificat qu'urbex se cree est en ECDSA : un autre, en RSA, signe.
#[test]
fn un_certificat_est_cree_pour_signer() {
    let auth = std::env::temp_dir().join(format!("urbex-saml-cree-{}", std::process::id()));
    crate::tls::creer_certificat(&auth, &[]).unwrap();
    let p = auth.join("saml.pem");
    crate::tls::creer_certificat_rsa(&p, "UrbexSAML").unwrap();
    let lire = |p: &Path| {
        let pem = std::fs::read_to_string(p).unwrap();
        let c = rustls_pemfile::certs(&mut pem.as_bytes()).next().unwrap();
        (Signataire::lire(&pem, "").unwrap(), c.unwrap().to_vec())
    };
    assert!(matches!(
        lire(&auth.join("server.pem")).0,
        Signataire::Ecdsa(..)
    ));
    let (s, certificat) = lire(&p);
    assert!(matches!(s, Signataire::Rsa(..)));
    signature::cle_publique(&certificat).unwrap();
    let _ = std::fs::remove_dir_all(&auth);
}

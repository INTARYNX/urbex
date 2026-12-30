//! Sending a message by SMTP: MIME formatting and dialogue with the server, in
//! clear, in TLS or in STARTTLS.

use crate::tls::{self, Confiance};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liaison {
    Claire,
    /// `use_tls`: the link goes to TLS through STARTTLS.
    StartTls,
    /// `use_ssl`: TLS from the connection.
    Tls,
}

#[derive(Debug, Clone)]
pub struct Serveur {
    pub hote: String,
    pub port: u16,
    pub liaison: Liaison,
    /// Account and password.
    pub compte: Option<(String, String)>,
    pub confiance: Confiance,
    pub delai: Duration,
    /// Name of this node, announced to the server.
    pub nom: String,
}

#[derive(Debug, Clone)]
pub struct Piece {
    pub nom: String,
    pub genre: String,
    pub contenu: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct Message {
    pub de: String,
    pub a: Vec<String>,
    pub cc: Vec<String>,
    /// Blind recipients: absent from the headers.
    pub cci: Vec<String>,
    pub sujet: String,
    /// From 1, the highest, to 5.
    pub priorite: u8,
    pub texte: String,
    pub html: Option<String>,
    pub pieces: Vec<Piece>,
}

/// Address alone from `a@b` or `Name <a@b>`. Refuses what would escape the SMTP
/// command or the header.
pub fn adresse(texte: &str) -> Result<&str> {
    let t = texte.trim();
    let nue = match (t.rfind('<'), t.strip_suffix('>')) {
        (Some(i), Some(debut)) => &debut[i + 1..],
        _ => t,
    };
    let bon = nue
        .bytes()
        .all(|c| c.is_ascii_graphic() && !b"<>(),;:\\\"[]".contains(&c));
    let complete = nue
        .rsplit_once('@')
        .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty());
    if !bon || !complete || t.contains(['\r', '\n']) {
        bail!("adresse invalide : {texte:?}");
    }
    Ok(nue)
}

/// A header line carries neither line break nor control.
fn sur_une_ligne(t: &str) -> String {
    t.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Header text, encoded per RFC 2047 if it is not short and ASCII.
fn en_tete(t: &str) -> String {
    let t = sur_une_ligne(t);
    if t.is_ascii() && t.len() <= 200 && !t.contains("=?") {
        return t;
    }
    let (mut mots, mut cours) = (Vec::new(), String::new());
    for c in t.chars() {
        if cours.len() + c.len_utf8() > 45 {
            mots.push(std::mem::take(&mut cours));
        }
        cours.push(c);
    }
    mots.push(cours);
    mots.iter()
        .map(|m| format!("=?utf-8?B?{}?=", STANDARD.encode(m)))
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// `Name <a@b>`, the name encoded if needed.
fn boite(t: &str) -> Result<String> {
    let nue = adresse(t)?;
    let nom = match t.trim().rfind('<') {
        Some(i) => t.trim()[..i].trim().trim_matches('"').to_string(),
        None => String::new(),
    };
    if nom.is_empty() {
        return Ok(nue.to_string());
    }
    let nom = match en_tete(&nom) {
        n if n.starts_with("=?") => n,
        n => format!("\"{}\"", n.replace(['"', '\\'], "")),
    };
    Ok(format!("{nom} <{nue}>"))
}

fn boites(l: &[String]) -> Result<String> {
    let l: Result<Vec<String>> = l.iter().map(|t| boite(t)).collect();
    Ok(l?.join(",\r\n "))
}

fn base64_plie(o: &[u8]) -> String {
    let code = STANDARD.encode(o);
    let mut out = String::with_capacity(code.len() + code.len() / 38 + 2);
    // The encoding is ASCII: each slice is a text.
    for l in code.as_bytes().chunks(76) {
        out.extend(l.iter().map(|c| *c as char));
        out += "\r\n";
    }
    out
}

fn partie_texte(genre: &str, t: &str) -> String {
    let t = t.replace("\r\n", "\n").replace('\n', "\r\n");
    format!(
        "Content-Type: text/{genre}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_plie(t.as_bytes())
    )
}

fn reunir(genre: &str, separateur: &str, parties: &[String]) -> String {
    let mut out = format!("Content-Type: multipart/{genre}; boundary=\"{separateur}\"\r\n\r\n");
    for p in parties {
        out += &format!("--{separateur}\r\n{p}\r\n");
    }
    out + &format!("--{separateur}--\r\n")
}

/// File name readable everywhere.
fn nom_de_piece(t: &str) -> String {
    t.chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c,
            ' ' | '-' | '_' | '.' | '(' | ')' => c,
            _ => '_',
        })
        .collect()
}

impl Message {
    fn destinataires(&self) -> impl Iterator<Item = &String> {
        self.a.iter().chain(&self.cc).chain(&self.cci)
    }

    /// The complete message, headers included.
    pub fn mime(&self, noeud: &str) -> Result<String> {
        let mut hasard = [0u8; 16];
        getrandom::fill(&mut hasard).map_err(|e| anyhow!("aleatoire indisponible : {e}"))?;
        let id: String = hasard.iter().map(|b| format!("{b:02x}")).collect();
        let mut out = format!("From: {}\r\n", boite(&self.de)?);
        for (nom, l) in [("To", &self.a), ("Cc", &self.cc)] {
            if !l.is_empty() {
                out += &format!("{nom}: {}\r\n", boites(l)?);
            }
        }
        out += &format!(
            "Subject: {}\r\nDate: {}\r\nMessage-ID: <{id}@{noeud}>\r\nX-Priority: {}\r\n\
             Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n",
            en_tete(&self.sujet),
            crate::time::locale(crate::time::now_millis()).to_rfc2822(),
            self.priorite.clamp(1, 5),
        );
        let mut corps = partie_texte("plain", &self.texte);
        if let Some(h) = &self.html {
            corps = reunir(
                "alternative",
                &format!("a{id}"),
                &[corps, partie_texte("html", h)],
            );
        }
        if !self.pieces.is_empty() {
            let mut parties = vec![corps];
            parties.extend(self.pieces.iter().map(|p| {
                let nom = nom_de_piece(&p.nom);
                format!(
                    "Content-Type: {}\r\nContent-Transfer-Encoding: base64\r\n\
                     Content-Disposition: attachment; filename=\"{nom}\"\r\n\r\n{}",
                    p.genre,
                    base64_plie(&p.contenu)
                )
            }));
            corps = reunir("mixed", &format!("m{id}"), &parties);
        }
        Ok(out + &corps)
    }
}

struct Dialogue<S: Read + Write>(S);

impl<S: Read + Write> Dialogue<S> {
    /// An answer, whose continuation lines carry a dash after the code. Read byte by
    /// byte: nothing is taken in advance from the TLS phase.
    fn reponse(&mut self) -> Result<(u16, Vec<String>)> {
        let mut lignes = Vec::new();
        loop {
            let (mut l, mut o) = (Vec::new(), [0u8; 1]);
            while o[0] != b'\n' {
                if self.0.read(&mut o).context("reponse du serveur SMTP")? == 0 {
                    bail!("le serveur SMTP a ferme la connexion");
                }
                l.push(o[0]);
                if l.len() > 4096 || lignes.len() > 100 {
                    bail!("reponse SMTP trop longue");
                }
            }
            let l = String::from_utf8_lossy(&l).trim_end().to_string();
            let code = l
                .get(..3)
                .and_then(|c| c.parse().ok())
                .ok_or_else(|| anyhow!("reponse SMTP illisible : {l}"))?;
            let suite = l.as_bytes().get(3) == Some(&b'-');
            lignes.push(l.get(4..).unwrap_or_default().to_string());
            if !suite {
                return Ok((code, lignes));
            }
        }
    }

    fn dire(&mut self, commande: &str) -> Result<(u16, Vec<String>)> {
        self.0.write_all(format!("{commande}\r\n").as_bytes())?;
        self.0.flush()?;
        self.reponse()
    }

    /// `quoi` names the step without what is secret in it.
    fn exiger(&mut self, commande: &str, quoi: &str, attendu: u16) -> Result<Vec<String>> {
        let (code, l) = self.dire(commande)?;
        if code / 100 != attendu / 100 {
            bail!("{quoi} refuse par le serveur SMTP : {code} {}", l.join(" "));
        }
        Ok(l)
    }

    fn accueil(&mut self) -> Result<()> {
        let (code, l) = self.reponse()?;
        if code != 220 {
            bail!(
                "connexion refusee par le serveur SMTP : {code} {}",
                l.join(" ")
            );
        }
        Ok(())
    }

    fn saluer(&mut self, nom: &str) -> Result<Vec<String>> {
        let l = self.exiger(&format!("EHLO {nom}"), "EHLO", 250)?;
        Ok(l.iter().map(|x| x.to_uppercase()).collect())
    }

    fn identifier(&mut self, offre: &[String], nom: &str, secret: &str) -> Result<()> {
        let methodes: Vec<&str> = offre
            .iter()
            .filter_map(|l| l.strip_prefix("AUTH"))
            .flat_map(|l| l.split([' ', '=']))
            .collect();
        if methodes.contains(&"PLAIN") {
            let jeton = STANDARD.encode(format!("\0{nom}\0{secret}"));
            self.exiger(&format!("AUTH PLAIN {jeton}"), "l'identification", 235)?;
        } else if methodes.contains(&"LOGIN") {
            self.exiger("AUTH LOGIN", "l'identification", 334)?;
            self.exiger(&STANDARD.encode(nom), "l'identification", 334)?;
            self.exiger(&STANDARD.encode(secret), "l'identification", 235)?;
        } else {
            bail!("le serveur SMTP n'offre ni AUTH PLAIN ni AUTH LOGIN");
        }
        Ok(())
    }

    /// Sends the message; returns the refused recipients.
    fn deposer(&mut self, s: &Serveur, offre: &[String], m: &Message) -> Result<Vec<String>> {
        if let Some((nom, secret)) = &s.compte {
            self.identifier(offre, nom, secret)?;
        }
        self.exiger(
            &format!("MAIL FROM:<{}>", adresse(&m.de)?),
            "l'expediteur",
            250,
        )?;
        let (mut acceptes, mut refuses) = (0, Vec::new());
        for d in m.destinataires() {
            let (code, l) = self.dire(&format!("RCPT TO:<{}>", adresse(d)?))?;
            if code / 100 == 2 {
                acceptes += 1;
            } else {
                refuses.push(format!("{d} ({code} {})", l.join(" ")));
            }
        }
        if acceptes == 0 {
            bail!("aucun destinataire accepte : {}", refuses.join(", "));
        }
        self.exiger("DATA", "le message", 354)?;
        // A dot at the head of a line would end the message.
        let corps = m.mime(&s.nom)?.replace("\r\n.", "\r\n..");
        self.0.write_all(corps.as_bytes())?;
        self.exiger("\r\n.", "le message", 250)?;
        // The message is accepted: what follows changes nothing.
        let _ = self.dire("QUIT");
        Ok(refuses)
    }
}

impl Serveur {
    fn connecter(&self) -> Result<TcpStream> {
        let ou = format!("{}:{}", self.hote, self.port);
        let mut derniere = anyhow!("adresse inconnue");
        let l = (self.hote.as_str(), self.port).to_socket_addrs();
        for a in l.with_context(|| format!("serveur SMTP {ou}"))? {
            match TcpStream::connect_timeout(&a, self.delai) {
                Ok(f) => {
                    f.set_read_timeout(Some(self.delai))?;
                    f.set_write_timeout(Some(self.delai))?;
                    return Ok(f);
                }
                Err(e) => derniere = e.into(),
            }
        }
        Err(derniere.context(format!("serveur SMTP {ou}")))
    }

    fn proteger<S: Read + Write>(
        &self,
        flux: S,
    ) -> Result<rustls::StreamOwned<rustls::ClientConnection, S>> {
        let conn = rustls::ClientConnection::new(
            tls::config_client(&self.confiance)?,
            tls::nom_serveur(&self.hote)?,
        )?;
        Ok(rustls::StreamOwned::new(conn, flux))
    }

    /// Sends a message; returns the recipients the server refused.
    pub fn envoyer(&self, m: &Message) -> Result<Vec<String>> {
        // Everything is checked before opening the connection.
        adresse(&m.de)?;
        for d in m.destinataires() {
            adresse(d)?;
        }
        let flux = self.connecter()?;
        if self.liaison == Liaison::Tls {
            let mut d = Dialogue(self.proteger(flux)?);
            d.accueil()?;
            let offre = d.saluer(&self.nom)?;
            return d.deposer(self, &offre, m);
        }
        let mut d = Dialogue(flux);
        d.accueil()?;
        let offre = d.saluer(&self.nom)?;
        if self.liaison == Liaison::Claire {
            return d.deposer(self, &offre, m);
        }
        if !offre.iter().any(|l| l == "STARTTLS") {
            bail!("le serveur SMTP n'offre pas STARTTLS, que demande use_tls");
        }
        d.exiger("STARTTLS", "STARTTLS", 220)?;
        let mut d = Dialogue(self.proteger(d.0)?);
        // What the server said in clear no longer counts.
        let offre = d.saluer(&self.nom)?;
        d.deposer(self, &offre, m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    /// Reads the commands of a client and answers them; returns what it said.
    fn repondre(f: &mut (impl Read + Write), dit: &mut Vec<String>, offre: &str) -> bool {
        loop {
            let (mut l, mut o) = (Vec::new(), [0u8; 1]);
            while o[0] != b'\n' {
                if !matches!(f.read(&mut o), Ok(1)) {
                    return false;
                }
                l.push(o[0]);
            }
            let l = String::from_utf8(l).unwrap().trim_end().to_string();
            let donnees = dit.iter().any(|x| x == "DATA") && !dit.iter().any(|x| x == ".");
            dit.push(l.clone());
            let r = match l.split([' ', ':']).next().unwrap() {
                "." => "250 recu\r\n".into(),
                _ if donnees => continue,
                "EHLO" => format!("250-essai\r\n250-{offre}\r\n250 8BITMIME\r\n"),
                "DATA" => "354 allez\r\n".into(),
                "AUTH" => "235 bien\r\n".into(),
                "RCPT" if l.contains("refuse@") => "550 inconnu\r\n".into(),
                "STARTTLS" => "220 allez\r\n".into(),
                "QUIT" => "221 adieu\r\n".into(),
                _ => "250 bien\r\n".into(),
            };
            f.write_all(r.as_bytes()).unwrap();
            f.flush().unwrap();
            match l.as_str() {
                "QUIT" => return false,
                "STARTTLS" => return true,
                _ => {}
            }
        }
    }

    fn serveur(liaison: Liaison) -> (Serveur, JoinHandle<Vec<String>>) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let pem = cert.pem().into_bytes();
        let ecoute = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ecoute.local_addr().unwrap().port();
        let fil = std::thread::spawn(move || {
            let (mut s, _) = ecoute.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut dit = Vec::new();
            if liaison != Liaison::Tls {
                s.write_all(b"220 essai\r\n").unwrap();
                let offre = match liaison {
                    Liaison::StartTls => "STARTTLS",
                    _ => "AUTH PLAIN LOGIN",
                };
                if !repondre(&mut s, &mut dit, offre) {
                    return dit;
                }
            }
            let config = tls::config_serveur(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
            let conn = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
            let mut f = rustls::StreamOwned::new(conn, s);
            if liaison == Liaison::Tls && f.write_all(b"220 essai\r\n").is_err() {
                return dit;
            }
            repondre(&mut f, &mut dit, "AUTH PLAIN LOGIN");
            dit
        });
        let s = Serveur {
            hote: "localhost".into(),
            port,
            liaison,
            compte: Some(("moi".into(), "s\u{e9}cret".into())),
            confiance: Confiance {
                autorite: Some(pem),
                verifier: true,
            },
            delai: Duration::from_secs(5),
            nom: "noeud".into(),
        };
        (s, fil)
    }

    fn message() -> Message {
        Message {
            de: "urbex@exemple.test".into(),
            a: vec![
                "Zo\u{e9} <zoe@exemple.test>".into(),
                "refuse@exemple.test".into(),
            ],
            cci: vec!["cache@exemple.test".into()],
            sujet: "Alerte : trop d'\u{e9}checs\r\nBcc: x@y.z".into(),
            priorite: 1,
            texte: "un\n.\ndeux".into(),
            html: Some("<p>un</p>".into()),
            pieces: vec![Piece {
                nom: "r\u{e9}sultats/1.csv".into(),
                genre: "text/csv".into(),
                contenu: b"a,b\n1,2\n".to_vec(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn un_message_part_sur_les_trois_liaisons() {
        for liaison in [Liaison::Claire, Liaison::StartTls, Liaison::Tls] {
            let (s, fil) = serveur(liaison);
            let refuses = s.envoyer(&message()).unwrap();
            assert_eq!(refuses, ["refuse@exemple.test (550 inconnu)"]);
            let dit = fil.join().unwrap();
            for l in [
                "MAIL FROM:<urbex@exemple.test>",
                "RCPT TO:<zoe@exemple.test>",
                "RCPT TO:<cache@exemple.test>",
                &format!("AUTH PLAIN {}", STANDARD.encode("\0moi\0s\u{e9}cret")),
            ] {
                assert!(dit.iter().any(|x| x == l), "{liaison:?} {l} : {dit:?}");
            }
            let salut = |x: &&String| x.starts_with("EHLO");
            let attendus = if liaison == Liaison::StartTls { 2 } else { 1 };
            assert_eq!(dit.iter().filter(salut).count(), attendus);
        }
    }

    #[test]
    fn un_mot_de_passe_ne_part_pas_sans_la_protection_demandee() {
        // A server without STARTTLS, then an unknown certificate.
        let (mut s, fil) = serveur(Liaison::Claire);
        s.liaison = Liaison::StartTls;
        assert!(format!("{:#}", s.envoyer(&message()).unwrap_err()).contains("STARTTLS"));
        assert!(!fil.join().unwrap().iter().any(|l| l.starts_with("AUTH")));
        let (mut s, fil) = serveur(Liaison::StartTls);
        s.confiance.autorite = None;
        assert!(s.envoyer(&message()).is_err());
        assert!(!fil.join().unwrap().iter().any(|l| l.starts_with("AUTH")));
    }

    #[test]
    fn les_en_tetes_restent_sur_leur_ligne() {
        let m = message().mime("noeud").unwrap();
        let tetes = m.split("\r\n\r\n").next().unwrap();
        assert!(
            !tetes.contains("\r\nBcc:") && !m.contains("cache@"),
            "{tetes}"
        );
        assert!(tetes.contains("To: =?utf-8?B?Wm/DqQ==?= <zoe@exemple.test>,\r\n refuse@"));
        assert!(tetes.contains("Subject: =?utf-8?B?"));
        assert!(m.contains("filename=\"r_sultats_1.csv\""));
        assert!(m.lines().all(|l| l.len() <= 200));
    }

    #[test]
    fn une_adresse_ne_porte_qu_une_adresse() {
        assert_eq!(adresse(" Zoe <a@b.c> ").unwrap(), "a@b.c");
        for t in [
            "",
            "a",
            "a@",
            "@b",
            "a@b>\r\nDATA",
            "a b@c",
            "a@b,c@d",
            "x\n<a@b>",
        ] {
            assert!(adresse(t).is_err(), "{t:?}");
        }
    }
}

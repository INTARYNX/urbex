//! Sending to a group of receivers (`[tcpout:group]`), Splunk or urbex.
//!
//! Only one receiver serves at a time; they take turns. With `useACK`, what is
//! written stays in memory until its acknowledgement, and goes again on the next
//! connection if this one breaks.

use super::{se_presenter, Ecrivain, Identite, Lecteur, Trame};
use crate::event::FieldValue;
use crate::ingest::{EventMeta, RawLine};
use crate::time::{fuseau_du_serveur, now_millis};
use anyhow::{anyhow, bail, Context, Result};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONNEXION: Duration = Duration::from_secs(20);
/// A receiver that acknowledges nothing for this delay is left (`readTimeout`).
const SANS_ACCUSE: Duration = Duration::from_secs(300);
/// Splunk cuts off a forwarder silent for 600 s.
const MUET: Duration = Duration::from_secs(300);
/// Before calling a failed receiver again.
const PANNE: Duration = Duration::from_secs(30);
/// Before retrying a receiver that has not acknowledged everything.
const RELANCE: Duration = Duration::from_secs(1);
/// Waiting for the last acknowledgements before changing receiver.
const DERNIERS: Duration = Duration::from_secs(30);

/// A group of `outputs.conf`.
#[derive(Debug, Clone)]
pub struct Reglages {
    pub nom: String,
    /// `hote:port`.
    pub serveurs: Vec<String>,
    pub jeton: String,
    /// `useACK`.
    pub accuses: bool,
    pub chiffre: Option<Arc<ClientConfig>>,
    /// `autoLBFrequency`.
    pub tour: Duration,
    /// Bytes kept at most while waiting for their acknowledgements.
    pub fenetre: usize,
}

/// Under what name this forwarder announces itself.
#[derive(Debug, Clone)]
pub struct Moi {
    pub nom: String,
    pub guid: String,
    pub version: String,
    pub os: String,
}

enum Flux {
    Clair(TcpStream),
    Chiffre(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Flux {
    fn socket(&self) -> &TcpStream {
        match self {
            Flux::Clair(s) => s,
            Flux::Chiffre(s) => &s.sock,
        }
    }

    fn lire(&mut self, dans: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Flux::Clair(s) => s.read(dans),
            Flux::Chiffre(s) => s.read(dans),
        }
    }

    fn ecrire(&mut self, octets: &[u8]) -> std::io::Result<()> {
        match self {
            Flux::Clair(s) => s.write_all(octets),
            Flux::Chiffre(s) => s.write_all(octets).and_then(|()| s.flush()),
        }
    }

    /// Finishes sending: cutting off short would lose what is on its way.
    fn fermer(mut self) {
        if let Flux::Chiffre(s) = &mut self {
            s.conn.send_close_notify();
            let _ = s.flush();
        }
        let _ = self.socket().shutdown(Shutdown::Write);
        let _ = self.socket().set_read_timeout(Some(CONNEXION / 10));
        let debut = Instant::now();
        let mut reste = [0; 4096];
        while debut.elapsed() < CONNEXION && self.lire(&mut reste).is_ok_and(|n| n > 0) {}
    }
}

/// The connection in service.
struct Lien {
    flux: Flux,
    lecteur: Lecteur,
    ecrivain: Ecrivain,
    acquis: BTreeSet<u64>,
    ecrit: Instant,
}

impl Lien {
    /// Reads what arrives for `attente` at most; false if the receiver closed.
    fn lire(&mut self, attente: Duration) -> Result<bool> {
        self.flux.socket().set_read_timeout(Some(attente))?;
        let mut octets = [0; 16_384];
        match self.flux.lire(&mut octets) {
            Ok(0) => return Ok(false),
            Ok(n) => self.lecteur.ajouter(&octets[..n])?,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(true)
    }

    /// Files the acknowledgements read.
    fn accuses(&mut self) -> Result<()> {
        while let Some(t) = self.lecteur.suivante()? {
            if let Trame::Accuse(a, b) = t {
                self.acquis.extend(a..=b.min(self.ecrivain.numero));
            }
        }
        Ok(())
    }

    /// Restarts the expected acknowledgements.
    fn relancer(&mut self, attente: &VecDeque<Bloc>) -> Result<()> {
        if attente.is_empty() || self.ecrit.elapsed() < RELANCE {
            return Ok(());
        }
        let metas = attente.iter().flat_map(|b| &b.lignes).map(|l| &l.meta);
        let metas: HashSet<&EventMeta> = metas.collect();
        let mut out = Vec::new();
        for m in metas {
            self.ecrivain.fin(&mut out, m);
        }
        self.flux.ecrire(&out)?;
        self.ecrit = Instant::now();
        Ok(())
    }

    fn ecrire(&mut self, lignes: &[RawLine]) -> Result<(u64, u64)> {
        let mut out = Vec::new();
        let premier = self.ecrivain.numero + 1;
        for l in lignes {
            let champs = champs(l);
            match l.time {
                Some(t) if l.entier => self
                    .ecrivain
                    .evenement(&mut out, &l.meta, &champs, t, &l.text),
                _ => {
                    let ms = l.modifie.unwrap_or_else(now_millis);
                    self.ecrivain.texte(&mut out, &l.meta, &champs, ms, &l.text)
                }
            };
        }
        self.flux.ecrire(&out)?;
        self.ecrit = Instant::now();
        Ok((premier, self.ecrivain.numero))
    }
}

fn champs(l: &RawLine) -> Vec<(String, String)> {
    let un = |(k, v): (&String, &FieldValue)| -> Vec<(String, String)> {
        let l = v.as_list().into_iter();
        l.map(|v| (k.clone(), v.to_text())).collect()
    };
    l.fields.iter().flat_map(un).collect()
}

/// Lines written, not yet acknowledged.
struct Bloc {
    rang: u64,
    lignes: Vec<RawLine>,
    octets: usize,
    /// Numbers on the connection in service.
    numeros: (u64, u64),
    depuis: Instant,
}

struct Etat {
    lien: Option<Lien>,
    courant: usize,
    depuis: Instant,
    pannes: Vec<Option<Instant>>,
    attente: VecDeque<Bloc>,
    octets: usize,
    rang: u64,
}

pub struct Groupe {
    r: Reglages,
    moi: Moi,
    etat: Mutex<Etat>,
}

impl Groupe {
    pub fn new(r: Reglages, moi: Moi) -> Groupe {
        let etat = Etat {
            lien: None,
            courant: 0,
            depuis: Instant::now(),
            pannes: vec![None; r.serveurs.len()],
            attente: VecDeque::new(),
            octets: 0,
            rang: 0,
        };
        Groupe {
            r,
            moi,
            etat: Mutex::new(etat),
        }
    }

    pub fn nom(&self) -> &str {
        &self.r.nom
    }

    fn joindre(&self, serveur: &str) -> Result<Lien> {
        let mut dernier = anyhow!("adresse inconnue");
        let mut socket = None;
        for a in serveur.to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, CONNEXION) {
                Ok(s) => {
                    socket = Some(s);
                    break;
                }
                Err(e) => dernier = e.into(),
            }
        }
        let socket = socket.ok_or(dernier)?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(CONNEXION))?;
        socket.set_write_timeout(Some(CONNEXION))?;
        let mut flux = match &self.r.chiffre {
            None => Flux::Clair(socket),
            Some(c) => {
                let hote = serveur.rsplit_once(':').map_or(serveur, |(h, _)| h);
                let nom = crate::tls::nom_serveur(hote.trim_matches(['[', ']']))?;
                let conn = ClientConnection::new(c.clone(), nom)?;
                Flux::Chiffre(Box::new(StreamOwned::new(conn, socket)))
            }
        };
        let qui = Identite {
            nom: &self.moi.nom,
            guid: &self.moi.guid,
            version: &self.moi.version,
            os: &self.moi.os,
            jeton: &self.r.jeton,
            accuses: self.r.accuses,
            chiffre: self.r.chiffre.is_some(),
        };
        flux.ecrire(&se_presenter(&qui))?;
        let mut l = Lien {
            flux,
            lecteur: Lecteur::d_un_recepteur(),
            ecrivain: Ecrivain::default(),
            acquis: BTreeSet::new(),
            ecrit: Instant::now(),
        };
        let debut = Instant::now();
        let reponse = loop {
            if let Some(Trame::Reponse(r)) = l.lecteur.suivante()? {
                break r;
            }
            if debut.elapsed() > CONNEXION || !l.lire(CONNEXION)? {
                bail!("pas de reponse : est-ce un port [splunktcp:] ?");
            }
        };
        if !reponse.split(';').any(|c| c == "v4=true") {
            bail!("recepteur trop ancien : il ne connait pas la version 4 du protocole");
        }
        let suite = l.ecrivain.annoncer(&qui, now_millis(), fuseau_du_serveur());
        l.flux.ecrire(&suite)?;
        Ok(l)
    }

    /// Opens a connection, and sends again on it what has not been acknowledged.
    fn ouvrir(&self, e: &mut Etat) -> Result<()> {
        let n = self.r.serveurs.len();
        let mut ordre: Vec<usize> = (0..n).map(|i| (e.courant + i) % n).collect();
        ordre.sort_by_key(|i| e.pannes[*i].is_some_and(|p| p.elapsed() < PANNE));
        let mut echec = anyhow!("aucun serveur");
        for i in ordre {
            let serveur = &self.r.serveurs[i];
            let lien = self.joindre(serveur).and_then(|mut l| {
                for b in &mut e.attente {
                    b.numeros = l.ecrire(&b.lignes)?;
                    b.depuis = Instant::now();
                }
                Ok(l)
            });
            match lien.with_context(|| serveur.clone()) {
                Ok(l) => {
                    tracing::info!("[tcpout:{}] connecte a {serveur}", self.r.nom);
                    e.lien = Some(l);
                    (e.courant, e.depuis, e.pannes[i]) = (i, Instant::now(), None);
                    return Ok(());
                }
                Err(x) => {
                    e.pannes[i] = Some(Instant::now());
                    echec = x;
                }
            }
        }
        Err(echec)
    }

    /// Reads the acknowledgements, and forgets the connection if it is broken.
    fn relever(&self, e: &mut Etat, attente: Duration) {
        let Some(l) = &mut e.lien else {
            return;
        };
        let lu = l.lire(attente).and_then(|ouvert| {
            l.accuses()?;
            l.relancer(&e.attente)?;
            Ok(ouvert)
        });
        let acquis = &mut l.acquis;
        e.attente.retain(|b| {
            let (a, z) = b.numeros;
            let fini = acquis.range(a..=z).count() as u64 == z + 1 - a;
            if fini {
                acquis.retain(|n| !(a..=z).contains(n));
                e.octets -= b.octets;
            }
            !fini
        });
        if e.attente.is_empty() {
            acquis.clear();
        }
        let tard = e.attente.front();
        let tard = tard.is_some_and(|b| b.depuis.elapsed() > SANS_ACCUSE);
        match lu {
            Ok(true) if !tard => return,
            Ok(true) => tracing::warn!("[tcpout:{}] accuses en retard", self.r.nom),
            Ok(false) => tracing::info!("[tcpout:{}] connexion fermee", self.r.nom),
            Err(x) => tracing::warn!("[tcpout:{}] connexion rompue : {x:#}", self.r.nom),
        }
        if tard {
            e.pannes[e.courant] = Some(Instant::now());
        }
        e.lien = None;
    }

    /// Leaves the receiver, once its acknowledgements are received.
    fn quitter(&self, e: &mut Etat) {
        let debut = Instant::now();
        while e.lien.is_some() && !e.attente.is_empty() && debut.elapsed() < DERNIERS {
            self.relever(e, Duration::from_millis(100));
        }
        if let Some(l) = e.lien.take() {
            l.flux.fermer();
        }
    }

    /// Delivers lines, or fails without having taken them.
    pub fn envoyer(&self, lignes: &[RawLine]) -> Result<()> {
        if lignes.is_empty() {
            return Ok(());
        }
        let mut e = self.etat.lock().unwrap();
        let e = &mut *e;
        if self.r.serveurs.len() > 1 && e.lien.is_some() && e.depuis.elapsed() >= self.r.tour {
            self.quitter(e);
            e.courant = (e.courant + 1) % self.r.serveurs.len();
        }
        self.relever(e, Duration::from_millis(1));
        while e.octets > self.r.fenetre {
            if e.lien.is_none() {
                self.ouvrir(e)?;
            }
            self.relever(e, Duration::from_millis(100));
        }
        let mut essai = 0;
        let numeros = loop {
            if e.lien.is_none() {
                self.ouvrir(e)?;
            }
            let Some(l) = &mut e.lien else { continue };
            match l.ecrire(lignes) {
                Ok(n) => break n,
                Err(x) => {
                    e.lien = None;
                    essai += 1;
                    if essai > 1 {
                        return Err(x);
                    }
                }
            }
        };
        if self.r.accuses {
            let octets = lignes.iter().map(|l| l.text.len() + 256).sum();
            e.rang += 1;
            e.octets += octets;
            e.attente.push_back(Bloc {
                rang: e.rang,
                lignes: lignes.to_vec(),
                octets,
                numeros,
                depuis: Instant::now(),
            });
        }
        Ok(())
    }

    /// Rank of the last sending.
    pub fn rang(&self) -> u64 {
        self.etat.lock().unwrap().rang
    }

    /// True if everything is acknowledged up to this rank, bounds included.
    pub fn acquis(&self, rang: u64) -> bool {
        let mut e = self.etat.lock().unwrap();
        let manque = |e: &Etat| e.attente.iter().any(|b| b.rang <= rang);
        if manque(&e) {
            self.relever(&mut e, Duration::from_millis(1));
        }
        !manque(&e)
    }

    /// Waits for the acknowledgement of everything that was delivered. Without
    /// `useACK`, nothing to wait for.
    pub fn enregistrer(&self) {
        let cible = self.etat.lock().unwrap().rang;
        let mut pause = Duration::from_secs(1);
        loop {
            let mut e = self.etat.lock().unwrap();
            if e.attente.iter().all(|b| b.rang > cible) {
                return;
            }
            let ouvert = match e.lien {
                None => self.ouvrir(&mut e),
                Some(_) => Ok(()),
            };
            self.relever(&mut e, Duration::from_millis(20));
            drop(e);
            match ouvert {
                // Yields to whoever wants to write.
                Ok(()) => std::thread::sleep(Duration::from_millis(1)),
                Err(x) => {
                    tracing::warn!("[tcpout:{}] accuses en attente : {x:#}", self.r.nom);
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(PANNE);
                }
            }
        }
    }

    /// Keeps a connection open even without data: it is through it that the receiver
    /// knows this forwarder. To be called every 30 s or so.
    pub fn veiller(&self) {
        let mut e = self.etat.lock().unwrap();
        self.relever(&mut e, Duration::from_millis(1));
        if e.lien.as_ref().is_some_and(|l| l.ecrit.elapsed() > MUET) {
            self.quitter(&mut e);
        }
        if e.lien.is_none() {
            if let Err(x) = self.ouvrir(&mut e) {
                tracing::warn!("[tcpout:{}] {x:#}", self.r.nom);
            }
        }
    }
}

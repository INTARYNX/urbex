//! Ports `[tcp://]`, `[tcp-ssl:]`, `[splunktcp:]`, `[splunktcp-ssl:]` et `[udp://]`. Aucun n'est ouvert sans sa stanza.

use super::file_disque::devant;
use super::{
    cuits, developper, livrer, secondes, taille, Arret, Commun, Donnees, Flux, Sortie, Stanza,
};
use crate::config::ConfFile;
use crate::ingest::Analyse;
use crate::tls::{config_port, Exigences};
use anyhow::{anyhow, bail, Context, Result};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Connexions simultanees par port TCP ; les suivantes sont refusees.
const CONNEXIONS: usize = 256;
/// Un forwarder garde la sienne ouverte.
const FORWARDERS: usize = 2048;
/// Pas de scrutation des sockets, pour voir une demande d'arret.
const PAS: Duration = Duration::from_millis(200);

/// Temps laisse a un client pour etablir le chiffrement.
const POIGNEE_DE_MAIN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Genre {
    Tcp,
    TcpSsl,
    /// Des forwarders Splunk, en clair puis chiffres.
    Cuit,
    CuitSsl,
    Udp,
}

impl Genre {
    fn nom(self) -> &'static str {
        match self {
            Genre::Udp => "udp",
            _ => "tcp",
        }
    }

    fn cuit(self) -> bool {
        matches!(self, Genre::Cuit | Genre::CuitSsl)
    }
}

/// Reglages TLS d'une stanza, deja completes par ceux de `[SSL]`. Sans
/// `serverCert`, c'est le certificat du serveur.
pub(super) fn chiffrement(s: &Stanza, server: &ConfFile, etc: &Path) -> Result<Arc<ServerConfig>> {
    let ici = || format!("inputs.conf [{}]", s.nom);
    let home = etc.parent().unwrap_or(Path::new("."));
    let chemin = |cles: &[&str]| {
        let v = |c: &&str| {
            s.v(c)
                .or(server.get("sslConfig", c).filter(|v| !v.is_empty()))
        };
        cles.iter().find_map(v).map(|v| developper(v, home))
    };
    let lire = |cle: &str, p: PathBuf| {
        std::fs::read(&p).with_context(|| format!("{} : {cle} {}", ici(), p.display()))
    };
    let cert = chemin(&["serverCert"]).unwrap_or_else(|| etc.join("auth/server.pem"));
    let pem = String::from_utf8(lire("serverCert", cert)?).context("serverCert")?;
    let liste = |cle: &str| -> Vec<String> {
        let l = s.v(cle).unwrap_or_default().split(',');
        l.map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect()
    };
    let mut e = Exigences {
        versions: s.v("sslVersions").unwrap_or_default().to_string(),
        clients: None,
        noms: liste("sslCommonNameToCheck"),
        alternatifs: liste("sslAltNameToCheck"),
    };
    if s.vrai("requireClientCert", false) {
        let ca = chemin(&["sslRootCAPath", "rootCA", "caCertFile"])
            .ok_or_else(|| anyhow!("{} : requireClientCert demande sslRootCAPath", ici()))?;
        e.clients = Some(lire("sslRootCAPath", ca)?);
    } else if !(e.noms.is_empty() && e.alternatifs.is_empty()) {
        // Un nom que personne ne controle donnerait une fausse surete.
        bail!("{} : un nom a verifier demande requireClientCert", ici());
    }
    config_port(&pem, &e).with_context(ici)
}

/// Valeur de `connection_host`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Hote {
    Ip,
    Dns,
    Conf,
}

/// Une regle de `acceptFrom`.
#[derive(Debug, Clone, PartialEq)]
enum Reseaux {
    Tous,
    Bloc(IpAddr, u8),
    Nom(String),
}

#[derive(Debug, Clone)]
pub struct Reseau {
    pub commun: Commun,
    pub genre: Genre,
    /// Chiffrement d'un port `[tcp-ssl:]`.
    pub tls: Option<Arc<ServerConfig>>,
    pub port: u16,
    /// `[splunktcptoken://]` : jetons admis ; vide, aucun n'est demande.
    jetons: Vec<String>,
    /// Emetteur nomme dans la stanza ; tous sans lui.
    distant: Option<Reseaux>,
    hote: Hote,
    /// `acceptFrom` : la premiere regle qui convient decide.
    regles: Vec<(bool, Reseaux)>,
    garder_priorite: bool,
    sans_horodatage: bool,
    /// `rawTcpDoneTimeout`
    silence: Duration,
    /// `queueSize` : octets en attente d'un port UDP.
    file: usize,
    tampon: Option<usize>,
    /// `SPLUNK_BINDIP` : la seule adresse d'ecoute.
    liaison: Option<IpAddr>,
    /// `listenOnIPv6` : (IPv4, IPv6).
    familles: (bool, bool),
}

/// Une adresse IPv4 recue par une socket IPv6 redevient IPv4.
fn simple(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

fn dans_bloc(ip: IpAddr, base: IpAddr, bits: u8) -> bool {
    match (ip, base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            u32::from(a) & m == u32::from(b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    }
}

/// Nom DNS d'une adresse.
pub fn nom_dns(ip: IpAddr) -> Option<String> {
    let nom = dns_lookup::lookup_addr(&ip).ok()?;
    // Sans enregistrement inverse, le systeme rend l'adresse elle-meme.
    (nom.parse::<IpAddr>().is_err()).then_some(nom)
}

impl Reseaux {
    fn lire(v: &str) -> Result<Reseaux> {
        if v == "*" {
            return Ok(Reseaux::Tous);
        }
        if let Ok(ip) = v.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Ok(Reseaux::Bloc(ip, if ip.is_ipv4() { 32 } else { 128 }));
        }
        if let Some((base, bits)) = v.split_once('/') {
            let bits: u8 = bits.parse().with_context(|| format!("reseau '{v}'"))?;
            // `192.0.2/24` : les octets manquants valent zero.
            let points = base.matches('.').count();
            let base = if base.contains(':') || points >= 3 {
                base.to_string()
            } else {
                format!("{base}{}", ".0".repeat(3 - points))
            };
            let ip: IpAddr = base.parse().with_context(|| format!("reseau '{v}'"))?;
            if bits > if ip.is_ipv4() { 32 } else { 128 } {
                bail!("reseau '{v}'");
            }
            return Ok(Reseaux::Bloc(ip, bits));
        }
        let permis = |c: char| c.is_ascii_alphanumeric() || "-_.*".contains(c);
        if v.is_empty() || !v.chars().all(permis) {
            bail!("adresse '{v}'");
        }
        Ok(Reseaux::Nom(v.to_ascii_lowercase()))
    }

    fn contient(&self, ip: IpAddr) -> bool {
        match self {
            Reseaux::Tous => true,
            Reseaux::Bloc(base, bits) => dans_bloc(ip, *base, *bits),
            Reseaux::Nom(motif) => {
                let designe = |nom: &str| {
                    std::net::ToSocketAddrs::to_socket_addrs(&(nom, 0))
                        .is_ok_and(|mut l| l.any(|a| simple(a.ip()) == ip))
                };
                // Le nom inverse est choisi par l'emetteur : il ne compte que
                // s'il designe bien son adresse.
                if motif.contains('*') {
                    nom_dns(ip).is_some_and(|n| {
                        crate::joker::suit_joker(&n.to_ascii_lowercase(), motif) && designe(&n)
                    })
                } else {
                    designe(motif)
                }
            }
        }
    }
}

impl Reseau {
    pub(super) fn lire(
        s: &Stanza,
        mut commun: Commun,
        adresse: &str,
        genre: Genre,
        liaison: Option<IpAddr>,
    ) -> Result<Reseau> {
        let udp = genre == Genre::Udp;
        let mut connues = vec![
            "connection_host",
            "acceptFrom",
            "rawTcpDoneTimeout",
            "queueSize",
            "persistentQueueSize",
            "listenOnIPv6",
            "no_priority_stripping",
            "no_appending_timestamp",
            "_rcvbuf",
        ];
        if genre.cuit() {
            // `compressed`, `negotiateProtocolLevel` : l'emetteur choisit.
            connues.retain(|c| *c != "persistentQueueSize");
            connues.extend([super::JETONS, "compressed", "negotiateProtocolLevel"]);
        }
        if matches!(genre, Genre::TcpSsl | Genre::CuitSsl) {
            connues.extend([
                "serverCert",
                "sslRootCAPath",
                "rootCA",
                "requireClientCert",
                "sslVersions",
                "sslCommonNameToCheck",
                "sslAltNameToCheck",
                // Sans objet : la cle est en clair, et TLS 1.2 et 1.3 se
                // passent ici de renegociation et de compression.
                "sslPassword",
                "password",
                "allowSslRenegotiation",
                "useSSLCompression",
            ]);
        }
        s.verifier(&connues);
        let ici = || format!("inputs.conf [{}]", s.nom);
        let (distant, port) = adresse.rsplit_once(':').unwrap_or(("", adresse));
        let port = port
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| anyhow!("{} : port invalide", ici()))?;
        if s.v("s2sAuthMode") == Some("strict") {
            bail!("{} : s2sAuthMode = strict n'est pas pris en charge", ici());
        }
        commun.file = if genre.cuit() {
            None
        } else {
            s.file(
                if udp { "udpin" } else { "tcpin" },
                adresse.trim_start_matches(':'),
            )?
        };
        let distant = Some(distant)
            .filter(|d| !d.is_empty())
            .map(Reseaux::lire)
            .transpose()
            .with_context(ici)?;
        let regles = s
            .v("acceptFrom")
            .unwrap_or("*")
            .split([',', ' '])
            .filter(|r| !r.is_empty())
            .map(|r| match r.strip_prefix('!') {
                Some(r) => Ok((false, Reseaux::lire(r)?)),
                None => Ok((true, Reseaux::lire(r)?)),
            })
            .collect::<Result<_>>()
            .with_context(ici)?;
        let hote = match s.v("connection_host") {
            None if udp => Hote::Ip,
            None | Some("dns") => Hote::Dns,
            Some("ip") => Hote::Ip,
            Some("none") => Hote::Conf,
            Some(v) => bail!("{} : connection_host = {v}", ici()),
        };
        let familles = match s.v("listenOnIPv6") {
            None | Some("no") => (true, false),
            Some("yes") => (true, true),
            Some("only") => (false, true),
            Some(v) => bail!("{} : listenOnIPv6 = {v}", ici()),
        };
        Ok(Reseau {
            commun,
            genre,
            tls: None,
            jetons: s
                .v(super::JETONS)
                .and_then(|l| l.strip_prefix('='))
                .map(|l| l.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
            port,
            distant,
            hote,
            regles,
            garder_priorite: s.vrai("no_priority_stripping", false),
            sans_horodatage: s.vrai("no_appending_timestamp", false),
            silence: s
                .lire("rawTcpDoneTimeout", secondes)?
                .unwrap_or(Duration::from_secs(10)),
            file: s.lire("queueSize", taille)?.unwrap_or(500 * 1024),
            tampon: s
                .lire("_rcvbuf", |v| v.parse::<i64>().ok())?
                .map_or(Some(1_572_864), |n| usize::try_from(n).ok())
                .filter(|n| *n > 0),
            liaison,
            familles,
        })
    }

    fn accepte(&self, ip: IpAddr) -> bool {
        self.distant.as_ref().is_none_or(|d| d.contient(ip))
            && self
                .regles
                .iter()
                .find(|(_, r)| r.contient(ip))
                .is_some_and(|(oui, _)| *oui)
    }

    fn meta(&self, ip: IpAddr) -> crate::ingest::EventMeta {
        let source = format!("{}:{}", self.genre.nom(), self.port);
        let sourcetype = match self.genre {
            Genre::Udp => &source,
            _ => "tcp-raw",
        };
        let mut m = self.commun.meta(&source, sourcetype);
        match self.hote {
            Hote::Ip => m.host = ip.to_string(),
            Hote::Dns => m.host = nom_dns(ip).unwrap_or_else(|| ip.to_string()),
            Hote::Conf => {}
        }
        m
    }

    fn adresses(&self) -> Vec<SocketAddr> {
        if let Some(ip) = self.liaison {
            return vec![(ip, self.port).into()];
        }
        let mut out = Vec::new();
        if self.familles.0 {
            out.push((Ipv4Addr::UNSPECIFIED, self.port).into());
        }
        if self.familles.1 {
            out.push((Ipv6Addr::UNSPECIFIED, self.port).into());
        }
        out
    }
}

/// Une stanza TCP et sa sortie, precedee ou non d'une file sur disque.
type Port = (Reseau, Arc<dyn Sortie>);

/// Ouvre les ports. Les stanzas d'un meme port TCP partagent son ecoute.
pub(super) fn demarrer(
    reseaux: Vec<Reseau>,
    sortie: &Arc<dyn Sortie>,
    analyse: &Analyse,
    data: &Path,
    arret: &Arret,
) -> Result<Vec<std::thread::JoinHandle<()>>> {
    let mut fils = Vec::new();
    let mut tcp: std::collections::BTreeMap<u16, Vec<Port>> = Default::default();
    for r in reseaux {
        let sortie = match devant(r.commun.file.as_ref(), sortie, data, arret, &mut fils) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("port {} ferme : {e:#}", r.port);
                continue;
            }
        };
        if r.genre != Genre::Udp {
            tcp.entry(r.port).or_default().push((r, sortie));
            continue;
        }
        let r = Arc::new(r);
        for a in r.adresses() {
            match ouvrir_udp(a, r.tampon) {
                Ok(s) => {
                    tracing::info!("ecoute UDP sur {a}");
                    fils.extend(servir_udp(s, r.clone(), sortie.clone(), arret.clone()));
                }
                Err(e) => tracing::error!("ecoute UDP sur {a} impossible : {e}"),
            }
        }
    }
    for (_, mut stanzas) in tcp {
        // Une stanza qui nomme l'emetteur passe avant celle qui les prend tous.
        stanzas.sort_by_key(|(r, _)| r.distant.is_none());
        let adresses: std::collections::BTreeSet<_> =
            stanzas.iter().flat_map(|(r, _)| r.adresses()).collect();
        let stanzas = Arc::new(stanzas);
        for a in adresses {
            match ouvrir_tcp(a) {
                Ok(l) => {
                    tracing::info!("ecoute TCP sur {a}");
                    let stanzas = stanzas.clone();
                    let (analyse, arret) = (analyse.clone(), arret.clone());
                    fils.push(std::thread::spawn(move || {
                        servir_tcp(l, &stanzas, &analyse, &arret)
                    }));
                }
                Err(e) => tracing::error!("ecoute TCP sur {a} impossible : {e}"),
            }
        }
    }
    Ok(fils)
}

/// Refuse un port qu'un autre programme occupe.
pub(super) fn libre(r: &Reseau) -> Result<()> {
    for a in r.adresses() {
        let essai = match r.genre {
            Genre::Udp => ouvrir_udp(a, None).map(drop),
            _ => ouvrir_tcp(a).map(drop),
        };
        essai.map_err(|e| anyhow!("The port {} is not available: {e}", r.port))?;
    }
    Ok(())
}

fn prise(a: SocketAddr, genre: socket2::Type) -> std::io::Result<socket2::Socket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(a), genre, None)?;
    if a.is_ipv6() {
        // IPv4 a sa propre socket : les deux ecoutes peuvent coexister.
        s.set_only_v6(true)?;
    }
    Ok(s)
}

fn ouvrir_tcp(a: SocketAddr) -> std::io::Result<TcpListener> {
    let s = prise(a, socket2::Type::STREAM)?;
    // Sous Windows, cette option laisserait un autre programme prendre le port.
    #[cfg(not(windows))]
    s.set_reuse_address(true)?;
    s.bind(&a.into())?;
    s.listen(128)?;
    let l: TcpListener = s.into();
    l.set_nonblocking(true)?;
    Ok(l)
}

fn ouvrir_udp(a: SocketAddr, tampon: Option<usize>) -> std::io::Result<UdpSocket> {
    let s = prise(a, socket2::Type::DGRAM)?;
    if let Some(mut n) = tampon {
        // Comme Splunk : moitie moins tant que le systeme refuse.
        while n > 0 && s.set_recv_buffer_size(n).is_err() {
            n /= 2;
        }
    }
    s.bind(&a.into())?;
    let u: UdpSocket = s.into();
    u.set_read_timeout(Some(PAS))?;
    Ok(u)
}

pub(super) fn attente(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

fn servir_tcp(l: TcpListener, stanzas: &[Port], analyse: &Analyse, arret: &Arret) {
    let ouvertes = Arc::new(AtomicUsize::new(0));
    let mut fils: Vec<std::thread::JoinHandle<()>> = Vec::new();
    while !arret.demande() {
        let (mut flux, de) = match l.accept() {
            Ok(x) => x,
            Err(e) => {
                if !attente(&e) {
                    tracing::warn!("connexion TCP : {e}");
                }
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        fils.retain(|f| !f.is_finished());
        let limite = match stanzas.iter().any(|(r, _)| r.genre.cuit()) {
            true => FORWARDERS,
            false => CONNEXIONS,
        };
        if ouvertes.load(Ordering::SeqCst) >= limite {
            tracing::warn!("{de} refuse : {limite} connexions deja ouvertes");
            continue;
        }
        ouvertes.fetch_add(1, Ordering::SeqCst);
        let stanzas = stanzas.to_vec();
        let (ouvertes, analyse, arret) = (ouvertes.clone(), analyse.clone(), arret.clone());
        // Une recherche DNS peut durer : elle ne retarde que cet emetteur.
        fils.push(std::thread::spawn(move || {
            let ip = simple(de.ip());
            match stanzas.iter().find(|(r, _)| r.accepte(ip)) {
                Some((r, sortie)) => {
                    let lu = preparer(&flux).and_then(|()| {
                        if r.genre.cuit() {
                            let port = cuits::Port {
                                numero: r.port,
                                chiffre: r.tls.is_some(),
                                serveur: &r.commun.host,
                                jetons: &r.jetons,
                                de,
                            };
                            let Some(tls) = &r.tls else {
                                return cuits::servir(
                                    &mut flux, &port, &analyse, &**sortie, &arret,
                                );
                            };
                            let mut flux = chiffrer(flux, tls, &arret)?;
                            let lu = cuits::servir(&mut flux, &port, &analyse, &**sortie, &arret);
                            flux.conn.send_close_notify();
                            let _ = flux.conn.write_tls(&mut flux.sock);
                            return lu;
                        }
                        let recu = || Flux::new(r.meta(ip), &analyse);
                        let Some(tls) = &r.tls else {
                            return lire_tcp(&mut flux, recu(), r.silence, &**sortie, &arret);
                        };
                        let mut flux = chiffrer(flux, tls, &arret)?;
                        let lu = lire_tcp(&mut flux, recu(), r.silence, &**sortie, &arret);
                        flux.conn.send_close_notify();
                        let _ = flux.conn.write_tls(&mut flux.sock);
                        lu
                    });
                    if let Err(e) = lu {
                        tracing::info!("connexion de {de} rompue : {e}");
                    }
                }
                None => tracing::warn!("connexion de {de} refusee par acceptFrom"),
            }
            ouvertes.fetch_sub(1, Ordering::SeqCst);
        }));
    }
    for f in fils {
        let _ = f.join();
    }
}

/// Des attentes courtes, pour voir une demande d'arret.
fn preparer(flux: &TcpStream) -> std::io::Result<()> {
    flux.set_nonblocking(false)?;
    flux.set_write_timeout(Some(PAS))?;
    flux.set_read_timeout(Some(PAS))
}

type Chiffre = StreamOwned<ServerConnection, TcpStream>;

/// Etablit le chiffrement ; un client muet est abandonne.
fn chiffrer(flux: TcpStream, tls: &Arc<ServerConfig>, arret: &Arret) -> std::io::Result<Chiffre> {
    let conn = ServerConnection::new(tls.clone()).map_err(std::io::Error::other)?;
    let mut f = StreamOwned::new(conn, flux);
    let debut = Instant::now();
    while f.conn.is_handshaking() {
        match f.conn.complete_io(&mut f.sock) {
            Err(e) if !attente(&e) => return Err(e),
            _ if arret.demande() || debut.elapsed() >= POIGNEE_DE_MAIN => {
                return Err(ErrorKind::TimedOut.into())
            }
            _ => {}
        }
    }
    Ok(f)
}

fn lire_tcp(
    flux: &mut impl Read,
    mut recu: Flux,
    silence: Duration,
    sortie: &dyn Sortie,
    arret: &Arret,
) -> std::io::Result<()> {
    let mut octets = [0u8; 16_384];
    let mut dernier = Instant::now();
    loop {
        let lu = flux.read(&mut octets);
        match &lu {
            Ok(n) => {
                recu.ajouter(&octets[..*n]);
                dernier = Instant::now();
            }
            Err(e) if attente(e) => {}
            Err(_) => {}
        }
        let fin = match &lu {
            Ok(n) => *n == 0,
            Err(e) => !attente(e),
        } || arret.demande();
        // Apres `rawTcpDoneTimeout`, le dernier evenement est complet.
        let suite = recu.vider(fin || dernier.elapsed() >= silence, sortie, arret);
        if fin || !suite {
            return lu.map(|_| ()).or_else(|e| match attente(&e) {
                true => Ok(()),
                false => Err(e),
            });
        }
    }
}

/// Un datagramme et son emetteur.
type Paquet = (IpAddr, Vec<u8>);

/// Un fil recoit, l'autre livre : une sortie en panne ne bloque pas la
/// reception, mais au-dela de `queueSize` les datagrammes sont perdus.
fn servir_udp(
    s: UdpSocket,
    r: Arc<Reseau>,
    sortie: Arc<dyn Sortie>,
    arret: Arret,
) -> [std::thread::JoinHandle<()>; 2] {
    // La file est bornee en octets ; le canal ne l'est que par securite.
    let (tx, rx) = sync_channel::<Paquet>(65_536);
    let occupe = Arc::new(AtomicUsize::new(0));
    let (r2, occupe2, arret2) = (r.clone(), occupe.clone(), arret.clone());
    let reception = std::thread::spawn(move || {
        let mut octets = vec![0u8; 65_536];
        // Les noms DNS des regles ne sont pas redemandes a chaque paquet.
        let mut permis: HashMap<IpAddr, (bool, Instant)> = HashMap::new();
        let (mut perdus, mut avis) = (0u64, Instant::now());
        while !arret2.demande() {
            if perdus > 0 && avis.elapsed() >= Duration::from_secs(10) {
                tracing::warn!("udp:{} : {perdus} datagramme(s) perdu(s)", r2.port);
                (perdus, avis) = (0, Instant::now());
            }
            let (n, de) = match s.recv_from(&mut octets) {
                Ok(x) => x,
                Err(e) if attente(&e) => continue,
                // Windows : un envoi precedent n'a pas trouve son port.
                Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                Err(e) => {
                    tracing::warn!("udp:{} : {e}", r2.port);
                    std::thread::sleep(PAS);
                    continue;
                }
            };
            let ip = simple(de.ip());
            if permis.len() > 10_000 {
                permis.clear();
            }
            let e = permis
                .entry(ip)
                .or_insert_with(|| (r2.accepte(ip), Instant::now()));
            if e.1.elapsed() > Duration::from_secs(300) {
                *e = (r2.accepte(ip), Instant::now());
            }
            if !e.0 || n == 0 {
                continue;
            }
            let plein = occupe2.load(Ordering::SeqCst) + n > r2.file;
            if plein {
                perdus += 1;
                continue;
            }
            occupe2.fetch_add(n, Ordering::SeqCst);
            match tx.try_send((ip, octets[..n].to_vec())) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    occupe2.fetch_sub(n, Ordering::SeqCst);
                    perdus += 1;
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
    });
    let envoi = std::thread::spawn(move || livrer_udp(&rx, &r, &occupe, &*sortie, &arret));
    [reception, envoi]
}

fn livrer_udp(
    rx: &Receiver<Paquet>,
    r: &Reseau,
    occupe: &AtomicUsize,
    sortie: &dyn Sortie,
    arret: &Arret,
) {
    // Un lot par emetteur ; le nom DNS est garde avec lui.
    let mut lots: HashMap<IpAddr, (Donnees, Instant, usize)> = HashMap::new();
    loop {
        let recu = rx.recv_timeout(PAS);
        let fini = matches!(recu, Err(RecvTimeoutError::Disconnected));
        if let Ok((ip, octets)) = recu {
            if lots.len() > 10_000 {
                lots.retain(|_, l| !l.0.texte.is_empty());
            }
            let l = lots.entry(ip).or_insert_with(|| {
                let d = Donnees {
                    meta: r.meta(ip),
                    ..Default::default()
                };
                (d, Instant::now(), 0)
            });
            if l.0.texte.is_empty() {
                l.1 = Instant::now();
            }
            let texte = crate::ingest::texte_utf8(&octets);
            let host = l.0.meta.host.clone();
            l.0.texte += &r.message(&texte, &host, crate::time::now_millis());
            l.0.texte.push('\n');
            l.2 += octets.len();
        }
        for (d, depuis, octets) in lots.values_mut() {
            let pret = d.texte.len() >= sortie.taille_lot() || depuis.elapsed() >= sortie.attente();
            if !d.texte.is_empty() && (pret || fini) {
                if !livrer(sortie, d, arret) {
                    return;
                }
                d.texte.clear();
                occupe.fetch_sub(std::mem::take(octets), Ordering::SeqCst);
            }
        }
        if fini {
            return;
        }
    }
}

impl Reseau {
    /// Un datagramme syslog : la priorite `<34>` est retiree, puis la date et
    /// l'emetteur sont ajoutes a un message qui n'en porte pas.
    fn message(&self, texte: &str, host: &str, maintenant: i64) -> String {
        let texte = texte.trim_end_matches(['\r', '\n', '\0']);
        let sans = texte.strip_prefix('<').and_then(|t| t.split_once('>'));
        let reste = match sans {
            Some((p, reste))
                if (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) =>
            {
                reste
            }
            _ => texte,
        };
        let sortie = if self.garder_priorite { texte } else { reste };
        // Le numero de version de la RFC 5424 precede la date.
        let debut: String = reste.trim_start_matches("1 ").chars().take(40).collect();
        if self.sans_horodatage || crate::time::commence_par_une_date(&debut) {
            return sortie.to_string();
        }
        format!("{} {host} {sortie}", crate::time::syslog(maintenant))
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, lire, Recus};
    use super::super::Entrees;
    use super::*;
    use crate::config::ConfTree;
    use std::io::Write;

    fn une(nom: &str, stanza: &str) -> Reseau {
        let e = lire(&dossier(nom).join("etc"), stanza);
        assert_eq!(e.reseaux.len(), 1, "{stanza}");
        e.reseaux.into_iter().next().unwrap()
    }

    fn port_libre(udp: bool) -> u16 {
        if udp {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            return s.local_addr().unwrap().port();
        }
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    fn demarrer(nom: &str, stanza: &str) -> (Arc<Recus>, Arret) {
        let d = dossier(nom);
        let e: Entrees = lire(&d.join("etc"), stanza);
        // Un essai ne s'ouvre jamais au reseau.
        let mut adresses = e.reseaux.iter().flat_map(Reseau::adresses);
        assert!(adresses.all(|a| a.ip().is_loopback()));
        let (s, a) = (Arc::new(Recus::default()), Arret::default());
        e.demarrer(s.clone(), Default::default(), &d, &a).unwrap();
        (s, a)
    }

    // D'apres la documentation : l'adresse exacte, malgre `listenOnIPv6`.
    #[test]
    fn splunk_bindip_designe_l_adresse_d_ecoute() {
        let etc = dossier("bindip").join("etc");
        lire(
            &etc,
            "[udp:1]\n[tcp:2]\nlistenOnIPv6 = yes\n[monitor:///x]\n",
        );
        let adresses = |launch: &str| {
            std::fs::write(etc.join("splunk-launch.conf"), launch).unwrap();
            let e = Entrees::lire(&ConfTree::load_etc(&etc).unwrap(), &etc, "srv");
            assert_eq!(e.moniteurs.len(), 1);
            let l = e.reseaux.iter().flat_map(Reseau::adresses);
            l.map(|a| a.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(
            adresses("# essai\nSPLUNK_BINDIP = 127.0.0.1\n"),
            ["127.0.0.1:2", "127.0.0.1:1"]
        );
        assert_eq!(adresses("SPLUNK_BINDIP=::1"), ["[::1]:2", "[::1]:1"]);
        assert_eq!(adresses(""), ["0.0.0.0:2", "[::]:2", "0.0.0.0:1"]);
        // Une adresse illisible ferme les ports.
        assert!(adresses("SPLUNK_BINDIP = 127.0.0").is_empty());
    }

    #[test]
    fn accept_from_suit_la_premiere_regle() {
        let ip = |t: &str| t.parse::<IpAddr>().unwrap();
        let r = une(
            "acces",
            "[udp://:1]\nacceptFrom = !192.0.2/24, 192.0/16, 2001:db8::/32 127.0.0.1\n",
        );
        for (a, oui) in [
            ("192.0.2.7", false),
            ("192.0.3.7", true),
            ("10.0.0.1", false),
            ("2001:db8::1", true),
            ("2001:db9::1", false),
            ("127.0.0.1", true),
        ] {
            assert_eq!(r.accepte(ip(a)), oui, "{a}");
        }
        let r = une("acces2", "[tcp://10.0.0.1:1]\nacceptFrom = 10.0.0.0/8\n");
        assert!(r.accepte(ip("10.0.0.1")) && !r.accepte(ip("10.0.0.2")));
        assert!(une("acces3", "[tcp:1]").accepte(ip("10.0.0.2")));
        // Une regle illisible n'ouvre pas le port.
        let e = lire(&dossier("acces4"), "[tcp:1]\nacceptFrom = 10.0.0.0/99\n");
        assert!(e.vide());
    }

    #[test]
    fn un_datagramme_syslog_est_complete() {
        let t = 1_798_279_201_000;
        let defaut = une("syslog", "[udp:1]");
        let cas = [
            ("<34>Dec 26 10:00:00 h app: x\n", "Dec 26 10:00:00 h app: x"),
            (
                "<34>1 2026-12-26T10:00:00Z h a - - - x",
                "1 2026-12-26T10:00:00Z h a - - - x",
            ),
            ("<34>sans date", "Dec 26 10:00:01 1.2.3.4 sans date"),
            ("sans rien", "Dec 26 10:00:01 1.2.3.4 sans rien"),
            ("<abc>x", "Dec 26 10:00:01 1.2.3.4 <abc>x"),
        ];
        for (recu, rendu) in cas {
            assert_eq!(defaut.message(recu, "1.2.3.4", t), rendu);
        }
        let brut = une(
            "syslog2",
            "[udp:1]\nno_priority_stripping = 1\nno_appending_timestamp = true\n",
        );
        assert_eq!(brut.message("<34>x", "h", t), "<34>x");
    }

    #[test]
    fn un_port_tcp_livre_les_lignes_de_ses_connexions() {
        let p = port_libre(false);
        let (s, arret) = demarrer(
            "tcp",
            &format!("[tcp://:{p}]\nconnection_host = ip\nindex = web\n"),
        );
        s.refus.store(1, Ordering::SeqCst);
        let mut c = loop {
            match TcpStream::connect(("127.0.0.1", p)) {
                Ok(c) => break c,
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        c.write_all(b"un\nde").unwrap();
        s.attendre("un\n");
        c.write_all(b"ux\nfin").unwrap();
        s.attendre("un\ndeux\n");
        // La fermeture complete la derniere ligne.
        drop(c);
        s.attendre("un\ndeux\nfin");
        let m = s.recus.lock().unwrap()[0].meta.clone();
        assert_eq!(
            [m.host, m.source, m.sourcetype, m.index],
            ["127.0.0.1", &format!("tcp:{p}"), "tcp-raw", "web"]
        );
        arret.demander();
    }

    /// Un certificat signe par l'autorite de `auth`, et sa cle.
    fn certificat(auth: &Path, nom: &str) -> String {
        let pem = std::fs::read_to_string(auth.join("ca.pem")).unwrap();
        let ca = std::fs::read_to_string(auth.join("cacert.pem")).unwrap();
        let der = rustls_pemfile::private_key(&mut pem.as_bytes())
            .unwrap()
            .unwrap();
        let cle = rcgen::KeyPair::try_from(&der).unwrap();
        let signataire = rcgen::Issuer::from_ca_cert_pem(&ca, cle).unwrap();
        let mut p = rcgen::CertificateParams::new(vec![format!("{nom}.alt")]).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, nom);
        let cle = rcgen::KeyPair::generate().unwrap();
        p.signed_by(&cle, &signataire).unwrap().pem() + &cle.serialize_pem()
    }

    /// Envoie un texte par TLS ; rend faux si le serveur refuse.
    #[allow(deprecated)]
    fn envoyer_tls(p: u16, ca: &[u8], client: Option<&str>, texte: &str) -> bool {
        crate::tls::installer_fournisseur();
        let b = rustls::ClientConfig::builder()
            .with_root_certificates(crate::tls::racines(Some(ca)).unwrap());
        let config = match client {
            None => b.with_no_client_auth(),
            Some(pem) => {
                let mut octets = pem.as_bytes();
                let certs = rustls_pemfile::certs(&mut octets);
                let cle = rustls_pemfile::private_key(&mut pem.as_bytes());
                b.with_client_auth_cert(certs.map(Result::unwrap).collect(), cle.unwrap().unwrap())
                    .unwrap()
            }
        };
        let conn =
            rustls::ClientConnection::new(config.into(), "localhost".try_into().unwrap()).unwrap();
        let s = loop {
            match TcpStream::connect(("127.0.0.1", p)) {
                Ok(c) => break c,
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut f = StreamOwned::new(conn, s);
        if f.write_all(texte.as_bytes())
            .and_then(|()| f.flush())
            .is_err()
        {
            return false;
        }
        f.conn.send_close_notify();
        let _ = f.flush();
        // En TLS 1.3, un refus n'arrive qu'a la lecture.
        matches!(f.read(&mut [0; 8]), Ok(0))
    }

    #[test]
    fn un_port_chiffre_livre_les_lignes_et_controle_les_clients() {
        let auth = dossier("tls").join("etc/auth");
        crate::tls::creer_certificat(&auth, &["localhost".into()]).unwrap();
        let ca = std::fs::read(auth.join("cacert.pem")).unwrap();
        let bon = certificat(&auth, "bon");
        let autre = certificat(&auth, "autre");
        let demarrer = |p: u16, suite: &str| {
            let d = auth.parent().unwrap().parent().unwrap();
            let e = lire(
                &d.join("etc"),
                &format!("[SSL]\n{suite}\n[tcp-ssl:{p}]\nconnection_host = ip\n"),
            );
            assert_eq!(e.reseaux.len(), 1, "{suite}");
            let (s, a) = (Arc::new(Recus::default()), Arret::default());
            e.demarrer(s.clone(), Default::default(), d, &a).unwrap();
            (s, a)
        };
        for versions in ["tls1.2", "tls1.3"] {
            let p = port_libre(false);
            let (s, arret) = demarrer(p, &format!("sslVersions = {versions}"));
            assert!(envoyer_tls(p, &ca, None, "un\ndeux"));
            s.attendre("un\ndeux");
            assert_eq!(s.recus.lock().unwrap()[0].meta.source, format!("tcp:{p}"));
            // Un client en clair ne livre rien.
            let mut c = TcpStream::connect(("127.0.0.1", p)).unwrap();
            c.write_all(b"en clair, et assez long pour un en-tete\n")
                .unwrap();
            c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            while matches!(c.read(&mut [0; 64]), Ok(n) if n > 0) {}
            assert_eq!(s.texte(), "un\ndeux");
            arret.demander();
        }
        let exige = "requireClientCert = 1\nsslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem\n";
        for noms in [
            "sslCommonNameToCheck = x, bon",
            "sslAltNameToCheck = bon.alt",
        ] {
            let p = port_libre(false);
            let (s, arret) = demarrer(p, &format!("{exige}{noms}"));
            assert!(!envoyer_tls(p, &ca, None, "sans\n"));
            assert!(!envoyer_tls(p, &ca, Some(&autre), "autre\n"));
            assert!(envoyer_tls(p, &ca, Some(&bon), "bon\n"));
            s.attendre("bon\n");
            arret.demander();
        }
    }

    #[test]
    fn un_chiffrement_mal_regle_n_ouvre_pas_le_port() {
        let auth = dossier("tls-faux").join("etc/auth");
        crate::tls::creer_certificat(&auth, &["localhost".into()]).unwrap();
        let etc = auth.parent().unwrap();
        for (inputs, n) in [
            ("[tcp-ssl:1]\n", 1),
            ("[tcp-ssl:1]\nserverCert = absent.pem\n", 0),
            (
                "[tcp-ssl:1]\nserverCert = $SPLUNK_HOME/etc/auth/cacert.pem\n",
                0,
            ),
            ("[tcp-ssl:1]\nrequireClientCert = 1\n", 0),
            ("[tcp-ssl:1]\nsslCommonNameToCheck = a\n", 0),
            ("[tcp-ssl:1]\nsslVersions = tls1.1\n", 0),
            // Le meme port, en clair et chiffre.
            ("[tcp-ssl:1]\n[tcp:1]\n", 1),
        ] {
            assert_eq!(lire(etc, inputs).reseaux.len(), n, "{inputs}");
        }
    }

    #[test]
    fn un_emetteur_refuse_n_est_pas_lu() {
        let p = port_libre(false);
        let (s, arret) = demarrer(
            "tcp-refus",
            &format!("[tcp://:{p}]\nacceptFrom = !127.0.0.1, *\n"),
        );
        let mut c = loop {
            match TcpStream::connect(("127.0.0.1", p)) {
                Ok(c) => break c,
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        let _ = c.write_all(b"un\n");
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        // Le serveur ferme la connexion.
        assert!(!matches!(c.read(&mut [0; 8]), Ok(n) if n > 0));
        assert_eq!(s.texte(), "");
        arret.demander();
    }

    #[test]
    fn un_port_en_panne_garde_ses_donnees_sur_le_disque() {
        let p = port_libre(false);
        let d = dossier("tcp-file");
        let stanza = format!("[tcp://:{p}]\nconnection_host = ip\npersistentQueueSize = 10MB\n");
        let demarrer = |refus| {
            let s = Arc::new(Recus {
                refus: usize::into(refus),
                ..Default::default()
            });
            let a = Arret::default();
            let e = lire(&d.join("etc"), &stanza);
            (
                s.clone(),
                e.demarrer(s, Default::default(), &d, &a).unwrap(),
                a,
            )
        };
        let envoyer = |texte: &str| {
            let mut c = loop {
                match TcpStream::connect(("127.0.0.1", p)) {
                    Ok(c) => break c,
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            };
            c.write_all(texte.as_bytes()).unwrap();
            c.shutdown(std::net::Shutdown::Write).unwrap();
            // Le serveur ferme une fois tout ecrit dans la file.
            c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            assert!(matches!(c.read(&mut [0; 8]), Ok(0)));
        };
        // La sortie refuse tout : l'emetteur n'attend pas.
        let (s, fils, arret) = demarrer(usize::MAX);
        envoyer("un\n");
        envoyer("deux\n");
        arret.demander();
        fils.into_iter().for_each(|f| f.join().unwrap());
        assert_eq!(s.texte(), "");
        assert!(d.join(format!("persistentqueue/tcpin/pq__{p}")).is_dir());
        let (s, _, arret) = demarrer(0);
        envoyer("trois\n");
        s.attendre("un\ndeux\ntrois\n");
        arret.demander();
        // Plus petite que la file en memoire, elle est refusee.
        let e = lire(&d.join("etc"), "[tcp:1]\npersistentQueueSize = 100KB\n");
        assert!(e.vide());
    }

    #[test]
    fn un_port_udp_livre_un_message_par_datagramme() {
        let p = port_libre(true);
        let (s, arret) = demarrer(
            "udp",
            &format!("[udp://:{p}]\nno_appending_timestamp = 1\nqueueSize = 20\n"),
        );
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        // Au-dela de `queueSize`, le datagramme est perdu, pas la suite.
        for m in ["<13>un", "trop long pour la file d'attente", "deux\n"] {
            c.send_to(m.as_bytes(), ("127.0.0.1", p)).unwrap();
        }
        s.attendre("un\ndeux\n");
        let m = s.recus.lock().unwrap()[0].meta.clone();
        assert_eq!(m.sourcetype, format!("udp:{p}"));
        assert_eq!(m.host, "127.0.0.1");
        arret.demander();
    }
}

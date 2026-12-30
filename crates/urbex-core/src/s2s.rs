//! Le protocole entre un forwarder Splunk et ce qui le recoit (S2S), sur les
//! ports `[splunktcp:]`. Releve sur les echanges de Splunk 10.
//!
//! Une connexion s'ouvre par 400 octets, puis des trames se suivent. Un premier
//! octet nul annonce un message en cles et valeurs, la forme d'origine : elle
//! sert toujours a se presenter. Les autres octets sont ceux de la version 4 :
//! `FE` declare un canal (source, host, sourcetype), `FC` porte un evenement,
//! `FA` et `FB` accusent reception, `FF` dit le fuseau, `F9` compresse la suite.

pub mod envoi;

use crate::ingest::EventMeta;
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Offset, TimeZone, Utc};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;

const SIGNATURE: &[u8] = b"--splunk-cooked-mode-v";
/// Signature, nom de l'emetteur et port de gestion.
const OUVERTURE: usize = 128 + 256 + 16;
/// Un message plus gros est refuse, comme chez Splunk.
const MESSAGE_MAX: usize = 64 << 20;
/// Canaux ouverts a la fois. Un forwarder en reutilise 300, comme annonce.
const CANAUX_MAX: usize = 4096;
const CHAMPS_MAX: u64 = 65_536;

/// Ce que ce recepteur sait faire, dit au forwarder.
pub const CAPACITES: &str = "cap_response=success;cap_flush_key=true;idx_can_send_hb=false;\
                             idx_can_recv_token=true;v4=true;channel_limit=300;pl=6";

/// Ce que porte un evenement (`FC`).
mod drapeau {
    pub const FLUX: u64 = 1 << 1;
    pub const NUMERO: u64 = 1 << 2;
    pub const INSTANT: u64 = 1 << 3;
    /// Deja coupe et date : un evenement entier, non un morceau de texte.
    pub const ENTIER: u64 = 1 << 6;
    pub const FIN: u64 = 1 << 9;
    /// Toujours poses par Splunk.
    pub const BASE: u64 = 1 | NUMERO | 1 << 4 | 1 << 5;
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Evenement {
    /// Numero a accuser ; 0 : aucun.
    pub numero: u64,
    /// Le flux auquel ce morceau de texte fait suite.
    pub canal: String,
    pub meta: EventMeta,
    /// Champs indexes par le forwarder.
    pub champs: Vec<(String, String)>,
    pub brut: Vec<u8>,
    /// Date de l'evenement, ou du fichier d'ou vient le texte.
    pub ms: Option<i64>,
    pub entier: bool,
    /// Rien ne suivra dans ce canal avant un autre debut.
    pub fin: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Trame {
    /// Ce que l'emetteur sait faire.
    Capacites(String),
    /// Qui envoie : version, systeme, GUID.
    Annonce {
        infos: BTreeMap<String, String>,
        jeton: String,
        /// Il comprend les accuses de la version 4.
        nouveau: bool,
    },
    Evenement(Box<Evenement>),
    Fuseau(Option<Fuseau>),
    /// Numeros recus, bornes comprises.
    Accuse(u64, u64),
    /// Reponse d'un recepteur aux capacites.
    Reponse(String),
}

enum Faute {
    /// La suite n'est pas arrivee.
    Court,
    Faux(String),
}

type Lu<T> = std::result::Result<T, Faute>;

fn faux<T>(t: impl Into<String>) -> Lu<T> {
    Err(Faute::Faux(t.into()))
}

struct Curseur<'a> {
    octets: &'a [u8],
    i: usize,
}

impl<'a> Curseur<'a> {
    fn prendre(&mut self, n: usize) -> Lu<&'a [u8]> {
        if n > MESSAGE_MAX {
            return faux(format!("longueur de {n} octets"));
        }
        let t = self.octets.get(self.i..self.i + n).ok_or(Faute::Court)?;
        self.i += n;
        Ok(t)
    }

    fn octet(&mut self) -> Lu<u8> {
        Ok(self.prendre(1)?[0])
    }

    /// Entier a taille variable : sept bits par octet, les plus faibles d'abord.
    fn nombre(&mut self) -> Lu<u64> {
        let mut n = 0;
        for rang in 0..10 {
            let o = self.octet()?;
            n |= u64::from(o & 0x7f) << (7 * rang);
            if o < 0x80 {
                return Ok(n);
            }
        }
        faux("entier trop long")
    }

    fn long(&mut self) -> Lu<&'a [u8]> {
        let n = self.nombre()?;
        self.prendre(usize::try_from(n).unwrap_or(usize::MAX))
    }

    fn texte(&mut self) -> Lu<String> {
        Ok(String::from_utf8_lossy(self.long()?).into_owned())
    }

    /// Texte dont la longueur annoncee compte un zero final, qui n'y est pas.
    fn nom(&mut self) -> Lu<String> {
        let n = self.nombre()?.max(1) - 1;
        let t = self.prendre(usize::try_from(n).unwrap_or(usize::MAX))?;
        Ok(String::from_utf8_lossy(t).into_owned())
    }

    fn entier(&mut self, petit: bool) -> Lu<usize> {
        let o: [u8; 4] = self.prendre(4)?.try_into().expect("quatre octets");
        Ok(match petit {
            true => u32::from_le_bytes(o),
            false => u32::from_be_bytes(o),
        } as usize)
    }
}

#[derive(Default)]
struct Canal {
    meta: EventMeta,
    /// Noms des colonnes, que ses evenements designent par leur rang.
    noms: Vec<String>,
}

/// Decode ce qui arrive, par morceaux de toute taille.
pub struct Lecteur {
    octets: Vec<u8>,
    lu: usize,
    ouvert: bool,
    flux: Option<flate2::Decompress>,
    canaux: HashMap<u64, Canal>,
}

/// `source::x` : `x`.
fn sans(v: &str, prefixe: &str) -> String {
    v.strip_prefix(prefixe).unwrap_or(v).to_string()
}

impl Lecteur {
    /// Lit un emetteur, qui commence par se nommer.
    pub fn d_un_emetteur() -> Lecteur {
        Lecteur {
            octets: Vec::new(),
            lu: 0,
            ouvert: false,
            flux: None,
            canaux: HashMap::new(),
        }
    }

    /// Lit les reponses d'un recepteur.
    pub fn d_un_recepteur() -> Lecteur {
        Lecteur {
            ouvert: true,
            ..Lecteur::d_un_emetteur()
        }
    }

    pub fn ajouter(&mut self, octets: &[u8]) -> Result<()> {
        if self.lu > 0 {
            self.octets.drain(..self.lu);
            self.lu = 0;
        }
        match &mut self.flux {
            None => self.octets.extend_from_slice(octets),
            Some(f) => gonfler(f, octets, &mut self.octets)?,
        }
        Ok(())
    }

    /// La trame suivante, si elle est entiere.
    pub fn suivante(&mut self) -> Result<Option<Trame>> {
        loop {
            let mut c = Curseur {
                octets: &self.octets,
                i: self.lu,
            };
            let r = match self.ouvert {
                false => ouverture_lue(&mut c).map(|()| None),
                true => trame(&mut c, &mut self.canaux, &mut self.flux),
            };
            match r {
                Err(Faute::Court) => return Ok(None),
                Err(Faute::Faux(e)) => bail!("S2S : {e}"),
                Ok(t) => {
                    let compresse = self.flux.is_some() && self.octets[self.lu] == 0xf9;
                    self.ouvert = true;
                    self.lu = c.i;
                    if compresse {
                        let suite = self.octets.split_off(self.lu);
                        self.ajouter(&suite)?;
                    }
                    if t.is_some() {
                        return Ok(t);
                    }
                }
            }
        }
    }
}

fn gonfler(f: &mut flate2::Decompress, mut entree: &[u8], sortie: &mut Vec<u8>) -> Result<()> {
    loop {
        if sortie.len() > 2 * MESSAGE_MAX {
            bail!("S2S : flux compresse trop gros");
        }
        sortie.reserve(entree.len().max(16 * 1024));
        let (avant, place) = (f.total_in(), sortie.capacity());
        let fin = f
            .decompress_vec(entree, sortie, flate2::FlushDecompress::None)
            .map_err(|e| anyhow!("S2S : flux compresse illisible : {e}"))?;
        entree = &entree[(f.total_in() - avant) as usize..];
        if fin == flate2::Status::StreamEnd || entree.is_empty() && sortie.len() < place {
            return Ok(());
        }
    }
}

fn ouverture_lue(c: &mut Curseur) -> Lu<()> {
    let vu = &c.octets[c.i..];
    let n = vu.len().min(SIGNATURE.len());
    if vu[..n] != SIGNATURE[..n] {
        return faux("ce n'est pas un forwarder Splunk (`sendCookedData = false` ?)");
    }
    c.prendre(OUVERTURE).map(|_| ())
}

fn trame(
    c: &mut Curseur,
    canaux: &mut HashMap<u64, Canal>,
    flux: &mut Option<flate2::Decompress>,
) -> Lu<Option<Trame>> {
    match c.octets.get(c.i).ok_or(Faute::Court)? {
        0 => return message(c),
        _ => c.i += 1,
    }
    match c.octets[c.i - 1] {
        0xfe => {
            let numero = c.nombre()?;
            let [source, host, sourcetype] = [c.nom()?, c.nom()?, c.nom()?];
            c.nom()?;
            let n = c.nombre()?;
            if n > CHAMPS_MAX || canaux.len() >= CANAUX_MAX && !canaux.contains_key(&numero) {
                return faux("trop de canaux ou de colonnes");
            }
            let canal = Canal {
                meta: EventMeta {
                    index: String::new(),
                    host: sans(&host, "host::"),
                    source: sans(&source, "source::"),
                    sourcetype: sans(&sourcetype, "sourcetype::"),
                },
                noms: (0..n).map(|_| c.texte()).collect::<Lu<_>>()?,
            };
            canaux.insert(numero, canal);
            Ok(None)
        }
        0xfc => evenement(c, canaux).map(Some),
        0xff => Ok(Some(Trame::Fuseau(fuseau(&c.texte()?)))),
        0xfa => Ok(Some(Trame::Accuse(c.nombre()?, c.nombre()?))),
        0xfb => {
            let n = c.nombre()?;
            Ok(Some(Trame::Accuse(n, n)))
        }
        0xf9 if flux.is_none() => {
            *flux = Some(flate2::Decompress::new(true));
            Ok(None)
        }
        o => faux(format!("trame {o:#04x} inconnue")),
    }
}

/// Valeurs que Splunk designe par un numero.
fn valeur_connue(n: u64) -> Option<&'static str> {
    Some(match n {
        60 => "null",
        61 => "false",
        62 => "true",
        // Jours, mois et fuseau de `date_*` : deduits de la date ici.
        _ => return None,
    })
}

/// `_subsecond` : au-dessus du premier bit a 1, les chiffres ; en dessous,
/// autant de bits que de zeros devant eux. `.05` : 0b101_10.
fn millisecondes(n: u64) -> i64 {
    if n == 0 {
        return 0;
    }
    let zeros = n.trailing_zeros() as usize;
    let chiffres = match n >> zeros >> 1 {
        0 => String::new(),
        n => n.to_string(),
    };
    fraction(&format!("{}{chiffres}", "0".repeat(zeros)))
}

/// Chiffres apres la virgule des secondes.
fn fraction(chiffres: &str) -> i64 {
    let c = chiffres.chars().chain("000".chars()).take(3);
    c.collect::<String>().parse().unwrap_or(0)
}

fn evenement(c: &mut Curseur, canaux: &HashMap<u64, Canal>) -> Lu<Trame> {
    let numero = c.nombre()?;
    let Some(canal) = canaux.get(&numero) else {
        return faux("canal jamais declare");
    };
    let d = c.nombre()?;
    let a = |bit: u64| d & bit != 0;
    if a(drapeau::FLUX) {
        for _ in 0..3 {
            c.nombre()?;
        }
    }
    let mut e = Evenement {
        canal: numero.to_string(),
        meta: canal.meta.clone(),
        entier: a(drapeau::ENTIER),
        fin: a(drapeau::FIN),
        ..Default::default()
    };
    if a(drapeau::NUMERO) {
        e.numero = c.nombre()?;
    }
    if a(drapeau::INSTANT) {
        e.ms = Some((c.nombre()? as i64).saturating_mul(1000));
    }
    let n = c.nombre()?;
    if n > CHAMPS_MAX {
        return faux("trop de champs");
    }
    // Un extrait designe des octets du texte, qui vient apres les champs.
    enum Valeur {
        Texte(String),
        Extrait(u64, usize, usize),
    }
    let mut champs = Vec::with_capacity(n.min(256) as usize);
    let mut autres = BTreeMap::new();
    for _ in 0..n {
        let genre = c.nombre()?;
        let (indexe, nom) = match genre & 3 {
            0 => (false, Some(c.texte()?)),
            3 => (true, Some(c.texte()?)),
            1 => match canal.noms.get(c.nombre()? as usize) {
                Some(n) => (true, Some(n.clone())),
                None => return faux("colonne jamais declaree"),
            },
            // `date_*`, `timestartpos`... ; seule la fraction de seconde sert.
            _ => (true, (c.nombre()? == 0).then(|| "_subsecond".into())),
        };
        let valeur = match genre >> 2 & 7 {
            0 if genre & 3 == 2 => {
                let v = c.nombre()?;
                if let (Some(_), Some(ms)) = (&nom, &mut e.ms) {
                    *ms += millisecondes(v);
                }
                continue;
            }
            0 => Valeur::Texte(c.nombre()?.to_string()),
            1 => Valeur::Texte(c.texte()?),
            2 => match valeur_connue(c.nombre()?) {
                Some(v) => Valeur::Texte(v.into()),
                None => continue,
            },
            g @ (3 | 4 | 6) => Valeur::Extrait(g, c.nombre()? as usize, c.nombre()? as usize),
            g => return faux(format!("valeur de genre {g} inconnue")),
        };
        match (nom, valeur) {
            (Some(n), v) if indexe => champs.push((n, v)),
            (Some(n), Valeur::Texte(v)) => drop(autres.insert(n, v)),
            _ => {}
        }
    }
    let brut = c.long()?;
    for (nom, v) in champs {
        let v = match v {
            Valeur::Texte(v) => v,
            Valeur::Extrait(genre, de, n) => {
                let Some(t) = de.checked_add(n).and_then(|fin| brut.get(de..fin)) else {
                    return faux("extrait hors du texte");
                };
                let t = String::from_utf8_lossy(t).into_owned();
                match genre {
                    4 => t.replace("\"\"", "\""),
                    6 => serde_json::from_str(&format!("\"{t}\"")).unwrap_or(t),
                    _ => t,
                }
            }
        };
        e.champs.push((nom, v));
    }
    e.brut = brut.to_vec();
    Ok(assembler(e, autres))
}

/// Complete un evenement par ce que Splunk range a cote : index, source...
fn assembler(mut e: Evenement, mut autres: BTreeMap<String, String>) -> Trame {
    let mut pour = |cle: &str, prefixe: &str, dans: &mut String| {
        if let Some(v) = autres.remove(cle) {
            *dans = sans(&v, prefixe);
        }
    };
    pour("_MetaData:Index", "", &mut e.meta.index);
    pour("MetaData:Source", "source::", &mut e.meta.source);
    pour("MetaData:Host", "host::", &mut e.meta.host);
    pour(
        "MetaData:Sourcetype",
        "sourcetype::",
        &mut e.meta.sourcetype,
    );
    if e.meta.sourcetype != "fwdinfo" {
        return Trame::Evenement(Box::new(e));
    }
    let infos = String::from_utf8_lossy(&e.brut);
    let infos = infos.split_whitespace().filter_map(|m| m.split_once('='));
    let capacites = autres.remove("__s2s_capabilities").unwrap_or_default();
    Trame::Annonce {
        infos: infos.map(|(k, v)| (k.into(), v.into())).collect(),
        jeton: autres.remove("__s2s_token").unwrap_or_default(),
        nouveau: capacites.split(';').any(|c| c == "v4=1"),
    }
}

/// Message en cles et valeurs. Compresse, ses longueurs s'ecrivent a l'envers.
fn message(c: &mut Curseur) -> Lu<Option<Trame>> {
    let n = c.entier(false)?;
    let corps = c.prendre(n)?;
    let mut clair = Vec::new();
    let compresse = corps.get(4..6) == Some(&[0x78, 0x9c])
        && corps[..4] == (n as u32).saturating_sub(4).to_be_bytes();
    if compresse {
        let mut z = flate2::read::ZlibDecoder::new(&corps[4..]).take(MESSAGE_MAX as u64);
        if z.read_to_end(&mut clair).is_err() {
            return faux("message compresse illisible");
        }
    }
    let mut c = Curseur {
        octets: if compresse { &clair } else { corps },
        i: 0,
    };
    champs_d_un_message(&mut c, compresse).or_else(|f| match f {
        Faute::Court => faux("message tronque"),
        f => Err(f),
    })
}

fn champs_d_un_message(c: &mut Curseur, petit: bool) -> Lu<Option<Trame>> {
    let mut l = BTreeMap::new();
    let mut brut = None;
    for _ in 0..c.entier(petit)? {
        let mut lire = || -> Lu<&[u8]> {
            let n = c.entier(petit)?;
            let t = c.prendre(n)?;
            Ok(t.strip_suffix(&[0]).unwrap_or(t))
        };
        let (k, v) = (lire()?, lire()?);
        match k {
            b"_raw" => brut = Some(v.to_vec()),
            _ => {
                let t = |o: &[u8]| String::from_utf8_lossy(o).into_owned();
                l.insert(t(k), t(v));
            }
        }
    }
    let Some(brut) = brut else {
        if let Some(r) = l.remove("__s2s_control_msg") {
            return Ok(Some(Trame::Reponse(r)));
        }
        if let Some(c) = l.remove("__s2s_capabilities") {
            return Ok(Some(Trame::Capacites(c)));
        }
        let accuse = l.get("__s2s_eventId").and_then(|v| v.split_once('-'));
        let accuse = accuse.and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
        return Ok(accuse.map(|(a, b)| Trame::Accuse(a, b)));
    };
    let mut ms = l
        .get("_time")
        .and_then(|t| t.split('.').next()?.parse::<i64>().ok())
        .map(|s| s.saturating_mul(1000));
    let mut champs = lire_meta(l.get("_meta").map_or("", String::as_str));
    champs.retain(|(k, v)| match k.as_str() {
        "_subsecond" => {
            ms = ms.map(|ms| ms + fraction(v.trim_start_matches('.')));
            false
        }
        "timestartpos" | "timeendpos" => false,
        k => !k.starts_with("date_"),
    });
    let e = Evenement {
        numero: l
            .get("__s2s_eventId")
            .and_then(|n| n.parse().ok())
            .unwrap_or(0),
        canal: l.remove("_conf").unwrap_or_default(),
        champs,
        brut,
        ms,
        entier: l.contains_key("_linebreaker"),
        fin: l.contains_key("_done"),
        ..Default::default()
    };
    Ok(Some(assembler(e, l)))
}

/// `_meta` : `nom::valeur` separes par des blancs, entre guillemets s'il y en a
/// dedans.
fn lire_meta(texte: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut reste = texte.trim_start();
    while !reste.is_empty() {
        let (nom, suite) = mot(reste, true);
        let (valeur, suite) = match suite.strip_prefix("::") {
            Some(s) => mot(s, false),
            None => {
                let (_, suite) = mot(suite, false);
                reste = suite.trim_start();
                continue;
            }
        };
        if !nom.is_empty() {
            out.push((nom, valeur));
        }
        reste = suite.trim_start();
    }
    out
}

/// Un mot, ou un texte entre guillemets, et ce qui le suit. Un `nom` s'arrete
/// aussi a `::`.
fn mot(texte: &str, nom: bool) -> (String, &str) {
    let Some(cite) = texte.strip_prefix('"') else {
        let blanc = texte.find(char::is_whitespace).unwrap_or(texte.len());
        let n = match texte[..blanc].find("::") {
            Some(n) if nom => n,
            _ => blanc,
        };
        return (texte[..n].to_string(), &texte[n..]);
    };
    let mut out = String::new();
    let mut lettres = cite.char_indices();
    while let Some((i, c)) = lettres.next() {
        match c {
            '\\' => out.extend(lettres.next().map(|(_, c)| c)),
            '"' => return (out, &cite[i + 1..]),
            c => out.push(c),
        }
    }
    (out, "")
}

// ------------------------------------------------------------- fuseau

const ENTETE_FUSEAU: &str = "### SERIALIZED TIMEZONE FORMAT 1.0";

/// Fuseau du forwarder : celui des dates qui n'en portent pas. Splunk en donne
/// la table (`Y` : un decalage ; `@` : l'instant ou il commence), sans son nom.
fn fuseau(texte: &str) -> Option<Fuseau> {
    let mut decalages: Vec<i64> = Vec::new();
    let mut bascules: Vec<(i64, usize)> = Vec::new();
    for l in texte.strip_prefix(ENTETE_FUSEAU)?.lines() {
        if let Some(l) = l.strip_prefix('Y') {
            decalages.push(l.split(' ').next()?.parse().ok()?);
        } else if let Some(l) = l.strip_prefix('@') {
            let (t, n) = l.split_once(' ')?;
            bascules.push((t.parse().ok()?, n.parse().ok()?));
        }
    }
    bascules.sort_unstable();
    let a = |t: i64| {
        let n = bascules.partition_point(|(debut, _)| *debut <= t);
        let rang = n.checked_sub(1).map_or(0, |n| bascules[n].1);
        decalages.get(rang).copied()
    };
    let mois = 30 * 86_400;
    let ici = Utc::now().timestamp();
    let releves: Option<Vec<(i64, i64)>> = (-60..18)
        .map(|n| ici + n * mois)
        .map(|t| Some((t, a(t)?)))
        .collect();
    let releves = releves?;
    let premier = releves[0].1;
    if releves.iter().all(|(_, d)| *d == premier) {
        return Some(Fuseau::Fixe(i32::try_from(premier / 60).ok()?));
    }
    let convient = |f: &Fuseau| {
        releves.iter().all(|(t, d)| {
            let t = DateTime::from_timestamp(*t, 0).unwrap_or_default();
            i64::from(f.date(t).offset().local_minus_utc()) == *d
        })
    };
    let tous = chrono_tz::TZ_VARIANTS.iter().map(|t| Fuseau::Nomme(*t));
    let trouve = std::iter::once(fuseau_du_serveur())
        .chain(tous)
        .find(convient);
    if trouve.is_none() {
        tracing::warn!("fuseau d'un forwarder inconnu : celui du serveur le remplace");
    }
    trouve
}

/// La meme table, pour un fuseau d'ici.
fn table_du_fuseau(f: Fuseau) -> String {
    let au = |t: i64| {
        let t = DateTime::from_timestamp(t, 0).unwrap_or_default();
        let d = match f {
            Fuseau::Fixe(m) => i64::from(m) * 60,
            Fuseau::Nomme(tz) => i64::from(
                tz.offset_from_utc_datetime(&t.naive_utc())
                    .fix()
                    .local_minus_utc(),
            ),
        };
        let nom = match f.abreviation(t) {
            n if n == "GMT" && d == 0 => "UTC".to_string(),
            n => n,
        };
        (d, nom)
    };
    let mut decalages = vec![au(0)];
    let mut bascules = vec![(-576_460_752_303_423_488, 0)];
    let (jour, fin) = (86_400, 2_145_916_800);
    let mut t = 0;
    while t < fin {
        let (avant, apres) = (au(t), au(t + jour));
        if avant != apres {
            let (mut bas, mut haut) = (t, t + jour);
            while haut - bas > 1 {
                let milieu = (bas + haut) / 2;
                match au(milieu) == avant {
                    true => bas = milieu,
                    false => haut = milieu,
                }
            }
            let rang = decalages.iter().position(|d| *d == apres);
            let rang = rang.unwrap_or_else(|| {
                decalages.push(apres);
                decalages.len() - 1
            });
            bascules.push((haut, rang));
        }
        t += jour;
    }
    let hiver = decalages.iter().map(|(d, _)| *d).min().unwrap_or(0);
    let fixe = decalages.len() == 1;
    let mut out = format!("{ENTETE_FUSEAU}\n");
    if fixe {
        out += &format!("C{}\n", decalages[0].0);
    }
    for (d, nom) in &decalages {
        let nom: Vec<String> = nom.bytes().map(|b| format!("{b:02X}")).collect();
        let ete = if *d > hiver { 'Y' } else { 'N' };
        out += &format!("Y{d} {ete}W {}\n", nom.join(" "));
    }
    for (t, rang) in &bascules {
        out += &format!("@{t} {rang}\n");
    }
    out + if fixe { "$\n" } else { "F\n$\n" }
}

// ------------------------------------------------------------ ecriture

fn ecrire_nombre(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn ecrire_texte(out: &mut Vec<u8>, t: &[u8]) {
    ecrire_nombre(out, t.len() as u64);
    out.extend_from_slice(t);
}

/// Message en cles et valeurs.
pub fn ecrire_message(champs: &[(&str, &str)]) -> Vec<u8> {
    let mut m = (champs.len() as u32).to_be_bytes().to_vec();
    let mut ajouter = |t: &str| {
        m.extend_from_slice(&(t.len() as u32 + 1).to_be_bytes());
        m.extend_from_slice(t.as_bytes());
        m.push(0);
    };
    for (k, v) in champs {
        ajouter(k);
        ajouter(v);
    }
    m.extend_from_slice(b"\0\0\0\0\0\0\0\x05_raw\0");
    let mut out = (m.len() as u32).to_be_bytes().to_vec();
    out.append(&mut m);
    out
}

/// Accuse les numeros, par plages. `nouveau` : a la maniere de la version 4.
pub fn accuser(numeros: &mut Vec<u64>, nouveau: bool) -> Vec<u8> {
    numeros.sort_unstable();
    numeros.dedup();
    let mut plages: Vec<(u64, u64)> = Vec::new();
    for n in numeros.drain(..) {
        match plages.last_mut() {
            Some((_, b)) if *b + 1 == n => *b = n,
            _ => plages.push((n, n)),
        }
    }
    let mut out = Vec::new();
    for (a, b) in plages {
        if !nouveau {
            out.extend(ecrire_message(&[("__s2s_eventId", &format!("{a}-{b}"))]));
            continue;
        }
        out.push(if a == b { 0xfb } else { 0xfa });
        ecrire_nombre(&mut out, a);
        if a != b {
            ecrire_nombre(&mut out, b);
        }
    }
    out
}

/// Ce qu'un emetteur dit de lui.
pub struct Identite<'a> {
    pub nom: &'a str,
    pub guid: &'a str,
    pub version: &'a str,
    pub os: &'a str,
    pub jeton: &'a str,
    pub accuses: bool,
    pub chiffre: bool,
}

/// Les premiers octets d'une connexion, avant la reponse du recepteur.
pub fn se_presenter(qui: &Identite) -> Vec<u8> {
    let mut out = vec![0; OUVERTURE];
    out[..SIGNATURE.len()].copy_from_slice(SIGNATURE);
    out[SIGNATURE.len()..SIGNATURE.len() + 3].copy_from_slice(b"3--");
    let nom = qui.nom.as_bytes();
    let n = nom.len().min(255);
    out[128..128 + n].copy_from_slice(&nom[..n]);
    out[384..388].copy_from_slice(b"8089");
    let capacites = format!("ack={};compression=0", u8::from(qui.accuses));
    out.extend(ecrire_message(&[("__s2s_capabilities", &capacites)]));
    out
}

/// Ecrit en version 4 : garde les canaux deja declares d'une connexion.
#[derive(Default)]
pub struct Ecrivain {
    canaux: HashMap<EventMeta, u64>,
    numero: u64,
    /// Octets deja envoyes sur chaque canal, pour situer la suite.
    places: Vec<u64>,
}

/// Canaux declares a la fois ; au-dela, ils sont reutilises (`channel_limit`).
const CANAUX_ECRITS: u64 = 300;

impl Ecrivain {
    /// Suite de la presentation, une fois le recepteur connu.
    pub fn annoncer(&mut self, qui: &Identite, ms: i64, fuseau: Fuseau) -> Vec<u8> {
        let infos = format!(
            "ForwarderInfo build=urbex version={} os={} arch={} hostname={} guid={} fwdType=uf \
             lastIndexer=None ssl={} protocolLevel=6",
            qui.version,
            qui.os,
            std::env::consts::ARCH,
            qui.nom,
            qui.guid,
            qui.chiffre
        );
        let temps = (ms / 1000).to_string();
        let mut l = vec![
            ("_raw", infos.as_str()),
            ("_done", "_done"),
            ("_time", &temps),
            ("_guid", qui.guid),
            ("_MetaData:Index", "_internal"),
            (
                "__s2s_capabilities",
                "cli_can_rcv_hb=1;compression=0;pl=6;v4=1",
            ),
            ("MetaData:Sourcetype", "sourcetype::fwdinfo"),
            ("MetaData:Source", "source::fwd"),
            ("MetaData:Host", "host::$decideOnStartup"),
            ("__s2s_eventId", "0"),
        ];
        if !qui.jeton.is_empty() {
            l.push(("__s2s_token", qui.jeton));
        }
        self.numero = 1;
        let mut out = ecrire_message(&l);
        out.push(0xff);
        ecrire_texte(&mut out, table_du_fuseau(fuseau).as_bytes());
        out
    }

    fn canal(&mut self, out: &mut Vec<u8>, m: &EventMeta) -> u64 {
        let m = EventMeta {
            index: String::new(),
            ..m.clone()
        };
        if let Some(n) = self.canaux.get(&m) {
            return *n;
        }
        // Le plus simple des partages : tout redeclarer.
        if self.canaux.len() as u64 >= CANAUX_ECRITS {
            self.canaux.clear();
            self.places.clear();
        }
        let n = self.canaux.len() as u64 + 1;
        out.push(0xfe);
        ecrire_nombre(out, n);
        let sourcetype = match m.sourcetype.as_str() {
            "" => "unknown",
            s => s,
        };
        for t in [
            format!("source::{}", m.source),
            format!("host::{}", m.host),
            format!("sourcetype::{sourcetype}"),
            n.to_string(),
        ] {
            ecrire_nombre(out, t.len() as u64 + 1);
            out.extend_from_slice(t.as_bytes());
        }
        out.push(0);
        self.canaux.insert(m, n);
        self.places.push(0);
        n
    }

    /// Une trame `FC` ; rend son numero.
    fn trame(
        &mut self,
        out: &mut Vec<u8>,
        m: &EventMeta,
        champs: &[(String, String)],
        ms: i64,
        brut: &[u8],
        drapeaux: u64,
    ) -> u64 {
        let canal = self.canal(out, m);
        self.numero += 1;
        out.push(0xfc);
        ecrire_nombre(out, canal);
        ecrire_nombre(out, drapeau::BASE | drapeaux);
        if drapeaux & drapeau::FLUX != 0 {
            use std::hash::{Hash, Hasher};
            let mut h = std::hash::DefaultHasher::new();
            (&m.source, &m.host).hash(&mut h);
            ecrire_nombre(out, h.finish());
            let place = &mut self.places[canal as usize - 1];
            ecrire_nombre(out, *place);
            *place += brut.len() as u64;
            ecrire_nombre(out, u64::from(drapeaux & drapeau::ENTIER != 0));
        }
        ecrire_nombre(out, self.numero);
        if drapeaux & drapeau::INSTANT != 0 {
            ecrire_nombre(out, ms.max(0) as u64 / 1000);
        }
        let entier = drapeaux & drapeau::ENTIER != 0;
        let reste = ms.max(0) as u64 % 1000;
        let fraction = entier && reste > 0;
        let index = !m.index.is_empty();
        let n = champs.len() + usize::from(fraction) + usize::from(index);
        ecrire_nombre(out, n as u64);
        for (k, v) in champs {
            out.push(0x07);
            ecrire_texte(out, k.as_bytes());
            ecrire_texte(out, v.as_bytes());
        }
        if fraction {
            // Trois chiffres : les zeros de tete sont des bits a zero.
            let zeros = 3 - reste.to_string().len() as u32;
            out.extend_from_slice(&[0x42, 0]);
            ecrire_nombre(out, (reste << 1 | 1) << zeros);
        }
        if index {
            out.push(0x04);
            ecrire_texte(out, b"_MetaData:Index");
            ecrire_texte(out, m.index.as_bytes());
        }
        ecrire_texte(out, brut);
        self.numero
    }

    /// Du texte fait d'evenements entiers, a couper par le recepteur.
    pub fn texte(
        &mut self,
        out: &mut Vec<u8>,
        m: &EventMeta,
        champs: &[(String, String)],
        ms: i64,
        texte: &str,
    ) -> u64 {
        use drapeau::{FIN, FLUX, INSTANT};
        self.trame(out, m, champs, ms, texte.as_bytes(), FLUX | INSTANT);
        self.trame(out, m, &[], 0, b"", FIN)
    }

    /// Une fin sans texte. Splunk n'accuse un texte qu'a la trame d'apres.
    pub fn fin(&mut self, out: &mut Vec<u8>, m: &EventMeta) -> u64 {
        self.trame(out, m, &[], 0, b"", drapeau::FIN)
    }

    /// Un evenement deja coupe et date.
    pub fn evenement(
        &mut self,
        out: &mut Vec<u8>,
        m: &EventMeta,
        champs: &[(String, String)],
        ms: i64,
        texte: &str,
    ) -> u64 {
        use drapeau::{ENTIER, FIN, FLUX, INSTANT};
        let d = FLUX | INSTANT | ENTIER | FIN;
        self.trame(out, m, champs, ms, texte.as_bytes(), d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOI: Identite = Identite {
        nom: "web01",
        guid: "G-1",
        version: "1.2",
        os: "linux",
        jeton: "",
        accuses: true,
        chiffre: false,
    };

    fn meta(source: &str) -> EventMeta {
        EventMeta {
            index: String::new(),
            host: "web01".into(),
            source: source.into(),
            sourcetype: "essai".into(),
        }
    }

    /// Lit tout, par morceaux de `pas` octets.
    fn lire(octets: &[u8], pas: usize) -> Result<Vec<Trame>> {
        let mut l = Lecteur::d_un_emetteur();
        let mut out = Vec::new();
        for m in octets.chunks(pas) {
            l.ajouter(m)?;
            while let Some(t) = l.suivante()? {
                out.push(t);
            }
        }
        Ok(out)
    }

    fn ouverture() -> Vec<u8> {
        se_presenter(&MOI)[..OUVERTURE].to_vec()
    }

    fn evenements(l: Vec<Trame>) -> Vec<Evenement> {
        l.into_iter()
            .filter_map(|t| match t {
                Trame::Evenement(e) => Some(*e),
                _ => None,
            })
            .collect()
    }

    fn deflater(octets: &[u8]) -> Vec<u8> {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut z, octets).unwrap();
        z.finish().unwrap()
    }

    fn conversation() -> Vec<u8> {
        let mut out = se_presenter(&MOI);
        let mut e = Ecrivain::default();
        let paris = Fuseau::Nomme(chrono_tz::Europe::Paris);
        out.extend(e.annoncer(&MOI, 1_798_000_000_000, paris));
        assert_eq!(e.texte(&mut out, &meta("/a"), &[], 5_000, "un\ndeux\n"), 3);
        let m = EventMeta {
            index: "web".into(),
            ..meta("/b")
        };
        let champs = [("k".to_string(), "é v".to_string())];
        assert_eq!(e.evenement(&mut out, &m, &champs, 7_045, "entier"), 4);
        out
    }

    #[test]
    fn ce_qui_est_ecrit_se_relit_quel_que_soit_le_decoupage() {
        let octets = conversation();
        let l = lire(&octets, octets.len()).unwrap();
        for pas in [1, 7, 401] {
            assert_eq!(lire(&octets, pas).unwrap(), l);
        }
        assert_eq!(l[0], Trame::Capacites("ack=1;compression=0".into()));
        let Trame::Annonce { infos, nouveau, .. } = &l[1] else {
            panic!("{:?}", l[1]);
        };
        assert!(*nouveau);
        assert_eq!((&*infos["hostname"], &*infos["guid"]), ("web01", "G-1"));
        // Un autre nom convient s'il a les memes dates.
        let Trame::Fuseau(Some(f)) = &l[2] else {
            panic!("{:?}", l[2]);
        };
        let ete = DateTime::from_timestamp(1_784_016_000, 0).unwrap();
        assert_eq!(f.date(ete).offset().local_minus_utc(), 7200);
        let e = evenements(l);
        assert_eq!((e[0].numero, e[0].ms, e[0].entier), (2, Some(5_000), false));
        assert_eq!((&*e[0].brut, &e[0].meta), (&b"un\ndeux\n"[..], &meta("/a")));
        assert!(e[1].fin && e[1].brut.is_empty() && e[1].canal == e[0].canal);
        assert_eq!((e[2].numero, e[2].ms, e[2].entier), (4, Some(7_045), true));
        assert_eq!(e[2].meta.index, "web");
        assert_eq!(e[2].champs, [("k".to_string(), "é v".to_string())]);
    }

    #[test]
    fn un_flux_compresse_se_lit_comme_l_autre() {
        let octets = conversation();
        let clair = lire(&octets, 64).unwrap();
        let mut c = octets[..OUVERTURE].to_vec();
        c.push(0xf9);
        c.extend(deflater(&octets[OUVERTURE..]));
        for pas in [1, 50, c.len()] {
            assert_eq!(lire(&c, pas).unwrap(), clair);
        }
        // L'ancienne forme compresse chaque message, longueurs a l'envers.
        let mut m = Vec::new();
        for t in ["__s2s_capabilities", "ack=0"] {
            m.extend((t.len() as u32 + 1).to_le_bytes());
            m.extend(t.as_bytes());
            m.push(0);
        }
        let z = deflater(&[&1u32.to_le_bytes()[..], &m].concat());
        let mut c = ouverture();
        c.extend((z.len() as u32 + 4).to_be_bytes());
        c.extend((z.len() as u32).to_be_bytes());
        c.extend(z);
        assert_eq!(lire(&c, 9).unwrap(), [Trame::Capacites("ack=0".into())]);
    }

    #[test]
    fn un_evenement_structure_garde_ses_champs() {
        let mut o = ouverture();
        o.extend(b"\xfe\x05\x0bsource::/x\x08host::h\x0esourcetype::s\x025\x02\x01a\x02bb");
        // Instant, entier, fini ; huit champs.
        o.extend(b"\xfc\x05\xfd\x04\x09\x64\x08");
        o.extend(b"\x0d\x00\x01\x02"); // colonne a : extrait
        o.extend(b"\x11\x01\x03\x04"); // colonne bb : guillemets doubles
        o.extend(b"\x07\x01j\x02ok");
        o.extend(b"\x0b\x01v\x3e"); // valeur connue : true
        o.extend(b"\x03\x01n\x2a"); // entier
        o.extend(b"\x42\x00\x16"); // _subsecond : .05
        o.extend(b"\x42\x01\x0b"); // date_second
        o.extend(b"\x04\x0f_MetaData:Index\x01w");
        o.extend(b"\x07-12x\"\"y");
        let e = evenements(lire(&o, 3).unwrap()).remove(0);
        assert_eq!((e.numero, e.ms, e.entier), (9, Some(100_050), true));
        assert_eq!(e.meta.index, "w");
        let vus: Vec<_> = e.champs.iter().map(|(k, v)| (&**k, &**v)).collect();
        let attendu = [
            ("a", "12"),
            ("bb", "x\"y"),
            ("j", "ok"),
            ("v", "true"),
            ("n", "42"),
        ];
        assert_eq!(vus, attendu);
    }

    #[test]
    fn l_ancien_format_se_lit() {
        let m = |l: &[(&str, &str)]| {
            let mut o = ouverture();
            o.extend(ecrire_message(l));
            lire(&o, 11).unwrap().remove(0)
        };
        let Trame::Evenement(e) = m(&[
            ("_raw", "texte"),
            ("_time", "100"),
            (
                "_meta",
                "_subsecond::.050 date_hour::3 k::\"a \\\"b\" seul \"n m\"::d l::c",
            ),
            ("_linebreaker", "_linebreaker"),
            ("_done", "_done"),
            ("_MetaData:Index", "web"),
            ("MetaData:Source", "source::/x"),
            ("MetaData:Host", "host::h"),
            ("MetaData:Sourcetype", "sourcetype::s"),
            ("__s2s_eventId", "12"),
        ]) else {
            panic!()
        };
        assert_eq!((e.numero, e.ms), (12, Some(100_050)));
        assert!(e.entier && e.fin && e.brut == b"texte");
        assert_eq!((&*e.meta.index, &*e.meta.source), ("web", "/x"));
        let champs =
            [("k", "a \"b"), ("n m", "d"), ("l", "c")].map(|(k, v)| (k.to_string(), v.to_string()));
        assert_eq!(e.champs, champs);
        assert_eq!(m(&[("__s2s_eventId", "2-44")]), Trame::Accuse(2, 44));
        assert_eq!(
            m(&[("__s2s_control_msg", "v4=true")]),
            Trame::Reponse("v4=true".into())
        );
    }

    #[test]
    fn la_fraction_de_seconde_suit_splunk() {
        // Releve : code de `_subsecond`, millisecondes.
        for (code, ms) in [(0, 0), (0b1011, 500), (0b10110, 50), (247, 123), (76, 9)] {
            assert_eq!(millisecondes(code), ms, "{code}");
        }
    }

    #[test]
    fn les_accuses_se_groupent_par_plages() {
        let mut n = vec![4, 2, 3, 9, 3];
        assert_eq!(accuser(&mut n.clone(), true), b"\xfa\x02\x04\xfb\x09");
        let vieux = accuser(&mut n, false);
        assert!(n.is_empty());
        let mut l = Lecteur::d_un_recepteur();
        l.ajouter(&vieux).unwrap();
        assert_eq!(l.suivante().unwrap(), Some(Trame::Accuse(2, 4)));
        assert_eq!(l.suivante().unwrap(), Some(Trame::Accuse(9, 9)));
    }

    #[test]
    fn un_fuseau_fait_l_aller_retour() {
        use chrono_tz::{America, Asia, Australia, UTC};
        for tz in [UTC, Asia::Kolkata, America::New_York, Australia::Sydney] {
            let lu = fuseau(&table_du_fuseau(Fuseau::Nomme(tz))).unwrap();
            for t in (0..12).map(|m| 1_790_000_000 + m * 2_592_000) {
                let t = DateTime::from_timestamp(t, 0).unwrap();
                let la = tz.offset_from_utc_datetime(&t.naive_utc()).fix();
                assert_eq!(lu.date(t).offset().fix(), la, "{tz} {t}");
            }
        }
        assert_eq!(
            fuseau(&table_du_fuseau(Fuseau::Fixe(-210))),
            Some(Fuseau::Fixe(-210))
        );
        assert_eq!(fuseau("autre chose"), None);
    }

    #[test]
    fn ce_qui_n_est_pas_du_s2s_est_refuse() {
        let suivi = |o: &[u8]| [&ouverture(), o].concat();
        for (octets, dit) in [
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), "sendCookedData"),
            (suivi(b"\x20"), "inconnue"),
            (suivi(b"\xfc\x01\x01"), "jamais declare"),
            (suivi(b"\xff\xff\xff\xff\xff\x0f"), "octets"),
            (suivi(b"\x00\0\0\x04\0\0\0\x09"), "tronque"),
            (suivi(b"\xf9pas du zlib"), "illisible"),
            (
                suivi(b"\xfe\x01\x01\x01\x01\x01\0\xfc\x01\x01\x01\x0f\x01a\x05\x09\x01x"),
                "extrait hors du texte",
            ),
        ] {
            let e = lire(&octets, 1).expect_err(dit).to_string();
            assert!(e.contains(dit), "{e}");
        }
    }
}

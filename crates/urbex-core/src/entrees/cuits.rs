//! Reception of Splunk forwarders, on the `[splunktcp:]` ports.
//!
//! A light forwarder sends the text of its files in pieces: they are put end to
//! end, then cut into events like a file read here. Events already cut by the
//! sender are no longer analysed. With `useACK`, a number is only acknowledged
//! once its content is on disk.

use super::{Arret, Sortie, LIGNE_MAX};
use crate::event::FieldValue;
use crate::ingest::{Analyse, EventMeta, RawLine, Regles};
use crate::s2s::{accuser, ecrire_message, Evenement, Lecteur, Trame, CAPACITES};
use crate::time::{locale, now_millis, Fuseau};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Error, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// A silent sender is abandoned (`s2sHeartbeatTimeout`).
const MUET: Duration = Duration::from_secs(600);
/// A piece without end of line or announced end leaves after this delay.
const INACHEVE: Duration = Duration::from_secs(60);
/// Rhythm of `group=tcpin_connections`.
const PERIODE: Duration = Duration::from_secs(30);
/// Wait at most between a write and its acknowledgement.
const ACCUSE: Duration = Duration::from_millis(500);
/// Texts in progress at once; the old format announces no limit.
const SUITES: usize = 4096;

/// What a port knows of itself, and of the sender that connects to it.
pub(super) struct Port<'a> {
    pub numero: u16,
    pub chiffre: bool,
    /// Name of this server, host of the measurements.
    pub serveur: &'a str,
    /// `[splunktcptoken://]`; empty: none is asked.
    pub jetons: &'a [String],
    pub de: SocketAddr,
}

/// Text received from a channel, not yet delivered.
struct Suite {
    meta: EventMeta,
    champs: BTreeMap<String, FieldValue>,
    regles: Regles,
    modifie: Option<i64>,
    octets: Vec<u8>,
    /// Bytes received and delivered since the start.
    recus: u64,
    livres: u64,
    /// Numbers to acknowledge once all bytes up to a rank are delivered.
    numeros: VecDeque<(u64, u64)>,
    depuis: Instant,
}

impl Suite {
    /// Takes what is complete, or everything if `fin`.
    fn prendre(&mut self, fin: bool, fuseau: Option<Fuseau>) -> Option<RawLine> {
        let tout = self.octets.len();
        let (texte, n) = match self.regles.coupe(&self.octets, true) {
            _ if fin || tout >= LIGNE_MAX => (tout, tout),
            c => c?,
        };
        let lot: Vec<u8> = self.octets.drain(..n).collect();
        self.livres += n as u64;
        self.depuis = Instant::now();
        let texte = self.regles.decoder(&lot[..texte], false);
        (!texte.trim().is_empty()).then(|| RawLine {
            fields: self.champs.clone(),
            modifie: Some(self.modifie.unwrap_or_else(now_millis)),
            fuseau,
            ..RawLine::new(texte, self.meta.clone())
        })
    }

    fn acquis(&mut self, dans: &mut Vec<u64>) {
        while let Some((n, _)) = self.numeros.front().filter(|(_, r)| *r <= self.livres) {
            dans.push(*n);
            self.numeros.pop_front();
        }
    }
}

struct Connexion<'a> {
    port: &'a Port<'a>,
    analyse: &'a Analyse,
    /// The sender expects acknowledgements.
    accuses: bool,
    nouveau: bool,
    admis: bool,
    infos: BTreeMap<String, String>,
    fuseau: Option<Fuseau>,
    suites: HashMap<String, Suite>,
    lot: Vec<RawLine>,
    /// Numbers whose content is delivered or in the batch.
    acquis: Vec<u64>,
    evenements: u64,
}

fn refus(t: impl Into<String>) -> Error {
    Error::other(t.into())
}

/// Fields of an event; a repeated name takes several values.
fn en_champs(l: Vec<(String, String)>) -> BTreeMap<String, FieldValue> {
    let mut out: BTreeMap<String, FieldValue> = BTreeMap::new();
    for (k, v) in l {
        let v = FieldValue::Str(v);
        match out.get_mut(&k) {
            None => drop(out.insert(k, v)),
            Some(FieldValue::Multi(l)) => l.push(v),
            Some(un) => *un = FieldValue::Multi(vec![un.clone(), v]),
        }
    }
    out
}

impl Connexion<'_> {
    /// Returns what must be answered.
    fn recevoir(&mut self, t: Trame) -> std::io::Result<Vec<u8>> {
        match t {
            Trame::Capacites(c) => {
                self.accuses = c.split(';').any(|c| c == "ack=1");
                return Ok(ecrire_message(&[("__s2s_control_msg", CAPACITES)]));
            }
            Trame::Annonce {
                infos,
                jeton,
                nouveau,
            } => {
                // A forwarder that changes receiver also introduces itself at the end.
                if self.infos.is_empty() {
                    let mut permis = self.port.jetons.iter();
                    self.admis =
                        self.port.jetons.is_empty() || permis.any(|j| !j.is_empty() && *j == jeton);
                    self.nouveau = nouveau;
                    self.infos = infos;
                }
                if !self.admis {
                    return Err(refus("jeton de reception absent ou inconnu"));
                }
            }
            Trame::Fuseau(f) => self.fuseau = f,
            Trame::Evenement(e) => {
                if !self.admis {
                    return Err(refus("donnees avant la presentation du forwarder"));
                }
                self.evenement(*e);
            }
            Trame::Accuse(..) | Trame::Reponse(_) => {}
        }
        Ok(Vec::new())
    }

    fn evenement(&mut self, mut e: Evenement) {
        self.evenements += 1;
        if matches!(e.meta.sourcetype.as_str(), "" | "unknown") {
            if let Some(s) = self.analyse.sourcetype(&e.meta.source) {
                e.meta.sourcetype = s;
            }
        }
        if e.entier {
            if !e.brut.is_empty() {
                self.lot.push(RawLine {
                    entier: true,
                    cuit: true,
                    time: e.ms,
                    fields: en_champs(e.champs),
                    ..RawLine::new(String::from_utf8_lossy(&e.brut), e.meta)
                });
            }
            self.acquis.extend(Some(e.numero).filter(|n| *n > 0));
            return;
        }
        let champs = en_champs(e.champs);
        // The same channel changes fields or index: what precedes leaves.
        let autre = |s: &Suite| s.meta != e.meta || s.champs != champs;
        if !e.brut.is_empty() && self.suites.get(&e.canal).is_some_and(autre) {
            self.finir(&e.canal);
        }
        if e.brut.is_empty() && !self.suites.contains_key(&e.canal) {
            self.acquis.extend(Some(e.numero).filter(|n| *n > 0));
            return;
        }
        if self.suites.len() >= SUITES && !self.suites.contains_key(&e.canal) {
            for k in self.suites.keys().cloned().collect::<Vec<_>>() {
                self.finir(&k);
            }
        }
        let s = self.suites.entry(e.canal.clone()).or_insert_with(|| Suite {
            regles: self.analyse.pour(&e.meta),
            meta: e.meta,
            champs,
            modifie: e.ms,
            octets: Vec::new(),
            recus: 0,
            livres: 0,
            numeros: VecDeque::new(),
            depuis: Instant::now(),
        });
        s.modifie = e.ms.or(s.modifie);
        s.octets.extend_from_slice(&e.brut);
        s.recus += e.brut.len() as u64;
        if e.numero > 0 {
            s.numeros.push_back((e.numero, s.recus));
        }
        if e.fin {
            self.finir(&e.canal);
            return;
        }
        self.lot.extend(s.prendre(false, self.fuseau));
        s.acquis(&mut self.acquis);
    }

    /// Delivers everything a channel holds, then forgets it.
    fn finir(&mut self, canal: &str) {
        if let Some(mut s) = self.suites.remove(canal) {
            self.lot.extend(s.prendre(true, self.fuseau));
            s.acquis(&mut self.acquis);
        }
    }

    fn finir_les_inacheves(&mut self) {
        let vieux = |(k, s): (&String, &Suite)| {
            (!s.octets.is_empty() && s.depuis.elapsed() > INACHEVE).then(|| k.clone())
        };
        let vieux: Vec<String> = self.suites.iter().filter_map(vieux).collect();
        for k in vieux {
            self.finir(&k);
        }
    }

    /// The line Splunk writes for each connection of a forwarder.
    fn mesure(&self, octets: u64, duree: Duration) -> RawLine {
        let kb = octets as f64 / 1024.0;
        let s = duree.as_secs_f64().max(1.0);
        let ip = self.port.de.ip().to_canonical();
        let ms = now_millis();
        let mut t = format!(
            "{} INFO  Metrics - group=tcpin_connections, {ip}:{}:{p} connectionType={}, \
             sourcePort={}, sourceHost={ip}, sourceIp={ip}, destPort={p}, kb={kb:.3}, \
             _tcp_KBps={:.3}, _tcp_eps={:.3}",
            locale(ms).format("%m-%d-%Y %H:%M:%S%.3f %z"),
            self.port.de.port(),
            if self.port.chiffre {
                "cookedSSL"
            } else {
                "cooked"
            },
            self.port.de.port(),
            kb / s,
            self.evenements as f64 / s,
            p = self.port.numero,
        );
        for cle in ["build", "version", "os", "arch", "hostname", "guid"] {
            let v = self.infos.get(cle).map_or("unknown", String::as_str);
            t += &format!(", {cle}={}", v.replace([',', '"'], "_"));
        }
        let genre = match self.infos.get("build").map(String::as_str) {
            Some("urbex") => "urbex",
            _ => self.infos.get("fwdType").map_or("unknown", String::as_str),
        };
        t += &format!(
            ", fwdType={}, ssl={}, ack={}",
            genre.replace([',', '"'], "_"),
            self.port.chiffre,
            self.accuses
        );
        RawLine {
            entier: true,
            time: Some(ms),
            ..RawLine::new(
                t,
                EventMeta {
                    index: "_internal".into(),
                    host: self.port.serveur.into(),
                    source: "splunktcp".into(),
                    sourcetype: "splunkd".into(),
                },
            )
        }
    }
}

/// Delivers the batch, retrying; false if the stop is asked before.
fn livrer(sortie: &dyn Sortie, lot: &mut Vec<RawLine>, arret: &Arret) -> bool {
    let mut attente = Duration::from_secs(1);
    while !lot.is_empty() {
        match sortie.soumettre(lot) {
            Ok(()) => lot.clear(),
            Err(e) => {
                tracing::warn!("splunktcp : envoi en echec, nouvel essai : {e:#}");
                if !arret.dormir(attente) {
                    return false;
                }
                attente = (attente * 2).min(Duration::from_secs(30));
            }
        }
    }
    true
}

/// Writes everything, despite the short waits of the socket.
fn repondre(flux: &mut impl Write, mut octets: &[u8]) -> std::io::Result<()> {
    let debut = Instant::now();
    while !octets.is_empty() {
        match flux.write(octets) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => octets = &octets[n..],
            Err(e) if super::reseau::attente(&e) && debut.elapsed() < Duration::from_secs(30) => {}
            Err(e) => return Err(e),
        }
    }
    match flux.flush() {
        Err(e) if !super::reseau::attente(&e) => Err(e),
        _ => Ok(()),
    }
}

pub(super) fn servir<F: Read + Write>(
    flux: &mut F,
    port: &Port,
    analyse: &Analyse,
    sortie: &dyn Sortie,
    arret: &Arret,
) -> std::io::Result<()> {
    let mut c = Connexion {
        port,
        analyse,
        accuses: false,
        nouveau: false,
        admis: false,
        infos: BTreeMap::new(),
        fuseau: None,
        suites: HashMap::new(),
        lot: Vec::new(),
        acquis: Vec::new(),
        evenements: 0,
    };
    let mut lecteur = Lecteur::d_un_emetteur();
    let mut octets = vec![0u8; 65_536];
    let (mut dernier, mut mesure, mut accuse) = (Instant::now(), Instant::now(), Instant::now());
    let mut recus = 0u64;
    let fin = 'connexion: loop {
        let lu = flux.read(&mut octets);
        let n = match &lu {
            Ok(n) => *n,
            Err(e) if super::reseau::attente(e) => 0,
            Err(_) => break lu.map(|_| ()),
        };
        if matches!(lu, Ok(0)) {
            break Ok(());
        }
        if n > 0 {
            dernier = Instant::now();
            recus += n as u64;
            // A faulty frame closes the connection, without losing what precedes it.
            if let Err(e) = lecteur.ajouter(&octets[..n]) {
                break Err(Error::other(e));
            }
            loop {
                let suite = match lecteur.suivante() {
                    Ok(None) => break,
                    Ok(Some(t)) => c.recevoir(t).and_then(|r| repondre(flux, &r)),
                    Err(e) => Err(Error::other(e)),
                };
                if let Err(e) = suite {
                    break 'connexion Err(e);
                }
            }
        } else if dernier.elapsed() > MUET {
            break Err(refus("emetteur muet"));
        }
        c.finir_les_inacheves();
        if mesure.elapsed() >= PERIODE && c.admis {
            let m = c.mesure(recus, mesure.elapsed());
            c.lot.push(m);
            (mesure, recus, c.evenements) = (Instant::now(), 0, 0);
        }
        if !livrer(sortie, &mut c.lot, arret) || arret.demande() {
            break Ok(());
        }
        if !c.accuses {
            c.acquis.clear();
        }
        // Each acknowledgement waits for the disk: they group while things arrive.
        if !c.acquis.is_empty() && (n < octets.len() || accuse.elapsed() >= ACCUSE) {
            match sortie.enregistrer() {
                Ok(()) => repondre(flux, &accuser(&mut c.acquis, c.nouveau))?,
                Err(e) => tracing::warn!("splunktcp : accuse differe : {e:#}"),
            }
            accuse = Instant::now();
        }
    };
    // An unfinished text will be sent again by a sender waiting for its
    // acknowledgement.
    if !c.accuses {
        for k in c.suites.keys().cloned().collect::<Vec<_>>() {
            c.finir(&k);
        }
    }
    if recus > 0 && c.admis {
        let m = c.mesure(recus, mesure.elapsed());
        c.lot.push(m);
    }
    livrer(sortie, &mut c.lot, arret);
    fin
}

#[cfg(test)]
mod tests {
    use super::super::Donnees;
    use super::*;
    use crate::config::ConfFile;
    use crate::s2s::{se_presenter, Ecrivain, Identite};
    use std::sync::Mutex;

    /// A sender that has sent everything, then stays silent or hangs up.
    struct Fil {
        aller: VecDeque<Vec<u8>>,
        retour: Vec<u8>,
    }

    impl Read for Fil {
        fn read(&mut self, dans: &mut [u8]) -> std::io::Result<usize> {
            let Some(m) = self.aller.pop_front() else {
                return Ok(0);
            };
            if m.is_empty() {
                return Err(ErrorKind::WouldBlock.into());
            }
            dans[..m.len()].copy_from_slice(&m);
            Ok(m.len())
        }
    }

    impl Write for Fil {
        fn write(&mut self, o: &[u8]) -> std::io::Result<usize> {
            self.retour.extend_from_slice(o);
            Ok(o.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct Recus {
        lignes: Mutex<Vec<RawLine>>,
        disque_plein: bool,
    }

    impl Sortie for Recus {
        fn envoyer(&self, _: &Donnees) -> anyhow::Result<()> {
            unreachable!()
        }

        fn soumettre(&self, l: &mut Vec<RawLine>) -> anyhow::Result<()> {
            self.lignes.lock().unwrap().append(l);
            Ok(())
        }

        fn enregistrer(&self) -> anyhow::Result<()> {
            anyhow::ensure!(!self.disque_plein, "plein");
            Ok(())
        }
    }

    fn identite(jeton: &str) -> Identite<'_> {
        Identite {
            nom: "web01",
            guid: "G-1",
            version: "1.2",
            os: "linux",
            jeton,
            accuses: true,
            chiffre: false,
        }
    }

    fn meta() -> EventMeta {
        EventMeta {
            index: "web".into(),
            host: "web01".into(),
            source: "/a.log".into(),
            sourcetype: "essai".into(),
        }
    }

    /// Returns the lines received outside measurements, the acknowledgements and the
    /// outcome.
    fn jouer(
        morceaux: Vec<Vec<u8>>,
        jetons: &[String],
        s: &Recus,
    ) -> (Vec<RawLine>, Vec<(u64, u64)>, std::io::Result<()>) {
        let mut fil = Fil {
            aller: morceaux.into(),
            retour: Vec::new(),
        };
        let port = Port {
            numero: 9997,
            chiffre: false,
            serveur: "idx",
            jetons,
            de: "127.0.0.1:5000".parse().unwrap(),
        };
        let analyse = Analyse::new(ConfFile::default(), ConfFile::default());
        let fin = servir(&mut fil, &port, &analyse, s, &Arret::default());
        let mut l = Lecteur::d_un_recepteur();
        l.ajouter(&fil.retour).unwrap();
        let mut accuses = Vec::new();
        while let Some(t) = l.suivante().unwrap() {
            if let Trame::Accuse(a, b) = t {
                accuses.push((a, b));
            }
        }
        let lignes = std::mem::take(&mut *s.lignes.lock().unwrap());
        (lignes, accuses, fin)
    }

    fn presente(jeton: &str) -> (Vec<u8>, Ecrivain) {
        let mut e = Ecrivain::default();
        let mut o = se_presenter(&identite(jeton));
        o.extend(e.annoncer(&identite(jeton), 0, Fuseau::Fixe(60)));
        (o, e)
    }

    #[test]
    fn un_texte_en_morceaux_est_recolle_puis_accuse() {
        let (mut o, mut e) = presente("");
        e.texte(&mut o, &meta(), &[], 9_000, "un\ndeux\n");
        let champs = [("k".to_string(), "v".to_string())];
        e.evenement(&mut o, &meta(), &champs, 7_045, "entier");
        let morceaux: Vec<Vec<u8>> = o.chunks(100).map(<[u8]>::to_vec).collect();
        let (l, a, fin) = jouer(morceaux, &[], &Recus::default());
        fin.unwrap();
        assert_eq!(l.len(), 3, "{l:?}");
        assert_eq!(l[0].text.trim_end(), "un\ndeux");
        assert_eq!((&l[0].meta, l[0].fuseau), (&meta(), Some(Fuseau::Fixe(60))));
        assert!(!l[0].cuit && l[1].cuit && l[1].entier);
        assert_eq!((&*l[1].text, l[1].time), ("entier", Some(7_045)));
        assert_eq!(l[1].fields["k"], FieldValue::Str("v".into()));
        // The last line is the measurement of the connection.
        assert_eq!(l[2].meta.index, "_internal");
        assert!(l[2].text.contains("group=tcpin_connections"));
        assert!(l[2]
            .text
            .contains("hostname=web01, guid=G-1, fwdType=urbex"));
        let (de, a_) = (a[0].0, a.last().unwrap().1);
        assert_eq!((de, a_), (2, 4), "{a:?}");
    }

    #[test]
    fn un_evenement_de_plusieurs_lignes_attend_sa_fin() {
        let (mut o, mut e) = presente("");
        let t = "2026-12-30 08:00:01 a\n  b\n  c";
        e.texte(&mut o, &meta(), &[], 9_000, t);
        let (l, ..) = jouer(vec![o], &[], &Recus::default());
        assert_eq!((l.len(), &*l[0].text), (2, t));
    }

    #[test]
    fn rien_n_est_accuse_sans_etre_sur_le_disque() {
        let (mut o, mut e) = presente("");
        e.texte(&mut o, &meta(), &[], 9_000, "un\n");
        let plein = Recus {
            disque_plein: true,
            ..Default::default()
        };
        let (l, a, _) = jouer(vec![o, Vec::new()], &[], &plein);
        assert_eq!((l.len(), a.len()), (2, 0));
    }

    #[test]
    fn un_jeton_exige_ferme_la_porte_aux_autres() {
        let permis = ["bon".to_string()];
        for (jeton, n) in [("bon", 2), ("mauvais", 0), ("", 0)] {
            let (mut o, mut e) = presente(jeton);
            e.evenement(&mut o, &meta(), &[], 1, "x");
            let (l, _, fin) = jouer(vec![o], &permis, &Recus::default());
            assert_eq!((l.len(), fin.is_ok()), (n, n > 0), "{jeton}");
        }
    }

    #[test]
    fn une_trame_fautive_garde_ce_qui_la_precede() {
        let (mut o, mut e) = presente("");
        e.evenement(&mut o, &meta(), &[], 1, "avant");
        o.push(0x20);
        let (l, _, fin) = jouer(vec![o], &[], &Recus::default());
        assert_eq!(l[0].text, "avant");
        assert!(fin.is_err());
    }
}

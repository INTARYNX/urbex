//! Inputs of `inputs.conf`: files, TCP ports (clear or encrypted) and UDP,
//! scripts, Windows logs; and those of `db_inputs.conf`, read from databases.
//!
//! The server and the forwarder read the same ones: only their `Sortie` differs,
//! the local pipeline for one, the indexers for the other.

mod bases;
mod cuits;
mod ecarts;
pub mod evenements;
pub mod fichiers;
mod file_disque;
pub mod releveurs;
pub mod reseau;
pub mod scripts;
pub mod vives;

use crate::bases::{Bases, Partagees};
use crate::config::{booleen, duree, parse_conf, ConfFile, ConfTree};
use crate::ingest::{Analyse, EventMeta, RawLine, Regles};
use anyhow::{anyhow, bail, Context, Result};
use bases::Releve;
use evenements::Journal;
use fichiers::{Guetteur, Moniteur};
use reseau::{Genre, Reseau};
use scripts::Script;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Text read by an input, in UTF-8 and in whole events.
#[derive(Debug, Clone, Default)]
pub struct Donnees {
    pub meta: EventMeta,
    pub texte: String,
    /// Modification date of the file, in milliseconds.
    pub modifie: Option<i64>,
    /// In place of `texte`: events already cut, and their instant in milliseconds.
    pub evenements: Vec<(i64, String)>,
}

/// The rest of the way: local pipeline or indexers.
pub trait Sortie: Send + Sync + 'static {
    /// Delivers data, or fails without having taken it.
    fn envoyer(&self, d: &Donnees) -> Result<()>;
    /// Delivers what a forwarder sends, with its fields and settings. By default, the
    /// indexed fields are lost.
    fn soumettre(&self, lignes: &mut Vec<RawLine>) -> Result<()> {
        while let Some(l) = lignes.first() {
            let mut d = Donnees {
                meta: l.meta.clone(),
                modifie: l.modifie,
                ..Default::default()
            };
            match l.time {
                Some(t) if l.entier => d.evenements.push((t, l.text.clone())),
                _ => d.texte.clone_from(&l.text),
            }
            self.envoyer(&d)?;
            lignes.remove(0);
        }
        Ok(())
    }
    /// Waits for the data already delivered to survive a brutal stop, before noting
    /// their position or deleting their file.
    fn enregistrer(&self) -> Result<()> {
        Ok(())
    }
    /// Mark of what is already delivered, to present to `acquis`.
    fn jalon(&self) -> Vec<u64> {
        Vec::new()
    }
    /// True if everything before this mark would survive a brutal stop. An output
    /// whose acknowledgement is late answers no, without making anyone wait.
    fn acquis(&self, _jalon: &[u64]) -> Result<bool> {
        self.enregistrer().map(|()| true)
    }
    /// Bytes of a send.
    fn taille_lot(&self) -> usize {
        65_536
    }
    /// Longest wait of an incomplete batch.
    fn attente(&self) -> Duration {
        Duration::from_secs(1)
    }
}

/// Stop request, seen by all inputs.
#[derive(Clone, Default)]
pub struct Arret(Arc<AtomicBool>);

impl Arret {
    pub fn demander(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn demande(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Sleeps, unless a stop is asked. Returns false in that case.
    pub fn dormir(&self, d: Duration) -> bool {
        let fin = std::time::Instant::now() + d;
        while !self.demande() {
            let reste = fin.saturating_duration_since(std::time::Instant::now());
            if reste.is_zero() {
                return true;
            }
            std::thread::sleep(reste.min(Duration::from_millis(100)));
        }
        false
    }
}

/// Delivers data, retrying: returns false if the stop is asked before. The caller
/// waits, hence stops reading: nothing piles up.
fn livrer(sortie: &dyn Sortie, d: &Donnees, arret: &Arret) -> bool {
    if d.texte.trim().is_empty() && d.evenements.is_empty() {
        return true;
    }
    let mut attente = Duration::from_secs(1);
    loop {
        match sortie.envoyer(d) {
            Ok(()) => return true,
            Err(e) => tracing::warn!("{} : envoi en echec, nouvel essai : {e:#}", d.meta.source),
        }
        if !arret.dormir(attente) {
            return false;
        }
        attente = (attente * 2).min(Duration::from_secs(30));
    }
}

/// Settings common to all inputs.
#[derive(Debug, Clone, Default)]
pub struct Commun {
    pub index: Option<String>,
    pub sourcetype: Option<String>,
    pub source: Option<String>,
    pub host: String,
    /// `persistentQueueSize`
    file: Option<file_disque::Reglage>,
}

impl Commun {
    pub fn meta(&self, source: &str, sourcetype: &str) -> EventMeta {
        EventMeta {
            index: self.index.clone().unwrap_or_default(),
            host: self.host.clone(),
            source: self.source.clone().unwrap_or_else(|| source.to_string()),
            sourcetype: self
                .sourcetype
                .clone()
                .unwrap_or_else(|| sourcetype.to_string()),
        }
    }
}

/// A file name allowed everywhere: `/` becomes `%2F`.
fn nom_de_fichier(nom: &str) -> String {
    let nom = nom.chars().map(|c| match c {
        '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '%' => format!("%{:02X}", c as u32),
        c => c.to_string(),
    });
    nom.collect()
}

/// Sourcetype drawn from a file name, when nothing declares it.
fn sourcetype_du_nom(fichier: &Path) -> String {
    let nom = fichier.file_stem().unwrap_or_default().to_string_lossy();
    nom.trim_end_matches(|c: char| !c.is_alphabetic())
        .to_string()
}

/// A stanza of `inputs.conf` or `db_inputs.conf`, empty values left out.
struct Stanza<'a> {
    fichier: &'a str,
    conf: &'a ConfFile,
    nom: &'a str,
}

impl Stanza<'_> {
    fn v(&self, cle: &str) -> Option<&str> {
        self.conf
            .valeur(self.nom, cle)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    fn vrai(&self, cle: &str, defaut: bool) -> bool {
        self.v(cle).map_or(defaut, booleen)
    }

    fn lire<T>(&self, cle: &str, f: impl Fn(&str) -> Option<T>) -> Result<Option<T>> {
        self.v(cle)
            .map(|v| f(v).ok_or_else(|| anyhow!("{} [{}] : {cle} = {v}", self.fichier, self.nom)))
            .transpose()
    }

    fn regex(&self, cle: &str) -> Result<Option<fancy_regex::Regex>> {
        self.v(cle)
            .map(fancy_regex::Regex::new)
            .transpose()
            .with_context(|| format!("{} [{}] : {cle}", self.fichier, self.nom))
    }

    fn commun(&self, serveur: &str) -> Commun {
        let texte = |cle: &str| self.v(cle).map(str::to_string);
        Commun {
            index: texte("index").filter(|i| i != "default"),
            sourcetype: texte("sourcetype"),
            source: texte("source"),
            host: texte("host")
                .filter(|h| h != "$decideOnStartup")
                .unwrap_or_else(|| serveur.to_string()),
            file: None,
        }
    }

    /// `persistentQueueSize`: the queue of this input, `kind/pq__name`.
    fn file(&self, genre: &str, nom: &str) -> Result<Option<file_disque::Reglage>> {
        let octets = self.lire("persistentQueueSize", taille)?.unwrap_or(0);
        if octets == 0 {
            return Ok(None);
        }
        let memoire = self.lire("queueSize", taille)?.unwrap_or(500 * 1024);
        if octets <= memoire {
            bail!(
                "inputs.conf [{}] : persistentQueueSize doit depasser queueSize",
                self.nom
            );
        }
        Ok(Some(file_disque::Reglage {
            taille: octets as u64,
            dossier: Path::new("persistentqueue")
                .join(genre)
                .join(format!("pq__{}", nom_de_fichier(nom))),
        }))
    }

    /// Reports the keys the input does not apply.
    fn verifier(&self, connues: &[&str]) {
        let communes = ["disabled", "index", "sourcetype", "source", "host"];
        // Only those of the stanza: [default] applies to all inputs.
        for cle in self.conf.stanzas[self.nom].keys() {
            if !communes.contains(&cle.as_str()) && !connues.contains(&cle.as_str()) {
                tracing::warn!(
                    "{} [{}] : {cle} n'est pas pris en charge",
                    self.fichier,
                    self.nom
                );
            }
        }
    }
}

/// Everything `inputs.conf` asks to read, apart from the HTTP collection.
#[derive(Debug, Clone, Default)]
pub struct Entrees {
    pub moniteurs: Vec<Moniteur>,
    pub reseaux: Vec<Reseau>,
    pub scripts: Vec<Script>,
    pub journaux: Vec<Journal>,
    pub releves: Vec<Releve>,
    /// Where to note the files each monitor designates.
    comptes: fichiers::Comptes,
}

/// Tokens asked from forwarders, and the key that gives them to the ports.
const JETON: &str = "splunktcptoken://";
const JETONS: &str = "_tokens";
/// Ports where Splunk forwarders talk, clear then encrypted.
const CUITS: [&str; 4] = [
    "splunktcp://",
    "splunktcp:",
    "splunktcp-ssl://",
    "splunktcp-ssl:",
];

/// `inputs.conf` completed: [WinEventLog] applies to all logs, [SSL] to encrypted
/// ports, [splunktcp] to those of forwarders.
fn conf_effective(arbre: &ConfTree) -> ConfFile {
    let mut conf = arbre.merged("inputs.conf");
    let jetons: Vec<String> = conf
        .noms()
        .filter(|n| n.starts_with(JETON) && !conf.valeur(n, "disabled").is_some_and(booleen))
        // A token without value closes the ports rather than opening them to all.
        .map(|n| {
            conf.valeur(n, "token")
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .collect();
    let exige = !jetons.is_empty();
    let jetons = format!("={}", jetons.join(","));
    for (nom, cles) in &mut conf.stanzas {
        if exige && CUITS.iter().any(|p| nom.starts_with(p)) {
            cles.insert(JETONS.into(), jetons.clone());
        }
    }
    for (globale, prefixe) in [
        ("WinEventLog", "WinEventLog://"),
        ("SSL", "tcp-ssl:"),
        ("splunktcp", "splunktcp:"),
        ("splunktcp", "splunktcp-ssl:"),
        ("SSL", "splunktcp-ssl:"),
    ] {
        let global = conf.stanzas.get(globale).cloned().unwrap_or_default();
        for (nom, cles) in &mut conf.stanzas {
            if nom.starts_with(prefixe) {
                for (k, v) in &global {
                    cles.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }
    conf
}

impl Entrees {
    /// Reads the active inputs. An invalid input is set aside with a message: it does
    /// not prevent the others.
    pub fn lire(arbre: &ConfTree, etc: &Path, serveur: &str) -> Entrees {
        Entrees::lire_si(arbre, etc, serveur, |_| true)
    }

    /// The active inputs whose name matches.
    fn lire_si(
        arbre: &ConfTree,
        etc: &Path,
        serveur: &str,
        garde: impl Fn(&str) -> bool,
    ) -> Entrees {
        let conf = conf_effective(arbre);
        let mut e = Entrees::default();
        let liaison = adresse_d_ecoute(etc);
        for nom in conf.noms().filter(|n| garde(n)) {
            let s = Stanza {
                fichier: "inputs.conf",
                conf: &conf,
                nom,
            };
            if s.vrai("disabled", false) {
                continue;
            }
            if let Err(x) = e.ajouter(&s, arbre, etc, serveur, &liaison) {
                tracing::error!("entree ecartee : {x:#}");
            }
        }
        // The most precise stanza of a file wins.
        e.moniteurs
            .sort_by_key(|m| std::cmp::Reverse(m.base().len()));
        e
    }

    /// Adds the active inputs of `db_inputs.conf`.
    pub fn ajouter_bases(&mut self, arbre: &ConfTree, serveur: &str, bases: &Bases) {
        let conf = arbre.merged("db_inputs.conf");
        let bases: Partagees = Arc::new(RwLock::new(bases.clone()));
        for nom in conf.noms() {
            let s = Stanza {
                fichier: "db_inputs.conf",
                conf: &conf,
                nom,
            };
            if s.vrai("disabled", false) {
                continue;
            }
            match Releve::lire(&s, s.commun(serveur), &bases) {
                Ok(r) => self.releves.push(r),
                Err(e) => tracing::error!("entree ecartee : {e:#}"),
            }
        }
    }

    fn ajouter(
        &mut self,
        s: &Stanza,
        arbre: &ConfTree,
        etc: &Path,
        serveur: &str,
        liaison: &Result<Option<IpAddr>>,
    ) -> Result<()> {
        let nom = s.nom;
        let commun = s.commun(serveur);
        // An unreadable address does not open the ports on all interfaces.
        let liaison = || match liaison {
            Ok(a) => Ok(*a),
            Err(e) => Err(anyhow!("inputs.conf [{nom}] : {e:#}")),
        };
        let reste = |types: [&str; 2]| types.iter().find_map(|t| nom.strip_prefix(t));
        if let Some(chemin) = reste(["monitor://", "batch://"]) {
            self.moniteurs.push(Moniteur::lire(s, commun, chemin)?);
        } else if let Some(a) = reste(["tcp://", "tcp:"]) {
            let r = Reseau::lire(s, commun, a, Genre::Tcp, liaison()?)?;
            self.ajouter_tcp(r, nom)?;
        } else if let Some(a) = reste(["tcp-ssl://", "tcp-ssl:"]) {
            let mut r = Reseau::lire(s, commun, a, Genre::TcpSsl, liaison()?)?;
            r.tls = Some(reseau::chiffrement(s, &arbre.merged("server.conf"), etc)?);
            self.ajouter_tcp(r, nom)?;
        } else if let Some(a) = reste([CUITS[0], CUITS[1]]) {
            let r = Reseau::lire(s, commun, a, Genre::Cuit, liaison()?)?;
            self.ajouter_tcp(r, nom)?;
        } else if let Some(a) = reste([CUITS[2], CUITS[3]]) {
            let mut r = Reseau::lire(s, commun, a, Genre::CuitSsl, liaison()?)?;
            r.tls = Some(reseau::chiffrement(s, &arbre.merged("server.conf"), etc)?);
            self.ajouter_tcp(r, nom)?;
        } else if let Some(a) = reste(["udp://", "udp:"]) {
            let r = Reseau::lire(s, commun, a, Genre::Udp, liaison()?)?;
            if self
                .reseaux
                .iter()
                .any(|x| x.genre == Genre::Udp && x.port == r.port)
            {
                bail!("inputs.conf [{nom}] : une seule stanza par port UDP");
            }
            self.reseaux.push(r);
        } else if let Some(commande) = nom.strip_prefix("script://") {
            let app = arbre.application("inputs.conf", nom);
            let script = Script::lire(s, commun, commande, etc, app.as_deref())?;
            self.scripts.push(script);
        } else if let Some(canal) = nom.strip_prefix("WinEventLog://") {
            self.journaux.push(Journal::lire(s, commun, canal)?);
        } else if nom.contains("://") && !nom.starts_with("http://") && !nom.starts_with(JETON) {
            tracing::warn!("inputs.conf : [{nom}] n'est pas pris en charge, ignore");
        }
        Ok(())
    }

    /// A TCP port has only one protocol.
    fn ajouter_tcp(&mut self, r: Reseau, nom: &str) -> Result<()> {
        let autre = |x: &Reseau| x.genre != Genre::Udp && x.genre != r.genre && x.port == r.port;
        if self.reseaux.iter().any(autre) {
            bail!("inputs.conf [{nom}] : port deja pris par une entree d'une autre sorte");
        }
        self.reseaux.push(r);
        Ok(())
    }

    pub fn vide(&self) -> bool {
        self.moniteurs.is_empty()
            && self.reseaux.is_empty()
            && self.scripts.is_empty()
            && self.journaux.is_empty()
            && self.releves.is_empty()
    }

    /// Starts all the inputs. A port already taken is reported without stopping the
    /// other inputs.
    pub fn demarrer(
        self,
        sortie: Arc<dyn Sortie>,
        analyse: Analyse,
        data: &Path,
        arret: &Arret,
    ) -> Result<Vec<std::thread::JoinHandle<()>>> {
        let mut fils = Vec::new();
        if !self.moniteurs.is_empty() {
            let guetteur = Guetteur::ouvrir(data)?;
            let mut s = fichiers::Surveillance::new(self.moniteurs, guetteur, analyse.clone());
            s.comptes = self.comptes;
            let (sortie, arret) = (sortie.clone(), arret.clone());
            fils.push(std::thread::spawn(move || s.suivre(&*sortie, &arret)));
        }
        match reseau::demarrer(self.reseaux, &sortie, &analyse, data, arret) {
            Ok(f) => fils.extend(f),
            Err(e) => tracing::error!("{e:#}"),
        }
        #[cfg(not(windows))]
        if !self.journaux.is_empty() {
            tracing::warn!("[WinEventLog://] ne se lit que sous Windows, ignore");
        }
        #[cfg(windows)]
        for j in self.journaux {
            let (sortie, data, arret) = (sortie.clone(), data.to_path_buf(), arret.clone());
            fils.push(std::thread::spawn(move || {
                j.suivre(&*sortie, &data, &arret)
            }));
        }
        for r in self.releves {
            let (sortie, data, arret) = (sortie.clone(), data.to_path_buf(), arret.clone());
            fils.push(std::thread::spawn(move || {
                r.suivre(&*sortie, &data, &arret, &Default::default())
            }));
        }
        for s in self.scripts {
            let file = s.commun.file.as_ref();
            let sortie = match file_disque::devant(file, &sortie, data, arret, &mut fils) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("entree ecartee : {e:#}");
                    continue;
                }
            };
            let (analyse, arret) = (analyse.clone(), arret.clone());
            fils.push(std::thread::spawn(move || {
                s.suivre(&*sortie, &analyse, &arret)
            }));
        }
        Ok(fils)
    }
}

/// `SPLUNK_BINDIP`: the address to listen on, otherwise all. It is in
/// `etc/splunk-launch.conf`, a file without stanzas, or in the environment.
fn adresse_d_ecoute(etc: &Path) -> Result<Option<IpAddr>> {
    let f = etc.join("splunk-launch.conf");
    let conf = match std::fs::read_to_string(&f) {
        Ok(t) => parse_conf(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfFile::default(),
        Err(e) => return Err(e).with_context(|| f.display().to_string()),
    };
    let v = conf.get("default", "SPLUNK_BINDIP").map(str::to_string);
    let v = v.or_else(|| std::env::var("SPLUNK_BINDIP").ok());
    let Some(v) = v.filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    let ip = v.trim().trim_matches(['[', ']']);
    ip.parse()
        .map(Some)
        .with_context(|| format!("SPLUNK_BINDIP = {v}"))
}

/// Size of a .conf: `500KB`, `2MB`, or bytes.
fn taille(v: &str) -> Option<usize> {
    let fin = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    let unite = match v[fin..].trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1024,
        "MB" => 1024 * 1024,
        "GB" => 1024 * 1024 * 1024,
        "TB" => 1024usize.checked_pow(4)?,
        _ => return None,
    };
    v[..fin].parse::<usize>().ok()?.checked_mul(unite)
}

fn secondes(v: &str) -> Option<Duration> {
    duree(v)
        .and_then(|n| u64::try_from(n).ok())
        .map(Duration::from_secs)
}

/// A stream received in pieces: TCP port or output of a script.
struct Flux {
    meta: EventMeta,
    regles: Regles,
    octets: Vec<u8>,
    depuis: std::time::Instant,
}

/// A longer event leaves without waiting for its end.
const LIGNE_MAX: usize = 1024 * 1024;

impl Flux {
    fn new(meta: EventMeta, analyse: &Analyse) -> Flux {
        Flux {
            regles: analyse.pour(&meta),
            meta,
            octets: Vec::new(),
            depuis: std::time::Instant::now(),
        }
    }

    fn ajouter(&mut self, octets: &[u8]) {
        if self.octets.is_empty() {
            self.depuis = std::time::Instant::now();
        }
        self.octets.extend_from_slice(octets);
    }

    /// Delivers the whole events if the batch is full or has waited too long;
    /// everything left if `fin`.
    fn vider(&mut self, fin: bool, sortie: &dyn Sortie, arret: &Arret) -> bool {
        let pret =
            self.octets.len() >= sortie.taille_lot() || self.depuis.elapsed() >= sortie.attente();
        if self.octets.is_empty() || !(fin || pret) {
            return true;
        }
        let tout = self.octets.len();
        let (texte, n) = match self.regles.coupe(&self.octets, false) {
            _ if fin || tout >= LIGNE_MAX => (tout, tout),
            Some(c) => c,
            None => return true,
        };
        let lot: Vec<u8> = self.octets.drain(..n).collect();
        self.depuis = std::time::Instant::now();
        let d = Donnees {
            meta: self.meta.clone(),
            texte: self.regles.decoder(&lot[..texte], false),
            ..Default::default()
        };
        d.texte.trim().is_empty() || livrer(sortie, &d, arret)
    }
}

/// Path of a .conf: `$SPLUNK_HOME` and the other variables are replaced.
fn developper(chemin: &str, home: &Path) -> PathBuf {
    let mut out = chemin.replace("$SPLUNK_HOME", &home.to_string_lossy());
    if let Some(db) = std::env::var_os("SPLUNK_DB") {
        out = out.replace("$SPLUNK_DB", &db.to_string_lossy());
    }
    PathBuf::from(out)
}

#[cfg(test)]
pub(crate) mod essais {
    use super::*;
    use std::sync::Mutex;

    /// Test output, which may refuse the first sends.
    #[derive(Default)]
    pub struct Recus {
        pub recus: Mutex<Vec<Donnees>>,
        pub refus: std::sync::atomic::AtomicUsize,
        pub attente: Duration,
        /// `enregistrer` echoue.
        pub fragile: bool,
        /// `taille_lot` ; 0 : celle par defaut.
        pub lot: usize,
    }

    impl Sortie for Recus {
        fn envoyer(&self, d: &Donnees) -> Result<()> {
            if self.refus.load(Ordering::SeqCst) > 0 {
                self.refus.fetch_sub(1, Ordering::SeqCst);
                bail!("refus");
            }
            self.recus.lock().unwrap().push(d.clone());
            Ok(())
        }

        fn attente(&self) -> Duration {
            self.attente
        }

        fn enregistrer(&self) -> Result<()> {
            anyhow::ensure!(!self.fragile, "index en panne");
            Ok(())
        }

        fn taille_lot(&self) -> usize {
            if self.lot == 0 {
                65_536
            } else {
                self.lot
            }
        }
    }

    impl Recus {
        pub fn texte(&self) -> String {
            let l = self.recus.lock().unwrap();
            l.iter().map(|d| d.texte.as_str()).collect()
        }

        pub fn attendre(&self, texte: &str) {
            let debut = std::time::Instant::now();
            while self.texte() != texte {
                assert!(
                    debut.elapsed() < Duration::from_secs(20),
                    "recu {:?} au lieu de {texte:?}",
                    self.texte()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    pub fn dossier(nom: &str) -> PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-entrees")
            .join(nom);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Reads the inputs of an `inputs.conf` placed in the `essai` application. Ports
    /// only listen on this machine.
    pub fn lire(etc: &Path, inputs: &str) -> Entrees {
        let f = etc.join("apps/essai/local/inputs.conf");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, inputs).unwrap();
        let launch = etc.join("splunk-launch.conf");
        std::fs::write(launch, "SPLUNK_BINDIP=127.0.0.1\n").unwrap();
        Entrees::lire(&ConfTree::load_etc(etc).unwrap(), etc, "srv")
    }

    #[test]
    fn les_stanzas_de_splunk_sont_lues() {
        let d = dossier("stanzas");
        std::fs::create_dir_all(d.join("etc/apps/essai/bin")).unwrap();
        std::fs::write(d.join("etc/apps/essai/bin/a.sh"), "").unwrap();
        let e = lire(
            &d.join("etc"),
            "[monitor:///var/log]\nindex = web\n[monitor:///var/log/app/*.log]\nhost = h\n\
             [monitor:///x]\ndisabled = 1\n[monitor:///y]\nwhitelist = (\n\
             [batch:///z]\n[tcp://:5514]\n[tcp:5515]\nsourcetype = s\n[udp://10.0.0.1:514]\n\
             [udp:514]\n[tcp://sansport]\n[script://./bin/a.sh]\n[http://j]\ntoken = t\n",
        );
        let bases: Vec<_> = e.moniteurs.iter().map(|m| m.chemin.as_str()).collect();
        // Unreadable `whitelist` and `batch` without `move_policy` are set aside.
        assert_eq!(bases, ["/var/log/app/*.log", "/var/log"]);
        assert_eq!(e.moniteurs[0].commun.host, "h");
        assert_eq!(e.moniteurs[1].commun.host, "srv");
        let ports: Vec<_> = e
            .reseaux
            .iter()
            .map(|r| (r.genre == Genre::Udp, r.port))
            .collect();
        assert_eq!(ports, [(false, 5514), (false, 5515), (true, 514)]);
        assert_eq!(e.scripts.len(), 1);
        assert!(Entrees::lire(&ConfTree::default(), Path::new("."), "s").vide());
        assert_eq!((taille("500KB"), taille("2 x")), (Some(512_000), None));
    }
}

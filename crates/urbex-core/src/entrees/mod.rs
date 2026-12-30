//! Entrees de `inputs.conf` : fichiers, ports TCP (en clair ou chiffres) et
//! UDP, scripts,
//! journaux de Windows ; et celles de `db_inputs.conf`, lues dans des bases.
//!
//! Le serveur et le forwarder lisent les memes : seule leur `Sortie`
//! differe, le pipeline local pour l'un, les indexeurs pour l'autre.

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

/// Du texte lu par une entree, en UTF-8 et en evenements entiers.
#[derive(Debug, Clone, Default)]
pub struct Donnees {
    pub meta: EventMeta,
    pub texte: String,
    /// Date de modification du fichier, en millisecondes.
    pub modifie: Option<i64>,
    /// A la place de `texte` : des evenements deja coupes, et leur instant en
    /// millisecondes.
    pub evenements: Vec<(i64, String)>,
}

/// La suite du chemin : pipeline local ou indexeurs.
pub trait Sortie: Send + Sync + 'static {
    /// Livre des donnees, ou echoue sans les avoir prises.
    fn envoyer(&self, d: &Donnees) -> Result<()>;
    /// Livre ce qu'un forwarder envoie, avec ses champs et ses reglages. Par
    /// defaut, les champs indexes sont perdus.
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
    /// Attend que les donnees deja livrees survivent a un arret brutal, avant
    /// de noter leur position ou de supprimer leur fichier.
    fn enregistrer(&self) -> Result<()> {
        Ok(())
    }
    /// Repere de ce qui est deja livre, a presenter a `acquis`.
    fn jalon(&self) -> Vec<u64> {
        Vec::new()
    }
    /// Vrai si tout ce qui precede ce jalon survivrait a un arret brutal. Une
    /// sortie dont l'accuse tarde repond non, sans faire attendre.
    fn acquis(&self, _jalon: &[u64]) -> Result<bool> {
        self.enregistrer().map(|()| true)
    }
    /// Octets d'un envoi.
    fn taille_lot(&self) -> usize {
        65_536
    }
    /// Attente maximale d'un lot incomplet.
    fn attente(&self) -> Duration {
        Duration::from_secs(1)
    }
}

/// Demande d'arret, vue par toutes les entrees.
#[derive(Clone, Default)]
pub struct Arret(Arc<AtomicBool>);

impl Arret {
    pub fn demander(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn demande(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Dort, sauf arret demande. Rend faux dans ce cas.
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

/// Livre des donnees en reessayant : rend faux si l'arret est demande avant.
/// L'appelant attend, donc cesse de lire : rien ne s'accumule.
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

/// Reglages communs a toutes les entrees.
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

/// Un nom de fichier permis partout : `/` devient `%2F`.
fn nom_de_fichier(nom: &str) -> String {
    let nom = nom.chars().map(|c| match c {
        '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '%' => format!("%{:02X}", c as u32),
        c => c.to_string(),
    });
    nom.collect()
}

/// Sourcetype tire d'un nom de fichier, quand rien ne le declare.
fn sourcetype_du_nom(fichier: &Path) -> String {
    let nom = fichier.file_stem().unwrap_or_default().to_string_lossy();
    nom.trim_end_matches(|c: char| !c.is_alphabetic())
        .to_string()
}

/// Une stanza de `inputs.conf` ou `db_inputs.conf`, valeurs vides ecartees.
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

    /// `persistentQueueSize` : la file de cette entree, `genre/pq__nom`.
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

    /// Signale les cles que l'entree n'applique pas.
    fn verifier(&self, connues: &[&str]) {
        let communes = ["disabled", "index", "sourcetype", "source", "host"];
        // Seules celles de la stanza : [default] vaut pour toutes les entrees.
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

/// Tout ce que `inputs.conf` demande de lire, hors collecte HTTP.
#[derive(Debug, Clone, Default)]
pub struct Entrees {
    pub moniteurs: Vec<Moniteur>,
    pub reseaux: Vec<Reseau>,
    pub scripts: Vec<Script>,
    pub journaux: Vec<Journal>,
    pub releves: Vec<Releve>,
    /// Ou noter les fichiers que designe chaque moniteur.
    comptes: fichiers::Comptes,
}

/// Jetons demandes aux forwarders, et la cle qui les donne aux ports.
const JETON: &str = "splunktcptoken://";
const JETONS: &str = "_tokens";
/// Ports ou parlent des forwarders Splunk, en clair puis chiffres.
const CUITS: [&str; 4] = [
    "splunktcp://",
    "splunktcp:",
    "splunktcp-ssl://",
    "splunktcp-ssl:",
];

/// `inputs.conf` complete : [WinEventLog] vaut pour tous les journaux, [SSL]
/// pour les ports chiffres, [splunktcp] pour ceux des forwarders.
fn conf_effective(arbre: &ConfTree) -> ConfFile {
    let mut conf = arbre.merged("inputs.conf");
    let jetons: Vec<String> = conf
        .noms()
        .filter(|n| n.starts_with(JETON) && !conf.valeur(n, "disabled").is_some_and(booleen))
        // Un jeton sans valeur ferme les ports plutot que de les ouvrir a tous.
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
    /// Lit les entrees actives. Une entree invalide est ecartee avec un
    /// message : elle n'empeche pas les autres.
    pub fn lire(arbre: &ConfTree, etc: &Path, serveur: &str) -> Entrees {
        Entrees::lire_si(arbre, etc, serveur, |_| true)
    }

    /// Les entrees actives dont le nom convient.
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
        // La stanza la plus precise d'un fichier l'emporte.
        e.moniteurs
            .sort_by_key(|m| std::cmp::Reverse(m.base().len()));
        e
    }

    /// Ajoute les entrees actives de `db_inputs.conf`.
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
        // Une adresse illisible n'ouvre pas les ports sur toutes les interfaces.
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

    /// Un port TCP n'a qu'un protocole.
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

    /// Demarre toutes les entrees. Un port deja pris est signale sans
    /// arreter les autres entrees.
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

/// `SPLUNK_BINDIP` : l'adresse ou ecouter, sinon toutes. Il est dans
/// `etc/splunk-launch.conf`, un fichier sans stanza, ou dans l'environnement.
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

/// Taille d'un .conf : `500KB`, `2MB`, ou des octets.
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

/// Un flux recu par morceaux : port TCP ou sortie d'un script.
struct Flux {
    meta: EventMeta,
    regles: Regles,
    octets: Vec<u8>,
    depuis: std::time::Instant,
}

/// Un evenement plus long part sans attendre sa fin.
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

    /// Livre les evenements entiers si le lot est plein ou attend depuis trop
    /// longtemps ; tout ce qui reste si `fin`.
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

/// Chemin d'un .conf : `$SPLUNK_HOME` et les autres variables sont remplacees.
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

    /// Sortie de test, qui peut refuser les premiers envois.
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

    /// Lit les entrees d'un `inputs.conf` place dans l'application `essai`.
    /// Les ports n'ecoutent que sur cette machine.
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
        // `whitelist` illisible et `batch` sans `move_policy` sont ecartes.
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

//! Entrees planifiees de DB Connect (`db_inputs.conf`) : le resultat d'une
//! requete SQL devient des evenements, un par ligne.
//!
//! En mode `rising`, le `?` de la requete recoit la derniere valeur lue. Elle
//! n'est notee qu'une fois les evenements a l'abri : un arret brutal peut en
//! relire, jamais en sauter.
//!
//! Avec `delta_columns`, des compteurs cumules deviennent leurs ecarts d'une
//! lecture a l'autre : voir `ecarts`.

use super::ecarts::{Lecture, Reglage};
use super::{livrer, Arret, Commun, Donnees, Sortie, Stanza};
use crate::bases::sql::parametres;
use crate::bases::{convertir, Base, Classe, Colonne, Connexion, Heure, Partagees, Rangee};
use crate::cron::{parse_cron, Cron};
use crate::time::Fuseau;
use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Lignes lues d'un coup en mode `rising`, sans `max_rows`.
const PASSE: usize = 100_000;
/// Lignes livrees avant de noter la position.
const TRANCHE: usize = 10_000;
/// Au plus long, l'attente pendant laquelle une entree garde sa connexion.
const GARDE: i64 = 60_000;
/// Une meme erreur n'est pas redite avant.
const REDITE: Duration = Duration::from_secs(50);

fn a_signaler(derniere: &Option<(String, Instant)>, m: &str, ici: Instant) -> bool {
    derniere
        .as_ref()
        .is_none_or(|(d, quand)| d != m || ici.duration_since(*quand) >= REDITE)
}

/// Une stanza de `db_inputs.conf`.
#[derive(Debug, Clone)]
pub struct Releve {
    commun: Commun,
    nom: String,
    connexion: String,
    requete: String,
    rythme: Rythme,
    croissante: Option<Croissante>,
    /// `delta_key` et `delta_columns`, propres a urbex.
    ecarts: Option<Reglage>,
    /// La colonne qui date les evenements, et son format chrono.
    date: Option<(Reperage, Option<String>)>,
    /// 0 : toutes.
    max: usize,
    lot: usize,
    delai: u64,
    bases: Partagees,
}

/// Ou en est une entree, pour l'API.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Bilan {
    pub running: bool,
    /// Debut de la derniere execution, en ISO 8601.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run: Option<String>,
    /// Lignes de la derniere execution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Derniere valeur lue de la colonne croissante.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<String>,
}

#[derive(Debug, Clone)]
enum Rythme {
    Secondes(i64),
    Cron(Cron),
}

/// Une colonne donnee par son nom, sinon par son rang a partir de 1.
#[derive(Debug, Clone)]
struct Reperage {
    nom: Option<String>,
    rang: Option<usize>,
}

#[derive(Debug, Clone)]
struct Croissante {
    colonne: Reperage,
    depart: Option<String>,
}

/// Ce que garde le fichier d'une entree entre deux executions.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct Etat {
    /// Derniere valeur de la colonne croissante.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    /// Debut de la derniere execution, en ISO 8601.
    #[serde(default)]
    timestamp: String,
}

impl Etat {
    /// La derniere ligne lisible ; un fichier absent est un premier depart.
    fn lire(fichier: &Path) -> Result<Etat> {
        let texte = match std::fs::read_to_string(fichier) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Etat::default()),
            Err(e) => return Err(e).with_context(|| fichier.display().to_string()),
        };
        let ligne = texte.lines().rfind(|l| !l.trim().is_empty());
        serde_json::from_str(ligne.unwrap_or("{}"))
            .with_context(|| format!("unreadable checkpoint: {}", fichier.display()))
    }

    fn noter(&self, fichier: &Path) -> Result<()> {
        if let Some(d) = fichier.parent() {
            std::fs::create_dir_all(d)?;
        }
        // Ajoute a la fin : le nom d'une entree peut contenir un point.
        let mut provisoire = fichier.as_os_str().to_owned();
        provisoire.push(".tmp");
        std::fs::write(&provisoire, serde_json::to_string(self)?)?;
        Ok(std::fs::rename(&provisoire, fichier)?)
    }
}

/// Une connexion gardee d'une execution a l'autre.
struct Ouverte {
    reglage: Connexion,
    base: Box<dyn Base>,
    heure: Heure,
}

impl Reperage {
    fn lire(s: &Stanza, nom: &str, rang: &str) -> Result<Option<Reperage>> {
        let r = Reperage {
            nom: s.v(nom).map(String::from),
            rang: s.lire(rang, |v| v.parse().ok().filter(|n| *n > 0))?,
        };
        Ok((r.nom.is_some() || r.rang.is_some()).then_some(r))
    }

    fn trouver(&self, colonnes: &[Colonne]) -> Result<usize> {
        let par_nom = self.nom.as_ref().and_then(|n| {
            let exact = colonnes.iter().position(|c| c.nom == *n);
            exact.or_else(|| colonnes.iter().position(|c| c.nom.eq_ignore_ascii_case(n)))
        });
        par_nom
            .or(self.rang.map(|r| r - 1).filter(|r| *r < colonnes.len()))
            .ok_or_else(|| {
                let quoi = self.nom.clone();
                let quoi = quoi.unwrap_or_else(|| self.rang.unwrap_or(0).to_string());
                anyhow!("the query does not return the column {quoi}")
            })
    }
}

/// Format de date de Java (`yyyy-MM-dd HH:mm:ss.SSS`) en format chrono.
fn format_java(f: &str) -> Option<String> {
    let mut out = String::new();
    let mut l = f.chars().peekable();
    while let Some(c) = l.next() {
        if c == '\'' {
            // Texte entre apostrophes ; deux de suite en font une.
            let mut dedans = String::new();
            loop {
                match l.next()? {
                    '\'' => break,
                    c => dedans.push(c),
                }
            }
            out += &match dedans.as_str() {
                "" => "'".to_string(),
                d => d.replace('%', "%%"),
            };
            continue;
        }
        if !c.is_ascii_alphabetic() {
            out.push(c);
            if c == '%' {
                out.push(c);
            }
            continue;
        }
        let mut n = 1;
        while l.next_if_eq(&c).is_some() {
            n += 1;
        }
        out += match (c, n) {
            ('y' | 'u', 2) => "%y",
            ('y' | 'u', _) => "%Y",
            ('M', 1 | 2) => "%m",
            ('M', 3) => "%b",
            ('M', _) => "%B",
            ('d', _) => "%d",
            ('H', _) => "%H",
            ('h', _) => "%I",
            ('m', _) => "%M",
            ('s', _) => "%S",
            // Le point est deja ecrit.
            ('S', 3) => "%3f",
            ('S', 6) => "%6f",
            ('S', 9) => "%9f",
            ('a', _) => "%p",
            ('E', 4..) => "%A",
            ('E', _) => "%a",
            ('Z', _) => "%z",
            ('X', _) => "%#z",
            _ => return None,
        };
    }
    Some(out)
}

/// Instant d'une valeur, en millisecondes ; `fuseau` : le sien, si elle n'en
/// porte pas.
fn instant(v: &str, format: Option<&str>, fuseau: Fuseau) -> Option<i64> {
    let naive = |d: NaiveDateTime| fuseau.instant(d);
    if let Some(f) = format {
        if let Ok(d) = DateTime::parse_from_str(v, f) {
            return Some(d.timestamp_millis());
        }
        if let Ok(d) = NaiveDateTime::parse_from_str(v, f) {
            return Some(naive(d));
        }
        let jour = NaiveDate::parse_from_str(v, f).ok()?;
        return Some(naive(jour.and_time(NaiveTime::MIN)));
    }
    // La base rend en UTC une date qui porte son fuseau.
    if let Some(v) = v.strip_suffix("+00") {
        return instant(v, None, Fuseau::Fixe(0));
    }
    let date = NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S%.f").ok();
    let date = date.or_else(|| {
        let jour = NaiveDate::parse_from_str(v, "%Y-%m-%d").ok()?;
        Some(jour.and_time(NaiveTime::MIN))
    });
    date.map(naive)
}

/// `2026-12-28 10:00:00.000, id="1", nom="x"` ; une valeur nulle est omise.
fn evenement(ms: i64, colonnes: &[Colonne], l: &Rangee, heure: Heure) -> String {
    let mut out = crate::time::locale(ms)
        .format("%Y-%m-%d %H:%M:%S%.3f")
        .to_string();
    for (c, v) in colonnes.iter().zip(l) {
        if let Some(v) = v {
            let v = match heure.toutes && c.classe == Classe::Instant && !c.situee {
                true => convertir(v.clone(), heure.fuseau),
                false => v.clone(),
            };
            let v = v.replace('\\', "\\\\").replace('"', "\\\"");
            out += &format!(", {}=\"{v}\"", c.nom);
        }
    }
    out
}

/// Faux si la fin d'une lecture vient avant son debut.
fn croit(c: &Colonne, debut: &str, fin: &str) -> bool {
    match c.classe {
        Classe::Date | Classe::Instant => debut <= fin,
        t if t.numerique() => match (debut.parse::<f64>(), fin.parse::<f64>()) {
            (Ok(a), Ok(b)) => a <= b,
            _ => true,
        },
        // L'ordre des textes est celui de la base.
        _ => true,
    }
}

/// Le fichier de position de DB Connect pour cette entree.
pub(super) fn fichier(nom: &str, data: &Path) -> PathBuf {
    data.join("modinputs/server/splunk_app_db_connect")
        .join(super::nom_de_fichier(nom))
}

impl Releve {
    pub(super) fn lire(s: &Stanza, commun: Commun, bases: &Partagees) -> Result<Releve> {
        s.verifier(&[
            "description",
            "interval",
            "mode",
            "connection",
            "query",
            "query_timeout",
            "max_rows",
            "batch_upload_size",
            "tail_rising_column_name",
            "tail_rising_column_number",
            "tail_rising_column_init_ckpt_value",
            "input_timestamp_column_number",
            "input_timestamp_column_name",
            "input_timestamp_format",
            "index_time_mode",
            "input_type",
            "delta_key",
            "delta_columns",
            "delta_first_read",
            // Sans objet ici, ou reserve a l'ecran de DB Connect.
            "fetch_size",
            "run_only_one",
            "max_single_checkpoint_file_size",
            "tail_rising_column_fullname",
            "input_timestamp_column_fullname",
            "ui_query_mode",
            "ui_query_catalog",
            "ui_query_schema",
            "ui_query_table",
            "template_name",
        ]);
        let faux = |quoi: String| anyhow!("db_inputs.conf [{}]: {quoi}", s.nom);
        let voulu = |cle: &str| {
            s.v(cle)
                .map(String::from)
                .ok_or_else(|| faux(format!("{cle} is missing")))
        };
        let nombre = |cle: &str, defaut: usize| -> Result<usize> {
            Ok(s.lire(cle, |v| v.parse::<i64>().ok())?
                .map_or(defaut, |n| n.max(0) as usize))
        };
        if s.v("input_type").is_some_and(|t| t != "event") {
            return Err(faux("only input_type = event is supported".into()));
        }
        let requete = voulu("query")?;
        let croissante = match voulu("mode")?.as_str() {
            "batch" => None,
            "rising" => {
                let cles = ["tail_rising_column_name", "tail_rising_column_number"];
                let colonne = Reperage::lire(s, cles[0], cles[1])?
                    .ok_or_else(|| faux(format!("{} is missing", cles[0])))?;
                if !requete.contains('?') {
                    return Err(faux("the query must contain a ?".into()));
                }
                // Sans tri, la derniere ligne n'a pas la plus grande valeur.
                let trie = regex::Regex::new(r"(?i)\border\s+by\b").unwrap();
                if !trie.is_match(&requete) {
                    return Err(faux("the query must end with ORDER BY".into()));
                }
                let cle = "tail_rising_column_init_ckpt_value";
                let depart = s.lire(cle, |v| match serde_json::from_str(v).ok()? {
                    serde_json::Value::Object(o) => match o.get("value")? {
                        serde_json::Value::String(t) => Some(t.clone()),
                        serde_json::Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    },
                    _ => None,
                })?;
                Some(Croissante { colonne, depart })
            }
            autre => return Err(faux(format!("mode = {autre}: use batch or rising"))),
        };
        let liste = |cle: &str| -> Vec<String> {
            let l = s.v(cle).unwrap_or_default().split(',').map(str::trim);
            l.filter(|n| !n.is_empty()).map(String::from).collect()
        };
        let ecarts = Reglage {
            cles: liste("delta_key"),
            compteurs: liste("delta_columns"),
            premiere: match s.v("delta_first_read").unwrap_or("skip") {
                "skip" => false,
                "index" => true,
                autre => {
                    return Err(faux(format!(
                        "delta_first_read = {autre}: use skip or index"
                    )))
                }
            },
        };
        let ecarts = match (ecarts.cles.is_empty(), ecarts.compteurs.is_empty()) {
            (true, true) => None,
            (false, false) if croissante.is_some() => {
                return Err(faux("delta_columns needs mode = batch".into()))
            }
            // Une lecture coupee ferait passer un compteur ancien pour nouveau.
            (false, false) if nombre("max_rows", 0)? > 0 => {
                return Err(faux("delta_columns cannot be used with max_rows".into()))
            }
            (false, false) => Some(ecarts),
            _ => return Err(faux("delta_key and delta_columns go together".into())),
        };
        let date = match s.v("index_time_mode").unwrap_or("current") {
            "current" => None,
            "dbColumn" => {
                let cles = [
                    "input_timestamp_column_name",
                    "input_timestamp_column_number",
                ];
                let colonne = Reperage::lire(s, cles[0], cles[1])?
                    .ok_or_else(|| faux(format!("{} is missing", cles[1])))?;
                Some((colonne, s.lire("input_timestamp_format", format_java)?))
            }
            autre => return Err(faux(format!("index_time_mode = {autre}"))),
        };
        let rythme = voulu("interval")?;
        let rythme = match rythme.parse::<i64>() {
            Ok(n) if n > 0 => Rythme::Secondes(n),
            Ok(_) => return Err(faux("interval must be positive".into())),
            Err(_) => Rythme::Cron(parse_cron(&rythme).map_err(|e| faux(format!("{e:#}")))?),
        };
        voulu("sourcetype")?;
        Ok(Releve {
            nom: s.nom.to_string(),
            connexion: voulu("connection")?,
            requete,
            rythme,
            croissante,
            ecarts,
            date,
            max: nombre("max_rows", 0)?,
            lot: nombre("batch_upload_size", 1000)?.max(1),
            delai: nombre("query_timeout", 30)? as u64,
            bases: bases.clone(),
            commun,
        })
    }

    /// Moment de la prochaine execution, en millisecondes.
    fn prochaine(&self, derniere: Option<i64>, maintenant: i64) -> Option<i64> {
        match &self.rythme {
            Rythme::Secondes(n) => Some(derniere.map_or(maintenant, |d| {
                // Une horloge reculee ne fait pas attendre plus d'un tour.
                (d + n * 1000).clamp(maintenant, maintenant + n * 1000)
            })),
            Rythme::Cron(c) => c.suivante(maintenant),
        }
    }

    /// `bilan` : ce que l'API montre de cette entree.
    pub(super) fn suivre(
        &self,
        sortie: &dyn Sortie,
        data: &Path,
        arret: &Arret,
        bilan: &Mutex<Bilan>,
    ) {
        let fichier = fichier(&self.nom, data);
        let mut etat = match Etat::lire(&fichier) {
            Ok(e) => e,
            // Repartir de zero relirait tout.
            Err(e) => {
                bilan.lock().unwrap().error = Some(format!("{e:#}"));
                return tracing::error!("db_inputs.conf [{}] : {e:#}", self.nom);
            }
        };
        {
            let mut b = bilan.lock().unwrap();
            b.last_run = Some(etat.timestamp.clone()).filter(|t| !t.is_empty());
            b.checkpoint = etat.value.clone();
        }
        let mut ouverte: Option<Ouverte> = None;
        let mut repere = None;
        let mut signalee: Option<(String, Instant)> = None;
        loop {
            let ici = Utc::now().timestamp_millis();
            let derniere = DateTime::parse_from_rfc3339(&etat.timestamp).ok();
            let derniere = derniere.map(|t| t.timestamp_millis());
            let Some(a) = self.prochaine(derniere, ici) else {
                return tracing::error!("db_inputs.conf [{}] : interval sans date", self.nom);
            };
            if a - ici > GARDE {
                ouverte = None;
            }
            if !arret.dormir(Duration::from_millis((a - ici).max(0) as u64)) {
                return;
            }
            etat.timestamp = Utc::now().to_rfc3339();
            *bilan.lock().unwrap() = Bilan {
                running: true,
                last_run: Some(etat.timestamp.clone()),
                checkpoint: etat.value.clone(),
                ..Default::default()
            };
            let lu = self.joindre(&mut ouverte, &mut repere).and_then(|o| {
                let (b, h) = (&mut *o.base, o.heure);
                self.relever(b, h, sortie, &mut etat, &mut repere, &fichier, arret)
            });
            if lu.is_err() {
                // Peut-etre rompue : le tour suivant en ouvre une autre.
                ouverte = None;
            }
            {
                let mut b = bilan.lock().unwrap();
                b.running = false;
                b.checkpoint = etat.value.clone();
                match &lu {
                    Ok(n) => b.rows = Some(*n),
                    Err(e) => b.error = Some(format!("{e:#}")),
                }
            }
            match lu {
                // Une ligne de journal par seconde le noierait.
                Ok(n) if matches!(self.rythme, Rythme::Secondes(s) if s < 60) => {
                    signalee = None;
                    tracing::debug!("db_inputs.conf [{}] : {n} lignes", self.nom)
                }
                Ok(n) => tracing::info!("db_inputs.conf [{}] : {n} lignes", self.nom),
                Err(e) => {
                    let m = format!("{e:#}");
                    if a_signaler(&signalee, &m, Instant::now()) {
                        tracing::warn!("db_inputs.conf [{}] : {m}", self.nom);
                        signalee = Some((m, Instant::now()));
                    }
                }
            }
            if arret.demande() {
                return;
            }
        }
    }

    /// La connexion gardee, ou une neuve si ses reglages ont change.
    fn joindre<'a>(
        &self,
        ouverte: &'a mut Option<Ouverte>,
        repere: &mut Option<Lecture>,
    ) -> Result<&'a mut Ouverte> {
        let bases = self.bases.read().unwrap().clone();
        let reglage = bases.connexion(&self.connexion, None)?;
        if ouverte.as_ref().is_some_and(|o| o.reglage != *reglage) {
            // Peut-etre un autre serveur : ses compteurs ne se comparent pas.
            *ouverte = None;
            *repere = None;
        }
        if ouverte.is_none() {
            let (base, heure) = bases.ouvrir_brute(&self.connexion, self.delai)?;
            *ouverte = Some(Ouverte {
                reglage: reglage.clone(),
                base,
                heure,
            });
        }
        Ok(ouverte.as_mut().unwrap())
    }

    /// Une execution : rend le nombre de lignes livrees.
    #[allow(clippy::too_many_arguments)]
    fn relever(
        &self,
        base: &mut dyn Base,
        heure: Heure,
        sortie: &dyn Sortie,
        etat: &mut Etat,
        repere: &mut Option<Lecture>,
        fichier: &Path,
        arret: &Arret,
    ) -> Result<usize> {
        let passe = match (self.max, &self.croissante) {
            (0, Some(_)) => PASSE,
            (0, None) => usize::MAX,
            (n, _) => n,
        };
        let mut limite = passe;
        let mut total = 0;
        loop {
            let requete = match &self.croissante {
                None => self.requete.clone(),
                Some(c) => {
                    let depart = etat.value.as_ref().or(c.depart.as_ref()).ok_or_else(|| {
                        anyhow!(
                            "tail_rising_column_init_ckpt_value is missing: {{\"value\": \"0\"}}"
                        )
                    })?;
                    parametres(&self.requete, std::slice::from_ref(depart), base.dialecte())
                        .ok_or_else(|| anyhow!("the query must contain exactly one ?"))?
                }
            };
            let mut colonnes = base.decrire(&requete)?;
            let rang = self.croissante.as_ref();
            let rang = rang.map(|c| c.colonne.trouver(&colonnes)).transpose()?;
            let ici = Utc::now().timestamp_millis();
            let mut lignes = base.lire(&requete, limite)?;
            let coupee = lignes.len() == limite;
            let mut lecture = None;
            if let Some(e) = &self.ecarts {
                let (l, suivante) = e.ecarts(repere.as_ref(), ici, &mut colonnes, lignes)?;
                lignes = l;
                lecture = Some(suivante);
            }
            if let (Some(r), false) = (rang, lignes.is_empty()) {
                let nom = &colonnes[r].nom;
                if lignes.iter().any(|l| l[r].is_none()) {
                    bail!("the column {nom} has a null value");
                }
                let valeur = |l: &Rangee| l[r].clone().unwrap_or_default();
                let derniere = valeur(&lignes[lignes.len() - 1]);
                if !croit(&colonnes[r], &valeur(&lignes[0]), &derniere) {
                    bail!("the query must sort {nom} in ascending order");
                }
                if coupee {
                    // D'autres lignes peuvent porter la meme valeur : elles
                    // partiront ensemble, a la lecture suivante.
                    let garde = lignes.iter().rposition(|l| valeur(l) != derniere);
                    let Some(g) = garde else {
                        limite = limite.saturating_mul(2);
                        continue;
                    };
                    lignes.truncate(g + 1);
                }
            }
            let mut reste = &lignes[..];
            while !reste.is_empty() {
                let mut n = TRANCHE.min(reste.len());
                if let Some(r) = rang {
                    // La position ne separe pas des lignes de meme valeur.
                    while n < reste.len() && reste[n][r] == reste[n - 1][r] {
                        n += 1;
                    }
                }
                let (tranche, suite) = reste.split_at(n);
                if !self.livrer(sortie, &colonnes, tranche, heure, ici, arret)? {
                    return Ok(total);
                }
                sortie.enregistrer()?;
                total += n;
                if let Some(r) = rang {
                    // SQL Server ne lit pas un decalage sans minutes.
                    etat.value = tranche[n - 1][r].clone().map(|v| match colonnes[r].classe {
                        Classe::Instant if v.ends_with("+00") => v + ":00",
                        _ => v,
                    });
                    etat.noter(fichier)?;
                }
                reste = suite;
            }
            // Une livraison manquee se rattrape : l'ecart suivant la contient.
            if lecture.is_some() {
                *repere = lecture;
            }
            etat.noter(fichier)?;
            limite = passe;
            if !coupee || self.max > 0 || rang.is_none() {
                return Ok(total);
            }
        }
    }

    /// `ici` : l'heure de la lecture, la meme pour toutes ses lignes. Faux si
    /// l'arret est demande avant la fin.
    fn livrer(
        &self,
        sortie: &dyn Sortie,
        colonnes: &[Colonne],
        lignes: &[Rangee],
        heure: Heure,
        ici: i64,
        arret: &Arret,
    ) -> Result<bool> {
        let date = match &self.date {
            None => None,
            Some((c, f)) => {
                let r = c.trouver(colonnes)?;
                let datee = matches!(colonnes[r].classe, Classe::Date | Classe::Instant);
                if f.is_none() && !datee {
                    let nom = &colonnes[r].nom;
                    bail!("{nom} is not a date: set input_timestamp_format");
                }
                Some((r, f.as_deref().filter(|_| !datee)))
            }
        };
        let meta = self.commun.meta(&self.nom, "");
        for lot in lignes.chunks(self.lot) {
            let un = |l: &Rangee| {
                let lue = date.and_then(|(r, f)| instant(l[r].as_deref()?, f, heure.fuseau));
                let ms = lue.unwrap_or(ici);
                (ms, evenement(ms, colonnes, l, heure))
            };
            let d = Donnees {
                meta: meta.clone(),
                evenements: lot.iter().map(un).collect(),
                ..Default::default()
            };
            if !livrer(sortie, &d, arret) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, Recus};
    use super::*;
    use crate::bases::dialecte::{self, Dialecte};
    use crate::config::parse_conf;

    const UTC: Heure = Heure {
        fuseau: Fuseau::Fixe(0),
        toutes: false,
    };

    /// Une table `(id, nom)` ; elle comprend `id > '<n>'`.
    struct Table(Vec<(i64, Option<&'static str>)>);

    impl Base for Table {
        fn dialecte(&self) -> &'static dyn Dialecte {
            &dialecte::Postgres
        }
        fn decrire(&mut self, _: &str) -> Result<Vec<Colonne>> {
            Ok(vec![
                Colonne::new("id", Classe::Entier),
                Colonne::new("nom", Classe::Texte),
            ])
        }
        fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
            let apres = sql.split('\'').nth(1).map_or(0, |n| n.parse().unwrap());
            let l = self.0.iter().filter(|l| l.0 > apres).take(max);
            Ok(
                l.map(|l| vec![Some(l.0.to_string()), l.1.map(String::from)])
                    .collect(),
            )
        }
        fn ecrire(&mut self, _: &[String]) -> Result<()> {
            unreachable!()
        }
    }

    fn releve(cles: &str) -> Result<Releve> {
        let conf = parse_conf(&format!(
            "[t]\nconnection = c\nsourcetype = s\ninterval = 60\n{cles}"
        ));
        let s = Stanza {
            fichier: "db_inputs.conf",
            conf: &conf,
            nom: "t",
        };
        Releve::lire(&s, s.commun("srv"), &Partagees::default())
    }

    const MONTE: &str = "mode = rising\nquery = SELECT * FROM t WHERE id > ? ORDER BY id\n\
        tail_rising_column_name = ID\n\
        tail_rising_column_init_ckpt_value = {\"value\":\"0\",\"columnType\":null}\n";

    fn textes(r: &Recus) -> Vec<String> {
        let l = r.recus.lock().unwrap();
        let l = l.iter().flat_map(|d| &d.evenements);
        l.map(|e| e.1.split_once(", ").unwrap().1.to_string())
            .collect()
    }

    #[test]
    fn une_lecture_reprend_apres_la_derniere_valeur() {
        let fichier = dossier("releve").join("t");
        let (sortie, arret) = (Recus::default(), Arret::default());
        let r = releve(&format!("{MONTE}max_rows = 3\n")).unwrap();
        let mut table = Table(vec![
            (1, Some("a \"b\"")),
            (2, None),
            (3, Some("c")),
            (3, Some("d")),
        ]);
        let jouer = |t: &mut Table| {
            let mut e = Etat::lire(&fichier).unwrap();
            let n = r
                .relever(t, UTC, &sortie, &mut e, &mut None, &fichier, &arret)
                .unwrap();
            (n, e.value.unwrap_or_default())
        };
        // Coupee au milieu des 3 : ils partent ensemble au tour suivant.
        assert_eq!(jouer(&mut table), (2, "2".into()));
        assert_eq!(jouer(&mut table), (2, "3".into()));
        assert_eq!(jouer(&mut table), (0, "3".into()));
        // Plus de lignes egales que `max_rows` : elles passent quand meme.
        table.0.extend([(4, None); 5]);
        assert_eq!(jouer(&mut table), (5, "4".into()));
        let vus = textes(&sortie);
        assert_eq!(vus.len(), 9);
        assert_eq!(
            vus[..4],
            [
                r#"id="1", nom="a \"b\"""#,
                r#"id="2""#,
                r#"id="3", nom="c""#,
                r#"id="3", nom="d""#
            ]
        );
        let meta = sortie.recus.lock().unwrap()[0].meta.clone();
        assert_eq!((meta.source.as_str(), meta.sourcetype.as_str()), ("t", "s"));
    }

    #[test]
    fn la_position_attend_que_les_lignes_soient_a_l_abri() {
        let fichier = dossier("releve-panne").join("t");
        let r = releve(MONTE).unwrap();
        let mut table = Table(vec![(1, None)]);
        let panne = Recus {
            fragile: true,
            ..Default::default()
        };
        let mut e = Etat::default();
        assert!(r
            .relever(
                &mut table,
                UTC,
                &panne,
                &mut e,
                &mut None,
                &fichier,
                &Arret::default()
            )
            .is_err());
        assert_eq!(e.value, None);
        assert!(!fichier.exists());
        // Un tri a l'envers ferait sauter des lignes.
        table.0 = vec![(9, None), (4, None)];
        let x = r.relever(
            &mut table,
            UTC,
            &Recus::default(),
            &mut e,
            &mut None,
            &fichier,
            &Arret::default(),
        );
        assert!(x.unwrap_err().to_string().contains("ascending"));
        // La derniere ligne d'un fichier de DB Connect.
        std::fs::write(
            &fichier,
            "{\"value\":\"1\"}\n{\"value\":\"7\",\"appVersion\":\"4\"}\n",
        )
        .unwrap();
        assert_eq!(Etat::lire(&fichier).unwrap().value.as_deref(), Some("7"));
        std::fs::write(&fichier, "abime").unwrap();
        assert!(Etat::lire(&fichier).is_err());
    }

    #[test]
    fn un_ecart_non_livre_est_dans_le_suivant() {
        let fichier = dossier("releve-ecarts").join("t");
        let r = releve("mode = batch\nquery = SELECT 1\ndelta_key = nom\ndelta_columns = id\n")
            .unwrap();
        let (sortie, arret) = (Recus::default(), Arret::default());
        let panne = Recus {
            fragile: true,
            ..Default::default()
        };
        let (mut e, mut repere) = (Etat::default(), None);
        let mut jouer = |n, s: &Recus| {
            let mut t = Table(vec![(n, Some("a"))]);
            r.relever(&mut t, UTC, s, &mut e, &mut repere, &fichier, &arret)
        };
        // La premiere lecture ne sert que de repere.
        assert_eq!(jouer(10, &sortie).unwrap(), 0);
        assert!(jouer(12, &panne).is_err());
        assert_eq!(jouer(15, &sortie).unwrap(), 1);
        assert_eq!(jouer(15, &sortie).unwrap(), 0);
        let vus = textes(&sortie);
        assert_eq!(vus.len(), 1);
        assert!(
            vus[0].starts_with(r#"id="5", nom="a", delta_seconds="0."#),
            "{}",
            vus[0]
        );
    }

    #[test]
    fn une_entree_douteuse_est_ecartee() {
        for (cles, raison) in [
            ("mode = batch\n", "query"),
            ("mode = advanced\nquery = SELECT 1\n", "batch or rising"),
            ("mode = batch\nquery = SELECT 1\ninterval = 0\n", "positive"),
            ("mode = batch\nquery = SELECT 1\ninterval = tot\n", "cron"),
            (
                "mode = batch\nquery = SELECT 1\ninput_type = metric\n",
                "event",
            ),
            (
                "mode = batch\nquery = SELECT 1\nindex_time_mode = dbColumn\n",
                "input_timestamp",
            ),
            (
                "mode = batch\nquery = SELECT 1\ndelta_key = a\n",
                "go together",
            ),
            (
                "mode = batch\nquery = SELECT 1\ndelta_key = a\ndelta_columns = b\nmax_rows = 9\n",
                "max_rows",
            ),
            (
                "mode = rising\nquery = SELECT 1 ORDER BY id\ntail_rising_column_number = 1\n",
                "?",
            ),
            (
                "mode = rising\nquery = SELECT 1 WHERE id > ?\ntail_rising_column_number = 1\n",
                "ORDER BY",
            ),
            (
                "mode = rising\nquery = SELECT ? ORDER BY 1\n",
                "tail_rising_column_name",
            ),
        ] {
            let e = releve(cles).unwrap_err().to_string();
            assert!(
                e.contains(raison) && e.starts_with("db_inputs.conf [t]"),
                "{e}"
            );
        }
        let r = releve("mode = batch\nquery = SELECT 1\ninterval = */5 * * * *\n").unwrap();
        assert_eq!(r.prochaine(Some(0), 60_000), Some(300_000));
        let r = releve("mode = batch\nquery = SELECT 1\n").unwrap();
        // Un redemarrage ne relit pas avant l'heure.
        assert_eq!(r.prochaine(None, 5_000), Some(5_000));
        assert_eq!(r.prochaine(Some(1_000), 5_000), Some(61_000));
        assert_eq!(r.prochaine(Some(1_000), 900_000), Some(900_000));
    }

    #[test]
    fn les_dates_des_bases_et_de_java_se_lisent() {
        let t = 1_798_452_610_250;
        assert_eq!(instant("2026-12-28 10:10:10.25", None, UTC.fuseau), Some(t));
        assert_eq!(
            instant("2026-12-28 10:10:10.25+00", None, UTC.fuseau),
            Some(t)
        );
        assert_eq!(
            instant("2026-12-28", None, UTC.fuseau),
            Some(1_798_416_000_000)
        );
        for (format, texte) in [
            (
                "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
                "2026-12-28T11:10:10.250+01:00",
            ),
            ("dd/MM/yyyy HH:mm:ss.SSS", "28/12/2026 10:10:10.250"),
            ("MMM d, yyyy hh:mm:ss.SSS a", "Dec 28, 2026 10:10:10.250 AM"),
        ] {
            let f = format_java(format).unwrap();
            assert_eq!(
                instant(texte, Some(&f), UTC.fuseau),
                Some(t),
                "{format} {f}"
            );
        }
        // Un texte sans fuseau, une date qui porte le sien.
        let paris = Heure {
            fuseau: Fuseau::lire("Europe/Paris").unwrap(),
            toutes: true,
        };
        let lue = |v, f| instant(v, f, paris.fuseau);
        assert_eq!(lue("2026-12-28 11:10:10.25", None), Some(t));
        assert_eq!(lue("2026-12-28 10:10:10.25+00", None), Some(t));
        assert_eq!(
            lue("28/12/2026 11:10:10", Some("%d/%m/%Y %H:%M:%S")),
            Some(t - 250)
        );
        let mut c = vec![
            Colonne::new("a", Classe::Instant),
            Colonne::new("b", Classe::Instant),
        ];
        c[1].situee = true;
        let l = ["2026-12-28 11:10:10.25", "2026-12-28 10:10:10.25+00"];
        let l: Rangee = l.iter().map(|v| Some(v.to_string())).collect();
        let e = |heure| evenement(t, &c, &l, heure);
        let suite = "b=\"2026-12-28 10:10:10.25+00\"";
        let debut = "2026-12-28 10:10:10.250, a=\"2026-12-28";
        assert_eq!(e(paris), format!("{debut} 10:10:10.25\", {suite}"));
        let seul = Heure {
            toutes: false,
            ..paris
        };
        assert_eq!(e(seul), format!("{debut} 11:10:10.25\", {suite}"));
        assert_eq!(format_java("yyyy-ww"), None);
        assert_eq!(instant("hier", None, UTC.fuseau), None);
    }

    #[test]
    fn une_erreur_repetee_chaque_seconde_n_est_pas_redite() {
        let debut = Instant::now();
        let dite = Some(("panne".to_string(), debut));
        let apres = |s| debut + Duration::from_secs(s);
        assert!(a_signaler(&None, "panne", debut));
        assert!(!a_signaler(&dite, "panne", apres(1)));
        assert!(a_signaler(&dite, "autre", apres(1)));
        assert!(a_signaler(&dite, "panne", apres(60)));
    }
}

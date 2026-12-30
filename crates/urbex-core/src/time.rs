//! Horodatage : la date d'un evenement, lue dans son texte.
//!
//! `TIME_FORMAT` decrit la date ; sans lui, les formes courantes sont
//! cherchees dans le texte. Les regles ont ete relevees sur Splunk.

use chrono::{
    DateTime, Datelike, FixedOffset, NaiveDate, NaiveDateTime, Offset, TimeZone, Timelike, Utc,
};
use chrono_tz::OffsetName;
use regex::Regex;
use std::sync::OnceLock;

/// Fuseau d'une date qui n'en porte pas (`TZ`), ou valeur de `TZ_ALIAS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fuseau {
    /// Minutes a l'est de Greenwich.
    Fixe(i32),
    Nomme(chrono_tz::Tz),
}

/// Un changement d'heure, dit comme dans une regle POSIX.
#[derive(Debug, Clone)]
struct Bascule {
    instant: DateTime<Utc>,
    mois: u32,
    semaine: u32,
    /// Dernier jour de ce nom dans le mois.
    derniere: bool,
    /// 0 pour dimanche.
    jour: u32,
    /// Heure murale d'avant, en secondes.
    heure: i32,
    avant: i32,
    apres: i32,
}

/// Abreviations reconnues dans un texte, en minutes.
const ZONES: &[(&str, i32)] = &[
    ("Z", 0),
    ("UTC", 0),
    ("GMT", 0),
    ("WET", 0),
    ("WEST", 60),
    ("BST", 60),
    ("CET", 60),
    ("CEST", 120),
    ("EET", 120),
    ("EEST", 180),
    ("MSK", 180),
    ("JST", 540),
    ("AEST", 600),
    ("AEDT", 660),
    ("EST", -300),
    ("EDT", -240),
    ("CST", -360),
    ("CDT", -300),
    ("MST", -420),
    ("MDT", -360),
    ("PST", -480),
    ("PDT", -420),
    ("AKST", -540),
    ("AKDT", -480),
    ("HST", -600),
];

fn zone_connue(nom: &str) -> Option<i32> {
    ZONES.iter().find(|(n, _)| *n == nom).map(|(_, m)| *m)
}

/// `+0200`, `+02:00` : minutes et longueur lue.
fn decalage(s: &str) -> Option<(i32, usize)> {
    let b = s.as_bytes();
    let signe = match b.first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let i = if b.get(3) == Some(&b':') { 4 } else { 3 };
    let nombre = |de: usize| {
        s.get(de..de + 2)
            .filter(|t| chiffres(t))?
            .parse::<i32>()
            .ok()
    };
    let (h, m) = (nombre(1)?, nombre(i)?);
    (h <= 14 && m < 60).then_some((signe * (h * 60 + m), i + 2))
}

fn chiffres(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

impl Fuseau {
    /// Valeur de `TZ` : nom de la base IANA, abreviation, `GMT+2` (a l'est) ou
    /// `UTC-3` (a l'est aussi : la forme POSIX compte a l'envers).
    pub fn lire(v: &str) -> Option<Fuseau> {
        let v = v.trim();
        for (prefixe, sens) in [("GMT", 1), ("UTC", -1)] {
            let Some(r) = v.strip_prefix(prefixe) else {
                continue;
            };
            let signe = match r.chars().next() {
                Some('+') => 1,
                Some('-') => -1,
                _ => continue,
            };
            let (h, m) = r[1..].split_once(':').unwrap_or((&r[1..], "0"));
            let (h, m): (i32, i32) = (h.parse().ok()?, m.parse().ok()?);
            return (h <= 14 && m < 60).then_some(Fuseau::Fixe(sens * signe * (h * 60 + m)));
        }
        if let Some((m, _)) = decalage(v).filter(|(_, n)| *n == v.len()) {
            return Some(Fuseau::Fixe(m));
        }
        v.parse()
            .map(Fuseau::Nomme)
            .ok()
            .or_else(|| zone_connue(v).map(Fuseau::Fixe))
    }

    /// Instant d'une heure murale. Une heure sautee au passage a l'heure d'ete
    /// garde le decalage d'hiver.
    pub fn instant(self, d: NaiveDateTime) -> i64 {
        let decale = |minutes: i64| (d - chrono::Duration::minutes(minutes)).and_utc();
        match self {
            Fuseau::Fixe(m) => decale(i64::from(m)).timestamp_millis(),
            Fuseau::Nomme(tz) => match tz.from_local_datetime(&d).earliest() {
                Some(t) => t.timestamp_millis(),
                None => {
                    let avant = d - chrono::Duration::hours(3);
                    let o = tz.offset_from_utc_datetime(&avant).fix().local_minus_utc();
                    decale(i64::from(o / 60)).timestamp_millis()
                }
            },
        }
    }

    /// Comme `instant`, mais une heure qui existe deux fois est la seconde,
    /// comme dans une recherche de Splunk.
    pub fn instant_tardif(self, d: NaiveDateTime) -> i64 {
        let seconde = match self {
            Fuseau::Fixe(_) => None,
            Fuseau::Nomme(tz) => tz.from_local_datetime(&d).latest(),
        };
        seconde.map_or_else(|| self.instant(d), |t| t.timestamp_millis())
    }

    fn jour(self, t: i64) -> Option<NaiveDate> {
        Some(self.date(DateTime::from_timestamp_millis(t)?).date_naive())
    }

    /// L'instant, a l'heure de ce fuseau.
    pub fn date(self, t: DateTime<Utc>) -> DateTime<FixedOffset> {
        let decalage = match self {
            Fuseau::Fixe(m) => FixedOffset::east_opt(m * 60),
            Fuseau::Nomme(tz) => Some(tz.offset_from_utc_datetime(&t.naive_utc()).fix()),
        };
        t.with_timezone(&decalage.unwrap_or(FixedOffset::east_opt(0).expect("decalage nul")))
    }

    /// Abreviation a cet instant (`CEST`). Splunk ecrit `GMT` pour UTC.
    pub fn abreviation(self, t: DateTime<Utc>) -> String {
        let nom = match self {
            Fuseau::Fixe(0) => "GMT".into(),
            Fuseau::Fixe(_) => self.date(t).format("%z").to_string(),
            Fuseau::Nomme(tz) => {
                let o = tz.offset_from_utc_datetime(&t.naive_utc());
                o.abbreviation().unwrap_or_default().to_string()
            }
        };
        if nom == "UTC" {
            "GMT".into()
        } else {
            nom
        }
    }

    /// Plus grande tranche, en millisecondes depuis 1970, qu'aucun debut de
    /// journee ne coupe : un jour en UTC, une heure a Paris.
    pub fn grain(self) -> i64 {
        let pgcd = |mut a: i64, mut b: i64| {
            while b != 0 {
                (a, b) = (b, a % b);
            }
            a
        };
        let mois = (1970..2038).flat_map(|an| (1..=12).map(move |m| (an, m)));
        let decalage = |(an, m)| {
            let t = Utc.with_ymd_and_hms(an, m, 1, 0, 0, 0).single()?;
            Some(i64::from(self.date(t).offset().local_minus_utc()))
        };
        mois.filter_map(decalage)
            .fold(86_400, |g, d| pgcd(g, d.abs()))
            * 1000
    }

    /// Texte que `relire` rend a l'identique, sur une autre machine aussi.
    pub fn ecrire(self) -> String {
        match self {
            Fuseau::Fixe(m) => m.to_string(),
            Fuseau::Nomme(tz) => tz.name().to_string(),
        }
    }

    pub fn relire(s: &str) -> Option<Fuseau> {
        match s.parse() {
            Ok(m) => Some(Fuseau::Fixe(m)),
            Err(_) => s.parse().ok().map(Fuseau::Nomme),
        }
    }

    /// Forme POSIX (`CET-1CEST,M3.5.0,M10.5.0/3`), seule que Splunk accepte
    /// pour une recherche ; `None` si aucune regle ne dit les changements
    /// d'heure de toutes ces annees.
    pub fn posix(self, de: i32, a: i32) -> Option<String> {
        let ecart = |secondes: i32| {
            let (signe, s) = (if secondes < 0 { "-" } else { "" }, secondes.abs());
            let (h, m) = (s / 3600, s % 3600 / 60);
            match m {
                0 => format!("{signe}{h}"),
                _ => format!("{signe}{h}:{m:02}"),
            }
        };
        let nom = |t: DateTime<Utc>| {
            // Beaucoup de fuseaux n'ont pas d'abreviation.
            let brut = match self.abreviation(t) {
                b if b.is_empty() => self.date(t).format("%z").to_string(),
                b => b,
            };
            let brut = brut.strip_suffix("00").unwrap_or(&brut);
            match brut.len() >= 3 && brut.chars().all(|c| c.is_ascii_alphabetic()) {
                true => brut.to_string(),
                false => format!("<{brut}>"),
            }
        };
        // Une courte periode ne dit pas si un jour est le quatrieme ou le
        // dernier du mois.
        let de = de.min(a - 10);
        let mut regles: Vec<Vec<Bascule>> = Vec::new();
        for an in de..=a {
            regles.push(self.bascules(an)?);
        }
        let debut = Utc.with_ymd_and_hms(a, 1, 1, 0, 0, 0).single()?;
        let premier = self.date(debut).offset().local_minus_utc();
        if regles.iter().all(Vec::is_empty) {
            return (premier % 60 == 0).then(|| nom(debut) + &ecart(-premier));
        }
        let fixe = |i: usize| -> Option<Bascule> {
            let l: Option<Vec<&Bascule>> = regles
                .iter()
                .map(|r| r.get(i).filter(|_| r.len() == 2))
                .collect();
            let l = l?;
            let derniere = l.iter().all(|b| b.derniere);
            let semaine = if derniere { 5 } else { l[0].semaine };
            let memes = l.iter().all(|b| {
                (b.mois, b.jour, b.heure, b.avant, b.apres)
                    == (l[0].mois, l[0].jour, l[0].heure, l[0].avant, l[0].apres)
                    && (derniere || (b.semaine == semaine && semaine < 5))
            });
            memes.then(|| Bascule {
                semaine,
                ..l[l.len() - 1].clone()
            })
        };
        let (x, y) = (fixe(0)?, fixe(1)?);
        let (ete, hiver) = if x.apres > x.avant { (x, y) } else { (y, x) };
        if ete.apres != hiver.avant || ete.avant != hiver.apres || ete.apres <= ete.avant {
            return None;
        }
        let regle = |b: &Bascule| {
            let heure = match b.heure {
                7200 => String::new(),
                h => format!("/{}", ecart(h)),
            };
            format!(",M{}.{}.{}{heure}", b.mois, b.semaine, b.jour)
        };
        // Une heure d'ete vaut une heure de plus, sauf mention contraire.
        let avance = match ete.apres - hiver.apres {
            3600 => String::new(),
            _ => ecart(-ete.apres),
        };
        Some(format!(
            "{}{}{}{avance}{}{}",
            nom(hiver.instant),
            ecart(-hiver.apres),
            nom(ete.instant),
            regle(&ete),
            regle(&hiver),
        ))
    }

    /// Changements d'heure d'une annee.
    fn bascules(self, an: i32) -> Option<Vec<Bascule>> {
        let Fuseau::Nomme(_) = self else {
            return Some(Vec::new());
        };
        let decalage = |t: DateTime<Utc>| self.date(t).offset().local_minus_utc();
        let mut out = Vec::new();
        let mut t = Utc.with_ymd_and_hms(an, 1, 1, 0, 0, 0).single()?;
        let fin = Utc.with_ymd_and_hms(an + 1, 1, 1, 0, 0, 0).single()?;
        let pas = chrono::Duration::days(5);
        while t < fin {
            let suivant = (t + pas).min(fin);
            let (avant, apres) = (decalage(t), decalage(suivant));
            if avant != apres {
                let (mut a, mut b) = (t, suivant);
                while b - a > chrono::Duration::minutes(1) {
                    let milieu = a + chrono::Duration::minutes((b - a).num_minutes() / 2);
                    match decalage(milieu) == avant {
                        true => a = milieu,
                        false => b = milieu,
                    }
                }
                let murale = b.naive_utc() + chrono::Duration::seconds(i64::from(avant));
                out.push(Bascule {
                    instant: b,
                    mois: murale.month(),
                    semaine: (murale.day() - 1) / 7 + 1,
                    derniere: (murale + chrono::Duration::days(7)).month() != murale.month(),
                    jour: murale.weekday().num_days_from_sunday(),
                    heure: murale.num_seconds_from_midnight() as i32,
                    avant,
                    apres,
                });
            }
            t = suivant;
        }
        Some(out)
    }

    /// Fuseau demande avec une recherche (`tz`) : un nom, ou la forme POSIX.
    pub fn d_une_recherche(v: &str) -> Option<Fuseau> {
        static FIXE: OnceLock<Regex> = OnceLock::new();
        static A_REGLES: OnceLock<Vec<(String, chrono_tz::Tz)>> = OnceLock::new();
        let v = v.trim().trim_start_matches("TZ=");
        let fixe = FIXE.get_or_init(|| {
            Regex::new(r"^(?:[A-Za-z]{3,}|<[^>]+>)([+-]?)(\d{1,2})(?::(\d\d))?$")
                .expect("expression")
        });
        if let Some(c) = fixe.captures(v) {
            let minutes = |i: usize| c.get(i).map_or(Some(0), |m| m.as_str().parse::<i32>().ok());
            let total = minutes(2)? * 60 + minutes(3)?;
            // La forme POSIX compte vers l'ouest.
            let signe = if &c[1] == "-" { 1 } else { -1 };
            return (total <= 14 * 60).then_some(Fuseau::Fixe(signe * total));
        }
        if !v.contains(',') {
            return Fuseau::lire(v);
        }
        let connus = A_REGLES.get_or_init(|| {
            let an = Utc::now().year();
            let regles = chrono_tz::TZ_VARIANTS.iter().filter_map(|tz| {
                let p = Fuseau::Nomme(*tz).posix(an - 1, an)?;
                p.contains(',').then_some((p, *tz))
            });
            regles.collect()
        });
        let trouve = connus.iter().find(|(p, _)| p == v);
        trouve.map(|(_, tz)| Fuseau::Nomme(*tz))
    }

    /// Fuseau de la machine : la variable `TZ`, sinon celui du systeme.
    fn du_systeme() -> Fuseau {
        if let Some(v) = std::env::var("TZ").ok().filter(|v| !v.trim().is_empty()) {
            match Fuseau::lire(v.trim().trim_start_matches(':')) {
                Some(f) => return f,
                None => tracing::warn!("TZ={v} : fuseau inconnu, celui du systeme est garde"),
            }
        }
        let nom = iana_time_zone::get_timezone().ok();
        nom.and_then(|n| Fuseau::lire(&n)).unwrap_or_else(|| {
            let o = chrono::Local::now().offset().local_minus_utc();
            tracing::warn!("fuseau du systeme sans nom : l'heure d'ete ne sera pas suivie");
            Fuseau::Fixe(o / 60)
        })
    }
}

static SERVEUR: OnceLock<Fuseau> = OnceLock::new();

/// Chaque programme l'appelle a son demarrage. Une bibliotheque ou un test qui
/// ne le fait pas calcule en UTC, quelle que soit la machine.
pub fn adopter_le_fuseau_du_systeme() {
    let f = SERVEUR.get_or_init(Fuseau::du_systeme);
    tracing::debug!("fuseau du serveur : {f:?}");
}

thread_local! {
    /// Fuseau du compte pour qui travaille ce fil.
    static DU_COMPTE: std::cell::Cell<Option<Fuseau>> = const { std::cell::Cell::new(None) };
}

/// Fait un travail a l'heure d'un compte ; `None` : a celle du serveur.
pub fn au_fuseau<T>(f: Option<Fuseau>, faire: impl FnOnce() -> T) -> T {
    /// Remet l'ancien fuseau, meme apres une panique.
    struct Retour(Option<Fuseau>);
    impl Drop for Retour {
        fn drop(&mut self) {
            DU_COMPTE.set(self.0);
        }
    }
    let _retour = Retour(DU_COMPTE.replace(f));
    faire()
}

/// Fuseau du compte en cours, a transmettre aux fils qui l'aident.
pub fn fuseau_du_compte() -> Option<Fuseau> {
    DU_COMPTE.get()
}

/// Fuseau des calculs d'une recherche : celui du compte, sinon du serveur.
pub fn fuseau_courant() -> Fuseau {
    fuseau_du_compte().unwrap_or_else(fuseau_du_serveur)
}

/// Fuseau des dates qui n'en portent pas, a l'indexation.
pub fn fuseau_du_serveur() -> Fuseau {
    SERVEUR.get().copied().unwrap_or(Fuseau::Fixe(0))
}

/// Une date en millisecondes, a l'heure du serveur.
pub fn locale(ms: i64) -> DateTime<FixedOffset> {
    fuseau_du_serveur().date(DateTime::from_timestamp_millis(ms).unwrap_or_default())
}

/// Reglages de `props.conf` qui interpretent une date.
#[derive(Debug, Clone)]
pub struct Reglages {
    pub fuseau: Fuseau,
    /// `TZ_ALIAS`
    pub alias: Vec<(String, Fuseau)>,
    /// `MAX_DAYS_AGO`
    pub jours_avant: i64,
    /// `MAX_DAYS_HENCE`
    pub jours_apres: i64,
}

impl Default for Reglages {
    fn default() -> Self {
        Reglages {
            fuseau: fuseau_du_serveur(),
            alias: Vec::new(),
            jours_avant: 2000,
            jours_apres: 2,
        }
    }
}

/// Ce qu'un texte dit de sa date.
#[derive(Debug, Clone, Default, PartialEq)]
struct Lu {
    /// Annee, absente d'une date syslog.
    an: Option<i32>,
    /// Mois et jour ; absents d'une heure seule.
    jour: Option<(u32, u32)>,
    heure: (u32, u32, u32),
    micros: u32,
    zone: Option<Zone>,
    /// Secondes et microsecondes depuis 1970, a la place du reste.
    epoque: Option<(i64, u32)>,
}

#[derive(Debug, Clone, PartialEq)]
enum Zone {
    Minutes(i32),
    Nom(String),
}

/// Resultat de la recherche d'une date.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Trouve {
    Rien,
    /// Une heure sans jour : elle ne commence pas un evenement.
    Heure(i64),
    Date(i64),
    /// Date trop ancienne ou trop future, avec l'heure seule qu'elle porte.
    HorsLimites(Option<i64>),
}

impl Lu {
    /// `reference` est la date du fichier, ou l'heure de reception ;
    /// `precedent` celle du dernier evenement date de la meme source.
    fn resoudre(&self, r: &Reglages, reference: i64, precedent: Option<i64>) -> Trouve {
        const JOUR: i64 = 86_400_000;
        let limites = |t: i64| {
            if t < reference - r.jours_avant * JOUR || t > reference + r.jours_apres * JOUR {
                None
            } else {
                Some(t)
            }
        };
        if let Some((s, micros)) = self.epoque {
            let t = s * 1000 + i64::from(micros / 1000);
            return limites(t).map_or(Trouve::HorsLimites(None), Trouve::Date);
        }
        let fuseau = match &self.zone {
            Some(Zone::Minutes(m)) => Fuseau::Fixe(*m),
            Some(Zone::Nom(n)) => r
                .alias
                .iter()
                .find(|(a, _)| a == n)
                .map(|(_, f)| *f)
                .or_else(|| zone_connue(n).map(Fuseau::Fixe))
                .unwrap_or(r.fuseau),
            None => r.fuseau,
        };
        let (h, m, s) = self.heure;
        let instant = |d: NaiveDate| {
            let t = d.and_hms_micro_opt(h, m, s.min(59), self.micros)?;
            Some(fuseau.instant(t))
        };
        let heure_seule = || {
            let jour = fuseau.jour(precedent.unwrap_or(reference))?;
            instant(jour)
        };
        let Some((mois, j)) = self.jour else {
            return heure_seule().map_or(Trouve::Rien, Trouve::Heure);
        };
        let le = |an: i32| NaiveDate::from_ymd_opt(an, mois, j).and_then(instant);
        let t = match self.an {
            Some(an) => le(an),
            // Sans annee : celle qui n'est pas dans le futur.
            None => fuseau.jour(reference).and_then(|d| {
                le(d.year())
                    .filter(|t| *t <= reference + r.jours_apres * JOUR)
                    .or_else(|| le(d.year() - 1))
            }),
        };
        match t {
            None => Trouve::Rien,
            Some(t) => match limites(t) {
                Some(t) => Trouve::Date(t),
                None => Trouve::HorsLimites(heure_seule()),
            },
        }
    }
}

const MOIS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const JOURS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// Rang d'un nom anglais, entier ou abrege, et octets lus.
fn nom(s: &str, liste: &[&str]) -> Option<(u32, usize)> {
    let mot = s.find(|c: char| !c.is_alphabetic()).unwrap_or(s.len());
    let debut = s.get(..3)?.to_ascii_lowercase();
    let i = liste.iter().position(|m| *m == debut)?;
    Some((i as u32 + 1, mot))
}

/// Microsecondes d'une fraction de seconde ; au-dela, elle est tronquee.
fn micros(fraction: &str) -> u32 {
    let six: String = fraction.chars().chain("000000".chars()).take(6).collect();
    six.parse().unwrap_or(0)
}

/// Epoque en secondes, millisecondes ou microsecondes.
fn epoque(entier: &str, fraction: &str) -> Option<(i64, u32)> {
    if !matches!(entier.len(), 9 | 10 | 13 | 16) {
        return None;
    }
    let (s, reste) = entier.split_at(entier.len().min(10));
    let reste = if reste.is_empty() { fraction } else { reste };
    Some((s.parse().ok()?, micros(reste)))
}

/// Lit une date au debut d'un texte selon un format `strptime`.
fn selon_format(texte: &str, format: &str) -> Option<Lu> {
    let mut r = texte.trim_start();
    let mut lu = Lu::default();
    let mut apres_midi = None;
    let mut it = format.chars().peekable();
    fn entier<'a>(r: &mut &'a str, max: usize) -> Option<&'a str> {
        let n = r.bytes().take(max).take_while(u8::is_ascii_digit).count();
        let (a, b) = r.split_at(n);
        *r = b;
        (n > 0).then_some(a)
    }
    let (mut mois, mut jour) = (None, None);
    while let Some(c) = it.next() {
        if c.is_whitespace() {
            r = r.trim_start();
            continue;
        }
        if c != '%' {
            r = r.strip_prefix(c)?;
            continue;
        }
        let mut code = it.next()?;
        let mut largeur = 9;
        while matches!(code, ':' | 'E' | 'O' | '-') || code.is_ascii_digit() {
            if let Some(n) = code.to_digit(10) {
                largeur = n as usize;
            }
            code = it.next()?;
        }
        if !matches!(code, 'N' | 'Q' | 'q' | 'f' | '%') {
            r = r.trim_start();
        }
        let nombre = |r: &mut &str, max: usize| entier(r, max)?.parse::<u32>().ok();
        match code {
            'Y' => lu.an = Some(nombre(&mut r, 4)? as i32),
            'y' => {
                let a = nombre(&mut r, 2)? as i32;
                lu.an = Some(a + if a < 69 { 2000 } else { 1900 });
            }
            'm' => mois = Some(nombre(&mut r, 2)?),
            'd' | 'e' => jour = Some(nombre(&mut r, 2)?),
            'b' | 'B' | 'h' => {
                let (m, n) = nom(r, &MOIS)?;
                (mois, r) = (Some(m), &r[n..]);
            }
            'a' | 'A' => r = &r[nom(r, &JOURS)?.1..],
            'j' => {
                let d = NaiveDate::from_yo_opt(lu.an?, nombre(&mut r, 3)?)?;
                (mois, jour) = (Some(d.month()), Some(d.day()));
            }
            'H' | 'k' | 'I' | 'l' => lu.heure.0 = nombre(&mut r, 2)?,
            'M' => lu.heure.1 = nombre(&mut r, 2)?,
            'S' => lu.heure.2 = nombre(&mut r, 2)?,
            'N' | 'Q' | 'q' | 'f' => {
                lu.micros = micros(entier(&mut r, largeur)?);
                if let Some(e) = &mut lu.epoque {
                    e.1 = lu.micros;
                }
            }
            'p' | 'P' => {
                apres_midi = Some(match r.get(..2)?.to_ascii_lowercase().as_str() {
                    "pm" => true,
                    "am" => false,
                    _ => return None,
                });
                r = &r[2..];
            }
            's' => lu.epoque = Some((entier(&mut r, 10)?.parse().ok()?, 0)),
            'z' | 'Z' => {
                if let Some((m, n)) = decalage(r) {
                    (lu.zone, r) = (Some(Zone::Minutes(m)), &r[n..]);
                } else {
                    let n = r.bytes().take_while(u8::is_ascii_alphabetic).count();
                    if n == 0 {
                        return None;
                    }
                    (lu.zone, r) = (Some(Zone::Nom(r[..n].to_string())), &r[n..]);
                }
            }
            '%' => r = r.strip_prefix('%')?,
            _ => return None,
        }
    }
    if let Some(pm) = apres_midi {
        lu.heure.0 = lu.heure.0 % 12 + if pm { 12 } else { 0 };
    }
    lu.jour = match (mois, jour) {
        (None, None) => None,
        (m, j) => Some((m.unwrap_or(1), j.unwrap_or(1))),
    };
    Some(lu)
}

/// Developpe les raccourcis d'un `TIME_FORMAT`.
pub fn format(f: &str) -> String {
    [
        ("%F", "%Y-%m-%d"),
        ("%T", "%H:%M:%S"),
        ("%D", "%m/%d/%y"),
        ("%R", "%H:%M"),
        ("%r", "%I:%M:%S %p"),
        ("%c", "%a %b %d %H:%M:%S %Y"),
    ]
    .iter()
    .fold(f.to_string(), |f, (court, long)| f.replace(court, long))
}

/// Une date qui finit la ou l'heure commence, ou qui la suit.
struct Motifs {
    avant: Regex,
    apres: Regex,
    compacte: Regex,
    points: Regex,
    heure: Regex,
}

fn motifs() -> &'static Motifs {
    static M: OnceLock<Motifs> = OnceLock::new();
    M.get_or_init(|| {
        let mois = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[[:alpha:]]*\.?";
        // Annee en tete, trois nombres, jour mois annee, mois jour annee.
        let date = format!(
            r"(?:(?P<a1>(?:19|20)\d\d)(?:[-/. ](?:(?P<m1>\d\d?)|(?P<n1>{mois}))[-/. ](?P<j1>\d\d?)|(?P<m5>\d\d)(?P<j5>\d\d))|(?P<x>\d\d?)[-/.](?P<y>\d\d?)[-/.](?P<a2>(?:19|20)\d\d|\d\d)|(?P<j3>\d\d?)[-/ ]?(?P<n3>{mois})(?:[-/ ,]{{1,2}}(?P<a3>(?:19|20)\d\d))?|(?P<n4>{mois})\s{{1,2}}(?P<j4>\d\d?)(?:,?\s(?P<a4>(?:19|20)\d\d))?)"
        );
        let r = |m: &str| Regex::new(&format!("(?i){m}")).expect("motif valide");
        Motifs {
            avant: r(&format!(r"(?:^|[^[:alnum:]]){date}(?:[ T:,-]|[ ,;|\]][^\d]{{1,20}})$")),
            apres: r(&format!(r"^[ ,]{{1,2}}{date}(?:[^[:alnum:]]|$)")),
            compacte: r(r"^((?:19|20)\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)$"),
            points: r(&format!(
                r"(?:^|[^[:alnum:]]){date}[-T ](?P<h>\d\d)\.(?P<mi>\d\d)\.(?P<se>\d\d)(?:\.(?P<f>\d+))?"
            )),
            heure: r(
                r"^(?P<h>\d\d?):(?P<mi>\d\d)(?::(?P<se>\d\d)(?:[.,:](?P<f>\d{1,9}))?)?(?:\s?(?P<ap>[ap]m)\b)?",
            ),
        }
    })
}

/// Date d'une capture de `Motifs` : annee, mois et jour plausibles.
fn date_lue(c: &regex::Captures) -> Option<(Option<i32>, (u32, u32))> {
    let t = |n: &str| c.name(n).map(|m| m.as_str());
    let n = |n: &str| t(n).and_then(|v| v.parse::<u32>().ok());
    let du_nom = |n: &str| t(n).and_then(|v| nom(v, &MOIS)).map(|(m, _)| m);
    let annee = |a: u32| match a {
        0..=68 => a as i32 + 2000,
        69..=99 => a as i32 + 1900,
        _ => a as i32,
    };
    let (an, mois, jour) = if let Some(a) = n("a1") {
        let mois = n("m1").or_else(|| n("m5")).or_else(|| du_nom("n1"))?;
        (Some(a), mois, n("j1").or_else(|| n("j5"))?)
    } else if let Some(x) = n("x") {
        // `05/06` est le 6 mai ; `26/12` ne peut etre que le 26 decembre.
        let y = n("y")?;
        let (m, j) = if x > 12 { (y, x) } else { (x, y) };
        (n("a2"), m, j)
    } else if let Some(j) = n("j3") {
        (n("a3"), du_nom("n3")?, j)
    } else {
        (n("a4"), du_nom("n4")?, n("j4")?)
    };
    ((1..=12).contains(&mois) && (1..=31).contains(&jour)).then_some((an.map(annee), (mois, jour)))
}

/// Heure au debut d'un texte, avec son fuseau, et octets lus.
fn heure_lue(s: &str) -> Option<(Lu, usize)> {
    let c = motifs().heure.captures(s)?;
    let n = |n: &str| {
        c.name(n)
            .map_or(Some(0), |m| m.as_str().parse::<u32>().ok())
    };
    let (mut h, m, sec) = (n("h")?, n("mi")?, n("se")?);
    if h > 23 || m > 59 || sec > 60 {
        return None;
    }
    if let Some(ap) = c.name("ap") {
        let pm = ap.as_str().eq_ignore_ascii_case("pm");
        if (1..=12).contains(&h) {
            h = h % 12 + if pm { 12 } else { 0 };
        }
    }
    let mut fin = c.get(0)?.end();
    let mut lu = Lu {
        heure: (h, m, sec),
        micros: c.name("f").map_or(0, |f| micros(f.as_str())),
        ..Default::default()
    };
    // Le fuseau ne suit qu'une heure complete.
    if c.name("se").is_some() {
        let reste = &s[fin..];
        let r = reste.strip_prefix(' ').unwrap_or(reste);
        let blanc = reste.len() - r.len();
        let gmt = r.strip_prefix("GMT").and_then(|r| {
            let n = 1 + r.get(1..)?.bytes().take_while(u8::is_ascii_digit).count();
            match Fuseau::lire(&format!("GMT{}", &r[..n]))? {
                Fuseau::Fixe(m) if n > 1 => Some((m, n + 3)),
                _ => None,
            }
        });
        if let Some((m, n)) = decalage(r).or(gmt) {
            lu.zone = Some(Zone::Minutes(m));
            fin += blanc + n;
        } else {
            let n = r.bytes().take_while(u8::is_ascii_uppercase).count();
            let seul = !r[n..].starts_with(|c: char| c.is_alphanumeric() || c == '_');
            if (1..=5).contains(&n) && seul {
                lu.zone = Some(Zone::Nom(r[..n].to_string()));
                fin += blanc + n;
            }
        }
    }
    Some((lu, fin))
}

/// Suites de chiffres d'un texte : bornes.
fn nombres(s: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let b = s.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < b.len() && !b[i].is_ascii_digit() {
            i += 1;
        }
        let debut = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        (i > debut).then_some((debut, i))
    })
}

/// Cherche une date sous une forme courante.
fn chercher(s: &str) -> Option<Lu> {
    let m = motifs();
    let mut seule: Option<Lu> = None;
    let mut instant: Option<Lu> = None;
    let mut fin_heure = 0;
    let mut rejetee = None;
    for (debut, fin) in nombres(s) {
        let n = fin - debut;
        if debut < fin_heure {
            continue;
        }
        if n <= 2 && s[fin..].starts_with(':') {
            let Some((mut lu, lus)) = heure_lue(&s[debut..]) else {
                // `24:00:00` se lit `00:00`, le meme jour.
                rejetee = rejetee.or(Some(debut));
                continue;
            };
            let depart = rejetee.take().unwrap_or(debut);
            fin_heure = debut + lus;
            // La date peut etre separee de l'heure par quelques mots.
            let mut de = depart.saturating_sub(48);
            while !s.is_char_boundary(de) {
                de += 1;
            }
            let avant = m.avant.captures(&s[de..depart]);
            let apres = || m.apres.captures(&s[fin_heure..]);
            if let Some((an, jour)) = avant.as_ref().and_then(date_lue) {
                lu.jour = Some(jour);
                // `Sat Dec 26 10:00:01 2026`
                let suit = || {
                    let a = s.get(fin_heure + 1..fin_heure + 5)?;
                    let bord = !s[fin_heure + 5..].starts_with(|c: char| c.is_ascii_digit());
                    (s[fin_heure..].starts_with(' ')
                        && chiffres(a)
                        && (a.starts_with("19") || a.starts_with("20"))
                        && bord)
                        .then(|| a.parse().ok())?
                };
                lu.an = an.or_else(suit);
                return Some(lu);
            }
            if let Some((an, jour)) = apres().as_ref().and_then(date_lue) {
                (lu.an, lu.jour) = (an, Some(jour));
                return Some(lu);
            }
            seule = seule.or(Some(lu));
        } else if n == 14 {
            if let Some(c) = m.compacte.captures(&s[debut..fin]) {
                let v = |i: usize| c[i].parse::<u32>().unwrap_or(0);
                if (1..=12).contains(&v(2)) && (1..=31).contains(&v(3)) && v(4) < 24 {
                    return Some(Lu {
                        an: Some(v(1) as i32),
                        jour: Some((v(2), v(3))),
                        heure: (v(4), v(5), v(6)),
                        ..Default::default()
                    });
                }
            }
        } else if instant.is_none() && matches!(n, 10 | 13 | 16) && s[debut..].starts_with('1') {
            instant = epoque_isolee(s, debut, fin);
        }
    }
    if seule.is_none() && instant.is_none() && s.contains('.') {
        // `2026-12-26-10.00.01.123456`
        if let Some(c) = m.points.captures(s) {
            let v = |n: &str| c.name(n).and_then(|m| m.as_str().parse::<u32>().ok());
            let (an, jour) = date_lue(&c)?;
            return Some(Lu {
                an,
                jour: Some(jour),
                heure: (v("h")?, v("mi")?, v("se")?),
                micros: c.name("f").map_or(0, |f| micros(f.as_str())),
                ..Default::default()
            });
        }
    }
    instant.or(seule)
}

/// Une epoque ne compte que si rien ne la prolonge.
fn epoque_isolee(s: &str, debut: usize, fin: usize) -> Option<Lu> {
    let avant = s[..debut].chars().next_back();
    if avant.is_some_and(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':')) {
        return None;
    }
    let mut suite = &s[fin..];
    let mut fraction = "";
    if let Some(r) = suite.strip_prefix('.').filter(|_| fin - debut == 10) {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        if n > 0 {
            (fraction, suite) = r.split_at(n);
        }
    }
    if suite.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some(Lu {
        epoque: epoque(&s[debut..fin], fraction),
        ..Default::default()
    })
}

/// Cherche la date d'un texte, selon `format` puis sous une forme courante.
pub fn extraire(
    texte: &str,
    format: Option<&str>,
    r: &Reglages,
    reference: i64,
    precedent: Option<i64>,
) -> Trouve {
    if let Some(lu) = format.and_then(|f| selon_format(texte, f)) {
        return match lu.resoudre(r, reference, precedent) {
            Trouve::Heure(t) => Trouve::Date(t),
            // Une date decrite mais impossible n'est pas cherchee ailleurs.
            Trouve::HorsLimites(_) => Trouve::HorsLimites(None),
            t => t,
        };
    }
    chercher(texte).map_or(Trouve::Rien, |lu| lu.resoudre(r, reference, precedent))
}

/// Une date ecrite seule : epoque, ISO 8601 ou Apache.
pub fn parse_timestamp(texte: &str) -> Option<i64> {
    let t = texte.trim();
    let nombre = t.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if let Some(v) = t.parse::<f64>().ok().filter(|_| nombre) {
        // 13 chiffres sont des millisecondes.
        let ms = if v > 100_000_000_000.0 { v } else { v * 1000.0 };
        return Some(ms.round() as i64);
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(t) {
        return Some(d.timestamp_millis());
    }
    if let Ok(d) = DateTime::parse_from_str(t, "%d/%b/%Y:%H:%M:%S%.f %z") {
        return Some(d.timestamp_millis());
    }
    [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%d/%b/%Y:%H:%M:%S%.f",
    ]
    .iter()
    .find_map(|f| NaiveDateTime::parse_from_str(t, f).ok())
    .map(|d| fuseau_courant().instant(d))
}

/// Heure de reception, en millisecondes.
pub fn now_millis() -> i64 {
    Utc::now().timestamp_millis()
}

/// Date d'un message syslog : `Dec 26 10:00:01`.
pub fn syslog(t: i64) -> String {
    locale(t).format("%b %e %H:%M:%S").to_string()
}

/// Le texte commence-t-il par une date complete ?
pub fn commence_par_une_date(debut: &str) -> bool {
    static M: OnceLock<Regex> = OnceLock::new();
    M.get_or_init(|| {
        Regex::new(r"^(?:[A-Z][a-z]{2} [ \d]\d (?:\d{4} )?|\d{4}-\d\d-\d\d[T ])\d\d:\d\d:\d\d")
            .expect("motif valide")
    })
    .is_match(debut)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_fuseau_s_ecrit_et_se_relit_en_posix() {
        for (nom, attendu) in [
            ("UTC", "GMT0"),
            ("Europe/Paris", "CET-1CEST,M3.5.0,M10.5.0/3"),
            ("America/New_York", "EST5EDT,M3.2.0,M11.1.0"),
            ("Australia/Sydney", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
            ("Asia/Tokyo", "JST-9"),
            ("Asia/Kolkata", "IST-5:30"),
            ("America/Sao_Paulo", "<-03>3"),
            (
                "Australia/Lord_Howe",
                "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",
            ),
        ] {
            let f = Fuseau::Nomme(nom.parse().unwrap());
            let de = if nom == "America/Sao_Paulo" {
                2020
            } else {
                2015
            };
            let p = f.posix(de, 2036);
            assert_eq!(p.as_deref(), Some(attendu), "{nom}");
            let relu = Fuseau::d_une_recherche(attendu).unwrap();
            for t in [1_767_000_000, 1_782_000_000, 1_792_889_999, 1_792_890_001] {
                let t = DateTime::from_timestamp(t, 0).unwrap();
                assert_eq!(f.date(t), relu.date(t), "{nom}");
            }
        }
        assert_eq!(
            Fuseau::Fixe(210).posix(2026, 2026).as_deref(),
            Some("<+0330>-3:30")
        );
        // Le Maroc change d'heure autour du ramadan : aucune regle ne le dit.
        assert_eq!(
            Fuseau::Nomme("Africa/Casablanca".parse().unwrap()).posix(2020, 2026),
            None
        );
        assert_eq!(
            Fuseau::d_une_recherche("TZ=XYZ+3"),
            Some(Fuseau::Fixe(-180))
        );
        assert_eq!(Fuseau::d_une_recherche("n'importe quoi"), None);
    }

    /// 2026-12-27T21:00:00Z, date des releves.
    const REF: i64 = 1_798_405_200_000;

    fn lire(texte: &str, r: &Reglages) -> String {
        let iso = |t: i64| {
            let d = DateTime::from_timestamp_millis(t).unwrap();
            d.format("%Y-%m-%dT%H:%M:%S%.3f").to_string()
        };
        match extraire(texte, None, r, REF, None) {
            Trouve::Rien => "-".into(),
            Trouve::Heure(t) => format!("heure {}", iso(t)),
            Trouve::Date(t) => iso(t),
            Trouve::HorsLimites(_) => "hors limites".into(),
        }
    }

    // Releve sur Splunk 10.9 (`/services/indexing/preview`).
    #[test]
    fn les_formes_courantes_sont_celles_de_splunk() {
        let dix = "2026-12-26T10:00:01.000";
        let cas = [
            ("2026-12-26 10:00:01 x", dix),
            ("2026-12-26T10:00:01.123Z x", "2026-12-26T10:00:01.123"),
            (
                "2026-12-26T10:00:01.123456+02:00 x",
                "2026-12-26T08:00:01.123",
            ),
            ("2026-12-26 10:00:01,250 x", "2026-12-26T10:00:01.250"),
            ("2026-12-26 10:00:01:250 x", "2026-12-26T10:00:01.250"),
            ("2026-12-26 10:00:01 +0200 x", "2026-12-26T08:00:01.000"),
            ("2026-12-26 10:00:01 CET x", "2026-12-26T09:00:01.000"),
            ("2026-12-26 10:00:01 EST x", "2026-12-26T15:00:01.000"),
            ("2026-12-26 10:00:01 GMT+1 x", "2026-12-26T09:00:01.000"),
            ("2026-12-26 10:00:01 (CET) x", dix),
            ("2026-12-26 10:00:01 pid 1234 -0500 x", dix),
            ("2026/12/26 10:00:01 x", dix),
            ("2026.12.26 10:00:01 x", dix),
            ("26/12/2026 10:00:01 x", dix),
            ("12/26/2026 10:00:01 PM x", "2026-12-26T22:00:01.000"),
            ("12/26/26 10:00:01 x", dix),
            ("05/06/2026 10:00:01 x", "2026-05-06T10:00:01.000"),
            ("26.12.2026 10:00:01 x", dix),
            ("26-12-2026 10:00:01 x", dix),
            ("26 Dec 2026 10:00:01 x", dix),
            ("26/Dec/2026 10:00:01 x", dix),
            ("26-Dec-2026 10:00:01.123 x", "2026-12-26T10:00:01.123"),
            ("2026-Dec-26 10:00:01 x", dix),
            ("Dec 26, 2026 10:00:01 AM x", dix),
            ("December 26 2026 10:00:01 x", dix),
            ("Sat Dec 26 10:00:01 2026 x", dix),
            (
                "[Sat Dec 26 10:00:01.123456 2026] [error] x",
                "2026-12-26T10:00:01.123",
            ),
            (
                "Sat, 26 Dec 2026 10:00:01 -0500 x",
                "2026-12-26T15:00:01.000",
            ),
            ("samedi 26 decembre 2026 10:00:01 x", dix),
            ("Dec 26 10:00:01 host app: x", dix),
            ("Dec  6 10:00:01 host app: x", "2026-12-06T10:00:01.000"),
            ("Dec 30 10:00:01 x", "2025-12-30T10:00:01.000"),
            ("<34>Dec 26 10:00:01 host x", dix),
            (
                "<34>1 2026-12-26T10:00:01.003Z h a - - - x",
                "2026-12-26T10:00:01.003",
            ),
            (
                r#"1.2.3.4 - - [26/Dec/2026:10:00:01 +0100] "GET /" 200"#,
                "2026-12-26T09:00:01.000",
            ),
            ("20261226 10:00:01 x", dix),
            ("20261226100001 x", dix),
            ("20261226T100001 x", "-"),
            ("2026-12-26-10.00.01.123456 x", "2026-12-26T10:00:01.123"),
            ("2026-9-5 9:05:03 x", "2026-09-05T09:05:03.000"),
            ("2026-12-26 10:00 x", "2026-12-26T10:00:00.000"),
            ("8/9/26 10:00 x", "2026-08-09T10:00:00.000"),
            ("10:00:01 26/12/2026 x", dix),
            ("10:00:01.250 2026-12-26 x", "2026-12-26T10:00:01.250"),
            ("Date: 2026-12-26, Time: 10:00:01 x", dix),
            ("2026-12-26 a 10:00:01 x", dix),
            (
                r#"{"time":"2026-12-26T10:00:01.5Z","a":1}"#,
                "2026-12-26T10:00:01.500",
            ),
            ("2026-12-26 10:00:60 x", "2026-12-26T10:00:59.000"),
            ("2026-12-26 24:00:00 x", "2026-12-26T00:00:00.000"),
            ("2026-12-26 25:00:01 x", "2026-12-26T00:01:00.000"),
            // Une heure seule prend le jour du dernier evenement, ou le jour meme.
            ("10:00:01 x", "heure 2026-12-27T10:00:01.000"),
            ("port 10:20 x", "heure 2026-12-27T10:20:00.000"),
            ("2026-13-26 10:00:01 x", "heure 2026-12-27T10:00:01.000"),
            ("2026-12-26_10:00:01 x", "heure 2026-12-27T10:00:01.000"),
            ("2026-360 10:00:01 x", "heure 2026-12-27T10:00:01.000"),
            // Un jour seul ne suffit pas.
            ("2026-12-26 x", "-"),
            ("x 192.168.10.12 no date", "-"),
            ("version 10.2.3 build 2026", "-"),
            // Epoques.
            ("1798279201 x", dix),
            ("1798279201.250 x", "2026-12-26T10:00:01.250"),
            ("id 1798279201123 a", "2026-12-26T10:00:01.123"),
            ("1798279201250000 x", "2026-12-26T10:00:01.250"),
            ("a=1798279201 x", dix),
            (r#"{"t":"1798279201"}"#, dix),
            (r#"{"t": 1798279201, "a":1}"#, dix),
            ("x,1798279201,y", dix),
            ("a:1798279201 x", "-"),
            ("user 5551234567 a", "-"),
            // MAX_DAYS_AGO et MAX_DAYS_HENCE.
            ("2001-01-01 00:00:00 x", "hors limites"),
            ("2026-12-30 00:00:00 x", "hors limites"),
            ("2026-12-28 00:00:00 x", "2026-12-28T00:00:00.000"),
        ];
        for (texte, attendu) in cas {
            assert_eq!(lire(texte, &Reglages::default()), attendu, "{texte}");
        }
    }

    #[test]
    fn le_fuseau_vient_du_texte_puis_de_tz() {
        let avec = |tz: &str| Reglages {
            fuseau: Fuseau::lire(tz).unwrap(),
            alias: vec![("AST".into(), Fuseau::lire("GMT+3:00").unwrap())],
            ..Default::default()
        };
        let cas = [
            ("UTC-3", "2026-07-26 10:00:01 x", "2026-07-26T07:00:01.000"),
            ("GMT+2", "2026-07-26 10:00:01 x", "2026-07-26T08:00:01.000"),
            (
                "EST5EDT",
                "2026-07-26 10:00:01 x",
                "2026-07-26T14:00:01.000",
            ),
            (
                "EST5EDT",
                "2026-07-26 10:00:01 +0000 x",
                "2026-07-26T10:00:01.000",
            ),
            (
                "UTC",
                "2026-07-26 10:00:01 AST x",
                "2026-07-26T07:00:01.000",
            ),
            // Noms IANA : le Splunk de reference n'a pas leur base, ces cas
            // suivent la documentation.
            (
                "Europe/Paris",
                "2026-07-26 10:00:01 x",
                "2026-07-26T08:00:01.000",
            ),
            (
                "Europe/Paris",
                "2026-12-26 10:00:01 x",
                "2026-12-26T09:00:01.000",
            ),
            (
                "Europe/Paris",
                "2026-03-29 02:30:00 x",
                "2026-03-29T01:30:00.000",
            ),
            ("Europe/Paris", "1798279201 x", "2026-12-26T10:00:01.000"),
        ];
        for (tz, texte, attendu) in cas {
            assert_eq!(lire(texte, &avec(tz)), attendu, "{tz} {texte}");
        }
        assert_eq!(Fuseau::lire("Nulle/Part"), None);
    }

    #[test]
    fn time_format_decrit_le_debut_du_texte() {
        let lire = |f: &str, texte: &str| {
            let r = Reglages::default();
            match extraire(texte, Some(&format(f)), &r, REF, None) {
                Trouve::Date(t) => t - 1_798_279_201_000,
                t => panic!("{f} : {t:?}"),
            }
        };
        for (f, texte, ecart) in [
            ("%d/%m/%Y %H:%M:%S", "26/12/2026 10:00:01 x", 0),
            ("%Y-%m-%d %H:%M:%S.%6N", "2026-12-26 10:00:01.123456 x", 123),
            ("%Y-%m-%d %H:%M:%S.%3N", "2026-12-26 10:00:01.5 x", 500),
            (
                "%Y-%m-%d %H:%M:%S,%3N %z",
                "2026-12-26 10:00:01,123 +0200 x",
                -7_199_877,
            ),
            (
                "%Y-%m-%d %H:%M:%S %Z",
                "2026-12-26 10:00:01 CET x",
                -3_600_000,
            ),
            ("%Y-%m-%dT%H:%M:%S%Z", "2026-12-26T10:00:01Z x", 0),
            (
                "%Y-%m-%dT%H:%M:%S%:z",
                "2026-12-26T10:00:01+02:00 x",
                -7_200_000,
            ),
            ("%s", "1798279201 x", 0),
            ("%s.%3N", "1798279201.250 x", 250),
            ("%s%3N", "1798279201250 x", 250),
            (
                "%d %b %Y %I:%M:%S %p",
                "26 Dec 2026 10:00:01 PM x",
                43_200_000,
            ),
            ("%H:%M:%S", "10:00:01 x", 86_400_000),
            ("%Y-%m-%d", "2026-12-26 x", -36_001_000),
            ("%b %d %H:%M:%S", "Dec 26 10:00:01 x", 0),
            ("%F %T.%f", "  2026-12-26 10:00:01.123 x", 123),
            // Un format qui ne convient pas laisse chercher les formes courantes.
            ("%d/%m/%Y", "avant 2026-12-26 10:00:01 x", 0),
        ] {
            assert_eq!(lire(f, texte), ecart, "{f} : {texte}");
        }
        // Sauf si la date qu'il lit est impossible.
        let r = Reglages::default();
        let t = extraire(
            "2001-12-26 10:00:01",
            Some("%Y-%m-%d %H:%M:%S"),
            &r,
            REF,
            None,
        );
        assert_eq!(t, Trouve::HorsLimites(None));
    }

    #[test]
    fn un_texte_quelconque_ne_fait_pas_paniquer() {
        for t in [
            "é10:00:01é",
            "1é:2",
            "+é",
            "10:00:01 +é",
            "é 10:00:01 GMT+é",
            "Dé 26 10:00:01",
            ":",
            "10:00:01 20é6",
        ] {
            let _ = lire(t, &Reglages::default());
            let _ = extraire(
                t,
                Some("%b %d %a %z %p %s%3N"),
                &Reglages::default(),
                REF,
                None,
            );
        }
    }
}

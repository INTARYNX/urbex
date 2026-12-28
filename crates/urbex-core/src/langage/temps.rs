//! Dates : `strftime`, `strptime`, decalages (`-1d@d`) et largeurs de seau.
//! Les instants sont en secondes depuis 1970 ; jours, semaines et mois suivent
//! l'heure du compte, ou du serveur, changements d'heure compris.

use crate::time::{fuseau_courant, now_millis};
use chrono::{
    DateTime, Datelike, Duration, FixedOffset, Months, NaiveDate, NaiveDateTime, Timelike, Utc,
};

fn utc(t: f64) -> Option<DateTime<Utc>> {
    let s = t.floor();
    let nanos = (((t - s) * 1e6).round() * 1e3).min(999_999_999.0) as u32;
    DateTime::from_timestamp(s as i64, nanos)
}

/// L'instant, a l'heure de la recherche.
pub fn date(t: f64) -> Option<DateTime<FixedOffset>> {
    utc(t).map(|d| fuseau_courant().date(d))
}

/// Instant ou commence un jour ; 1 h quand le changement d'heure saute minuit.
fn minuit(j: NaiveDate) -> f64 {
    let t = j.and_time(chrono::NaiveTime::MIN);
    (fuseau_courant().instant(t) / 1000) as f64
}

/// Meme heure murale, un autre jour. Le debut d'un jour donne un debut de jour.
fn autre_jour(t: f64, vers: impl Fn(NaiveDate) -> Option<NaiveDate>) -> f64 {
    let Some(d) = date(t.floor()) else { return t };
    let Some(j) = vers(d.date_naive()) else {
        return t;
    };
    if minuit(d.date_naive()) == t {
        return minuit(j);
    }
    let ms = fuseau_courant().instant_tardif(NaiveDateTime::new(j, d.time()));
    (ms / 1000) as f64 + (t - t.floor())
}

pub fn decaler_jours(t: f64, n: i64) -> f64 {
    autre_jour(t, |j| j.checked_add_signed(Duration::try_days(n)?))
}

pub fn maintenant() -> f64 {
    now_millis().div_euclid(1000) as f64
}

/// `2026-12-20T10:00:00.000+00:00`, forme de `_time` dans les resultats.
pub fn iso(t: f64) -> String {
    let ms = (t * 1000.0).floor() as i64;
    // 1797806767.1 n'est pas representable : l'arrondi au dix-millieme de
    // milliseconde evite d'afficher .099.
    let ms = if (t * 1000.0 - ms as f64) > 0.999 {
        ms + 1
    } else {
        ms
    };
    DateTime::from_timestamp_millis(ms)
        .map(|d| fuseau_courant().date(d))
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, false))
        .unwrap_or_default()
}

pub fn strftime(t: f64, format: &str) -> Option<String> {
    let d = date(t)?;
    let micros = d.nanosecond() / 1000;
    let mut s = String::new();
    let mut it = format.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            s.push(c);
            continue;
        }
        let Some(code) = it.next() else {
            s.push('%');
            break;
        };
        let h12 = (d.hour() + 11) % 12 + 1;
        match code {
            'Y' => s += &d.year().to_string(),
            'y' => s += &format!("{:02}", d.year().rem_euclid(100)),
            'C' => s += &format!("{:02}", d.year() / 100),
            'm' => s += &format!("{:02}", d.month()),
            'd' => s += &format!("{:02}", d.day()),
            'e' => s += &format!("{:2}", d.day()),
            'H' => s += &format!("{:02}", d.hour()),
            'k' => s += &format!("{:2}", d.hour()),
            'I' => s += &format!("{h12:02}"),
            'l' => s += &format!("{h12:2}"),
            'M' => s += &format!("{:02}", d.minute()),
            'S' => s += &format!("{:02}", d.second()),
            'p' => s += if d.hour() < 12 { "AM" } else { "PM" },
            'P' => s += if d.hour() < 12 { "am" } else { "pm" },
            's' => s += &(t.floor() as i64).to_string(),
            'Q' => s += &format!("{:03}", micros / 1000),
            'q' => s += &format!("{micros:06}"),
            'N' => s += &format!("{:09}", micros * 1000),
            'z' => s += &d.format("%z").to_string(),
            'Z' => s += &fuseau_courant().abreviation(utc(t)?),
            ':' if it.clone().take(2).eq([':', 'z']) => {
                it.nth(1);
                s += &d.format("%::z").to_string();
            }
            ':' if it.peek() == Some(&'z') => {
                it.next();
                s += &d.format("%:z").to_string();
            }
            'E' if it.peek() == Some(&'z') => {
                it.next();
                s += &format!("{:+}", d.offset().local_minus_utc() / 60);
            }
            '%' => s.push('%'),
            'n' => s.push('\n'),
            't' => s.push('\t'),
            'x' => s += &d.format("%m/%d/%y").to_string(),
            'X' => s += &d.format("%H:%M:%S").to_string(),
            '1'..='9' if matches!(it.peek(), Some('N' | 'Q')) => {
                it.next();
                let n = code as usize - '0' as usize;
                s += &format!("{:09}", micros * 1000)[..n];
            }
            'a' | 'A' | 'b' | 'B' | 'h' | 'c' | 'D' | 'F' | 'T' | 'R' | 'r' | 'j' | 'U' | 'W'
            | 'V' | 'G' | 'g' | 'u' | 'w' => s += &d.format(&format!("%{code}")).to_string(),
            autre => {
                s.push('%');
                s.push(autre);
            }
        }
    }
    Some(s)
}

const MOIS: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];
const JOURS: [&str; 7] = [
    "sunday",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
];

/// Lit une date ; ce qui suit la fin du format est ignore.
pub fn strptime(texte: &str, format: &str) -> Option<f64> {
    let format = format
        .replace("%F", "%Y-%m-%d")
        .replace("%T", "%H:%M:%S")
        .replace("%D", "%m/%d/%y")
        .replace("%R", "%H:%M");
    let mut r = texte.trim_start();
    let jour = date(maintenant()).unwrap_or_default().date_naive();
    let (mut an, mut mois, mut j) = (jour.year(), jour.month(), jour.day());
    let (mut h, mut mi, mut se, mut frac) = (0u32, 0u32, 0u32, 0f64);
    let (mut date_lue, mut pm, mut decalage) = (false, None, None);
    let mut it = format.chars().peekable();

    fn entier<'a>(r: &mut &'a str, max: usize) -> Option<&'a str> {
        let n = r.bytes().take(max).take_while(u8::is_ascii_digit).count();
        let (a, b) = r.split_at(n);
        *r = b;
        (n > 0).then_some(a)
    }
    fn nom(r: &mut &str, liste: &[&str]) -> Option<u32> {
        let bas = r.to_lowercase();
        for (i, m) in liste.iter().enumerate() {
            for forme in [*m, &m[..3]] {
                if bas.starts_with(forme) {
                    *r = &r[forme.len()..];
                    return Some(i as u32);
                }
            }
        }
        None
    }
    fn zone(r: &mut &str) -> Option<i32> {
        for (n, v) in [
            ("Z", 0),
            ("WET", 0),
            ("WEST", 60),
            ("BST", 60),
            ("UTC", 0),
            ("GMT", 0),
            ("EST", -300),
            ("EDT", -240),
            ("CST", -360),
            ("CDT", -300),
            ("MST", -420),
            ("MDT", -360),
            ("PST", -480),
            ("PDT", -420),
            ("CET", 60),
            ("CEST", 120),
        ]
        .iter()
        .rev()
        {
            if r.starts_with(n) {
                *r = &r[n.len()..];
                return Some(*v);
            }
        }
        let signe = match r.chars().next()? {
            '+' => 1,
            '-' => -1,
            _ => return None,
        };
        *r = &r[1..];
        let hh: i32 = entier(r, 2)?.parse().ok()?;
        *r = r.strip_prefix(':').unwrap_or(r);
        let mm: i32 = entier(r, 2).unwrap_or("0").parse().ok()?;
        Some(signe * (hh * 60 + mm))
    }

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
        if code == ':' || code == 'E' {
            code = it.next()?;
        }
        if code.is_ascii_digit() {
            code = it.next()?;
        }
        if !matches!(code, 'N' | 'Q' | 'q' | '%') {
            r = r.trim_start();
        }
        match code {
            'Y' => (an, date_lue) = (entier(&mut r, 4)?.parse().ok()?, true),
            'y' => {
                let a: i32 = entier(&mut r, 2)?.parse().ok()?;
                (an, date_lue) = (a + if a < 69 { 2000 } else { 1900 }, true);
            }
            'm' => (mois, date_lue) = (entier(&mut r, 2)?.parse().ok()?, true),
            'b' | 'B' | 'h' => (mois, date_lue) = (nom(&mut r, &MOIS)? + 1, true),
            'a' | 'A' => {
                nom(&mut r, &JOURS)?;
            }
            'd' | 'e' => (j, date_lue) = (entier(&mut r, 2)?.parse().ok()?, true),
            'j' => {
                let n: u32 = entier(&mut r, 3)?.parse().ok()?;
                let d = NaiveDate::from_yo_opt(an, n)?;
                (mois, j, date_lue) = (d.month(), d.day(), true);
            }
            'H' | 'k' | 'I' | 'l' => h = entier(&mut r, 2)?.parse().ok()?,
            'M' => mi = entier(&mut r, 2)?.parse().ok()?,
            'S' => se = entier(&mut r, 2)?.parse().ok()?,
            'N' | 'Q' | 'q' => {
                let f = entier(&mut r, 9)?;
                frac = format!("0.{f}").parse().ok()?;
            }
            'p' | 'P' => {
                let bas = r.to_lowercase();
                pm = Some(match () {
                    _ if bas.starts_with("pm") => true,
                    _ if bas.starts_with("am") => false,
                    _ => return None,
                });
                r = &r[2..];
            }
            's' => {
                let n = r
                    .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                    .unwrap_or(r.len());
                return r[..n].parse().ok();
            }
            'z' | 'Z' => decalage = Some(zone(&mut r)?),
            '%' => r = r.strip_prefix('%')?,
            _ => return None,
        }
    }
    if let Some(pm) = pm {
        h = h % 12 + if pm { 12 } else { 0 };
    }
    let d = NaiveDate::from_ymd_opt(an, mois, j)?.and_hms_opt(h, mi, se.min(59))?;
    let fuseau = decalage.map_or_else(fuseau_courant, crate::time::Fuseau::Fixe);
    let t = (fuseau.instant_tardif(d) / 1000) as f64 + frac;
    // Une heure sans date est la derniere passee.
    Some(if !date_lue && t > maintenant() {
        decaler_jours(t, -1)
    } else {
        t
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Unite {
    Fixe(f64),
    Jour,
    Semaine,
    Mois(u32),
}

fn unite(nom: &str) -> Option<Unite> {
    Some(match nom {
        "us" => Unite::Fixe(1e-6),
        "ms" => Unite::Fixe(1e-3),
        "cs" => Unite::Fixe(1e-2),
        "ds" => Unite::Fixe(1e-1),
        "" | "s" | "sec" | "secs" | "second" | "seconds" => Unite::Fixe(1.0),
        "m" | "min" | "mins" | "minute" | "minutes" => Unite::Fixe(60.0),
        "h" | "hr" | "hrs" | "hour" | "hours" => Unite::Fixe(3600.0),
        "d" | "day" | "days" => Unite::Jour,
        "w" | "week" | "weeks" => Unite::Semaine,
        "mon" | "month" | "months" => Unite::Mois(1),
        "q" | "qtr" | "qtrs" | "quarter" | "quarters" => Unite::Mois(3),
        "y" | "yr" | "yrs" | "year" | "years" => Unite::Mois(12),
        _ => return None,
    })
}

/// Largeur de seau : `6h`, `1mon`, `30`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pas {
    pub n: f64,
    pub unite: Unite,
    /// Rang d'un jour, ou d'un mois, ou commence une tranche. Sans lui, celui
    /// du debut de la recherche, ou 1970.
    origine: Option<i64>,
}

impl Pas {
    pub fn lire(s: &str) -> Option<Pas> {
        // `1w@w1` : des semaines qui commencent le lundi.
        if let Some((p, j)) = s.split_once("@w") {
            let j = if j.is_empty() { 0 } else { j.parse().ok()? };
            let p = Pas::lire(p).filter(|p| p.unite == Unite::Semaine && (0..=7).contains(&j))?;
            return Some(Pas {
                origine: Some(DIMANCHE + j % 7),
                ..p
            });
        }
        let i = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
        let n = if i == 0 { 1.0 } else { s[..i].parse().ok()? };
        (n > 0.0).then_some(())?;
        let unite = unite(&s[i..].to_lowercase())?;
        // Splunk refuse les mois qui ne divisent pas l'annee.
        if unite == Unite::Mois(1) && n < 12.0 && 12.0 % n != 0.0 {
            return None;
        }
        Some(Pas {
            n,
            unite,
            origine: None,
        })
    }

    /// Les tranches de plusieurs jours, semaines ou mois partent du jour, ou
    /// du mois, ou commence la recherche.
    pub fn aligne(self, debut: Option<f64>) -> Pas {
        let debut = debut.filter(|t| *t > 0.0 && self.origine.is_none());
        let origine = debut.and_then(date).and_then(|d| match self.unite {
            Unite::Jour | Unite::Semaine => Some(rang_du_jour(d.date_naive())),
            Unite::Mois(1) => Some(rang_du_mois(d.date_naive())),
            _ => None,
        });
        Pas {
            origine: origine.or(self.origine),
            ..self
        }
    }

    pub fn fixe(secondes: f64) -> Pas {
        Pas {
            n: secondes,
            unite: Unite::Fixe(1.0),
            origine: None,
        }
    }

    /// Pas choisi pour couvrir `etendue` en `bins` seaux au plus.
    pub fn automatique(etendue: f64, bins: usize, min: f64) -> Pas {
        const PAS: [f64; 9] = [1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0, 1800.0, 3600.0];
        for p in PAS.into_iter().filter(|p| *p >= min) {
            if etendue / p <= bins as f64 {
                return Pas::fixe(p);
            }
        }
        let jours = min <= 86400.0 && etendue / 86400.0 <= bins as f64;
        Pas {
            n: 1.0,
            unite: if jours { Unite::Jour } else { Unite::Mois(1) },
            origine: None,
        }
    }

    /// Debut d'une tranche de `n` jours ; `origine` est le rang, depuis 1970,
    /// d'un jour ou une tranche commence.
    fn plancher_en_jours(t: f64, n: f64, origine: i64) -> f64 {
        let Some(j) = date(t).map(|d| d.date_naive()) else {
            return t;
        };
        let rang = rang_du_jour(j) - origine;
        let reste = rang as f64 - (rang as f64 / n).floor() * n;
        // Un nombre de jours fractionnaire (`0.5d`) tombe dans la journee.
        let debut = minuit(j - Duration::days(reste.ceil() as i64));
        let dans_le_jour = (reste.ceil() - reste) * 86400.0;
        if dans_le_jour == 0.0 && n.fract() == 0.0 {
            return debut;
        }
        let p = n * 86400.0;
        let base = debut + dans_le_jour;
        base + ((t - base) / p + 1e-9).floor() * p
    }

    /// Debut du seau qui contient `t`.
    pub fn plancher(&self, t: f64) -> f64 {
        match self.unite {
            Unite::Fixe(u) => {
                let p = u * self.n;
                // Marge contre les fractions binaires (0.3 / 0.1).
                (t / p + 1e-9).floor() * p
            }
            Unite::Jour => Pas::plancher_en_jours(t, self.n, self.origine.unwrap_or(0)),
            Unite::Semaine => Pas::plancher_en_jours(t, 7.0 * self.n, self.origine.unwrap_or(0)),
            Unite::Mois(m) => {
                let Some(d) = date(t) else { return t };
                let k = ((f64::from(m) * self.n) as i64).max(1);
                let o = self.origine.unwrap_or(0);
                debut_mois((rang_du_mois(d.date_naive()) - o).div_euclid(k) * k + o)
            }
        }
    }

    pub fn suivant(&self, t: f64) -> f64 {
        match self.unite {
            Unite::Fixe(u) => t + u * self.n,
            Unite::Jour => en_jours(t, self.n),
            Unite::Semaine => en_jours(t, 7.0 * self.n),
            Unite::Mois(m) => decaler_mois(t, (m as f64 * self.n) as i64),
        }
    }

    pub fn secondes(&self) -> f64 {
        match self.unite {
            Unite::Fixe(u) => u * self.n,
            Unite::Jour => 86400.0 * self.n,
            Unite::Semaine => 604800.0 * self.n,
            Unite::Mois(m) => f64::from(m) * self.n * 2592000.0,
        }
    }
}

fn en_jours(t: f64, n: f64) -> f64 {
    if n.fract() == 0.0 {
        decaler_jours(t, n as i64)
    } else {
        t + n * 86400.0
    }
}

/// Le 4 janvier 1970 etait un dimanche.
const DIMANCHE: i64 = 3;

fn rang_du_jour(j: NaiveDate) -> i64 {
    (j - NaiveDate::default()).num_days()
}

fn rang_du_mois(j: NaiveDate) -> i64 {
    i64::from(j.year()) * 12 + i64::from(j.month0())
}

fn debut_mois(rang: i64) -> f64 {
    NaiveDate::from_ymd_opt(
        rang.div_euclid(12) as i32,
        rang.rem_euclid(12) as u32 + 1,
        1,
    )
    .map_or(0.0, minuit)
}

/// Un jour qui manque deborde : le 30 mars moins un mois est le 2 mars.
pub fn decaler_mois(t: f64, n: i64) -> f64 {
    let m = Months::new(n.unsigned_abs() as u32);
    autre_jour(t, |j| {
        let premier = j.with_day(1)?;
        let premier = if n >= 0 {
            premier.checked_add_months(m)?
        } else {
            premier.checked_sub_months(m)?
        };
        premier.checked_add_signed(Duration::days(i64::from(j.day0())))
    })
}

/// Applique un modificateur de temps : `-1d@d+2h`, `@w1`, `+1mon`.
pub fn decaler(t: f64, modif: &str) -> Option<f64> {
    let mut r = modif.trim();
    let mut t = t;
    if r.is_empty() {
        return None;
    }
    while !r.is_empty() {
        let c = r.chars().next()?;
        r = &r[1..];
        let fin = r.find(['+', '-', '@']).unwrap_or(r.len());
        let (partie, reste) = r.split_at(fin);
        r = reste;
        if c == '@' {
            let u = partie.to_lowercase();
            if let Some(j) = u.strip_prefix('w').filter(|j| j.len() == 1) {
                let cible = j.parse::<u32>().ok().filter(|j| *j <= 7)? % 7;
                let j = date(t)?.date_naive();
                let ecart = (7 + j.weekday().num_days_from_sunday() - cible) % 7;
                t = minuit(j - Duration::days(i64::from(ecart)));
            } else if unite(&u)? == Unite::Fixe(3600.0) {
                // L'heure murale : elle commence a la demie en Inde.
                let d = f64::from(date(t)?.offset().local_minus_utc());
                t = ((t + d) / 3600.0).floor() * 3600.0 - d;
            } else {
                t = Pas {
                    n: 1.0,
                    unite: unite(&u)?,
                    origine: (unite(&u)? == Unite::Semaine).then_some(DIMANCHE),
                }
                .plancher(t);
            }
        } else if c == '+' || c == '-' {
            let i = partie
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(partie.len());
            let n: f64 = if i == 0 {
                1.0
            } else {
                partie[..i].parse().ok()?
            };
            let n = if c == '-' { -n } else { n };
            t = match unite(&partie[i..].to_lowercase())? {
                Unite::Fixe(u) => t + n * u,
                Unite::Jour => en_jours(t, n),
                Unite::Semaine => en_jours(t, n * 7.0),
                Unite::Mois(m) => {
                    // Cale ensuite sur le mois, le 30 mars moins un mois est en fevrier.
                    let suite = r.strip_prefix('@').and_then(|s| {
                        let fin = s.find(['+', '-', '@']).unwrap_or(s.len());
                        unite(&s[..fin].to_lowercase())
                    });
                    if matches!(suite, Some(Unite::Mois(_))) {
                        let rang = date(t).map(|d| rang_du_mois(d.date_naive()))?;
                        t = debut_mois(rang);
                    }
                    decaler_mois(t, (n * f64::from(m)) as i64)
                }
            };
        } else {
            return None;
        }
    }
    Some(t)
}

/// Borne `earliest` / `latest` : epoch, `now`, decalage ou date
/// `mm/jj/aaaa:hh:mm:ss`.
pub fn borne(s: &str, maintenant: f64) -> Option<f64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = s.parse::<f64>() {
        if !s.starts_with(['-', '+']) {
            return Some(v);
        }
    }
    if s.eq_ignore_ascii_case("now") || s.eq_ignore_ascii_case("now()") {
        return Some(maintenant);
    }
    let modif = s.strip_prefix("now").unwrap_or(s);
    decaler(maintenant, modif)
        .or_else(|| strptime(s, "%m/%d/%Y:%H:%M:%S"))
        .or_else(|| crate::time::parse_timestamp(s).map(|ms| ms as f64 / 1000.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{au_fuseau, Fuseau};

    fn a(fuseau: &str, faire: impl FnOnce()) {
        au_fuseau(Fuseau::lire(fuseau), faire);
    }

    fn lu(t: f64) -> String {
        strftime(t, "%F %T %z").unwrap()
    }

    /// Une heure murale du fuseau en cours.
    fn le(s: &str) -> f64 {
        strptime(s, "%Y-%m-%d %H:%M").unwrap()
    }

    #[test]
    fn les_dates_s_ecrivent_a_l_heure_du_serveur() {
        let t = 1_793_000_000.0; // 2026-10-26T07:33:20Z
        a("Europe/Paris", || {
            let f = "%F %T %z %Z %:z %Ez";
            assert_eq!(
                strftime(t, f).unwrap(),
                "2026-10-26 08:33:20 +0100 CET +01:00 +60"
            );
            assert_eq!(iso(t), "2026-10-26T08:33:20.000+01:00");
            assert_eq!(strptime("2026-10-26 08:33:20", "%F %T"), Some(t));
            // Un fuseau ecrit l'emporte.
            assert_eq!(strptime("2026-10-26 07:33:20 +0000", "%F %T %z"), Some(t));
            assert_eq!(borne("10/26/2026:08:33:20", 0.0), Some(t));
        });
        a("UTC", || {
            assert_eq!(strftime(t, "%H %z %Z").unwrap(), "07 +0000 GMT");
        });
    }

    #[test]
    fn les_jours_suivent_le_changement_d_heure() {
        a("Europe/Paris", || {
            // Le 25 octobre 2026 dure 25 h, le 29 mars 23 h.
            let t = le("2026-10-26 12:00");
            for (modif, attendu) in [
                ("@d", "2026-10-26 00:00:00 +0100"),
                ("-1d@d", "2026-10-25 00:00:00 +0200"),
                ("-1d", "2026-10-25 12:00:00 +0100"),
                ("-2d", "2026-10-24 12:00:00 +0200"),
                ("-48h", "2026-10-24 13:00:00 +0200"),
                ("@w0", "2026-10-25 00:00:00 +0200"),
                ("-1w", "2026-10-19 12:00:00 +0200"),
                ("@mon", "2026-10-01 00:00:00 +0200"),
                ("+1mon@mon", "2026-11-01 00:00:00 +0100"),
            ] {
                assert_eq!(lu(decaler(t, modif).unwrap()), attendu, "{modif}");
            }
            let jour = Pas::lire("1d").unwrap();
            for (d, duree) in [
                ("2026-10-25 23:30", 25.0),
                ("2026-03-29 23:30", 23.0),
                ("2026-07-01 00:30", 24.0),
            ] {
                let debut = jour.plancher(le(d));
                assert_eq!(lu(debut)[..19], format!("{} 00:00:00", &d[..10]));
                assert_eq!((jour.suivant(debut) - debut) / 3600.0, duree, "{d}");
            }
            // Les tranches de plusieurs jours s'enchainent sans trou.
            for p in ["2d", "1w", "1mon", "1q"].map(|p| Pas::lire(p).unwrap()) {
                let mut t = p.plancher(le("2026-01-15 10:00"));
                for _ in 0..12 {
                    let s = p.suivant(t);
                    assert_eq!((p.plancher(s), p.plancher(s - 1.0)), (s, t), "{p:?}");
                    t = s;
                }
            }
        });
    }

    #[test]
    fn minuit_peut_ne_pas_exister() {
        // Au Caire, l'heure d'ete commence a minuit le 24 avril 2026.
        a("Africa/Cairo", || {
            let jour = Pas::lire("1d").unwrap();
            let debut = jour.plancher(le("2026-04-24 15:00"));
            assert_eq!(lu(debut), "2026-04-24 01:00:00 +0300");
            assert_eq!(lu(jour.suivant(debut)), "2026-04-25 00:00:00 +0300");
            assert_eq!(jour.plancher(debut), debut);
        });
    }

    #[test]
    fn les_heures_se_calent_sur_l_heure_murale() {
        a("Asia/Kolkata", || {
            let t = le("2026-10-26 12:10");
            assert_eq!(lu(decaler(t, "@h").unwrap()), "2026-10-26 12:00:00 +0530");
            assert_eq!(crate::time::fuseau_courant().grain(), 1_800_000);
        });
        a("Europe/Paris", || {
            assert_eq!(crate::time::fuseau_courant().grain(), 3_600_000);
        });
        a("UTC", || {
            assert_eq!(crate::time::fuseau_courant().grain(), 86_400_000);
        });
    }

    // Releve sur Splunk 10.9 avec un compte a l'heure de Paris.
    #[test]
    fn les_tranches_partent_du_debut_de_la_recherche() {
        a("Europe/Paris", || {
            let t = le("2026-10-26 12:00");
            let mercredi = Some(le("2026-10-07 07:00"));
            for (pas, sans, avec) in [
                ("1w", "2026-10-22", "2026-10-21"),
                ("2w", "2026-10-22", "2026-10-21"),
                ("1w@w", "2026-10-25", "2026-10-25"),
                ("1w@w1", "2026-10-26", "2026-10-26"),
                ("3d", "2026-10-25", "2026-10-25"),
                ("2mon", "2026-09-01", "2026-10-01"),
                ("1y", "2026-01-01", "2026-01-01"),
            ] {
                let p = Pas::lire(pas).unwrap();
                let jour = |p: Pas| strftime(p.plancher(t), "%F").unwrap();
                assert_eq!(jour(p.aligne(None)), sans, "{pas}");
                assert_eq!(jour(p.aligne(Some(0.0))), sans, "{pas}");
                assert_eq!(jour(p.aligne(mercredi)), avec, "{pas}");
            }
            assert!(Pas::lire("5mon").is_none());
        });
    }

    // Releve sur Splunk 10.9.
    #[test]
    fn un_jour_qui_manque_deborde_sur_le_mois_suivant() {
        for (de, modif, attendu) in [
            ("2026-03-30", "-1mon", "2026-03-02"),
            ("2026-03-31", "+1mon", "2026-05-01"),
            ("2026-01-31", "+1q", "2026-05-01"),
            ("2028-02-29", "-1y", "2027-03-01"),
            ("2026-05-31", "-13mon", "2025-05-01"),
            ("2026-03-31", "-1mon@mon", "2026-02-01"),
        ] {
            let t = strptime(de, "%F").unwrap();
            let r = strftime(decaler(t, modif).unwrap(), "%F").unwrap();
            assert_eq!(r, attendu, "{de} {modif}");
        }
    }

    #[test]
    fn une_heure_doublee_est_la_seconde() {
        a("Europe/Paris", || {
            assert_eq!(lu(le("2026-10-25 02:30")), "2026-10-25 02:30:00 +0100");
            assert_eq!(strftime(0.0, "%::z").unwrap(), "+01:00:00");
        });
    }
}

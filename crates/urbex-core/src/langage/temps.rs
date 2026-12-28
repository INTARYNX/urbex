//! Dates : `strftime`, `strptime`, decalages (`-1d@d`) et largeurs de seau.
//! Tous les calculs sont en UTC, en secondes.

use chrono::{
    DateTime, Datelike, Duration, Months, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc,
};

pub fn date(t: f64) -> Option<DateTime<Utc>> {
    let s = t.floor();
    let nanos = (((t - s) * 1e6).round() * 1e3).min(999_999_999.0) as u32;
    DateTime::from_timestamp(s as i64, nanos)
}

pub fn maintenant() -> f64 {
    Utc::now().timestamp() as f64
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
            'z' => s += "+0000",
            'Z' => s += "GMT",
            ':' if it.peek() == Some(&'z') => {
                it.next();
                s += "+00:00";
            }
            'E' if it.peek() == Some(&'z') => {
                it.next();
                s += "+0";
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
    let jour = Utc::now().date_naive();
    let (mut an, mut mois, mut j) = (jour.year(), jour.month(), jour.day());
    let (mut h, mut mi, mut se, mut frac) = (0u32, 0u32, 0u32, 0f64);
    let (mut date_lue, mut pm, mut decalage) = (false, None, 0i32);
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
            'z' | 'Z' => decalage = zone(&mut r)?,
            '%' => r = r.strip_prefix('%')?,
            _ => return None,
        }
    }
    if let Some(pm) = pm {
        h = h % 12 + if pm { 12 } else { 0 };
    }
    let d = NaiveDate::from_ymd_opt(an, mois, j)?.and_hms_opt(h, mi, se.min(59))?;
    let t = d.and_utc().timestamp() as f64 - f64::from(decalage) * 60.0 + frac;
    // Une heure sans date est la derniere passee.
    Some(if !date_lue && t > maintenant() {
        t - 86400.0
    } else {
        t
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Unite {
    Fixe(f64),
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
        "d" | "day" | "days" => Unite::Fixe(86400.0),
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
}

impl Pas {
    pub fn lire(s: &str) -> Option<Pas> {
        let i = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
        let n = if i == 0 { 1.0 } else { s[..i].parse().ok()? };
        (n > 0.0).then_some(())?;
        Some(Pas {
            n,
            unite: unite(&s[i..].to_lowercase())?,
        })
    }

    pub fn fixe(secondes: f64) -> Pas {
        Pas {
            n: secondes,
            unite: Unite::Fixe(1.0),
        }
    }

    /// Pas choisi pour couvrir `etendue` en `bins` seaux au plus.
    pub fn automatique(etendue: f64, bins: usize, min: f64) -> Pas {
        const PAS: [f64; 10] = [
            1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0, 1800.0, 3600.0, 86400.0,
        ];
        for p in PAS.into_iter().filter(|p| *p >= min) {
            if etendue / p <= bins as f64 {
                return Pas::fixe(p);
            }
        }
        Pas {
            n: 1.0,
            unite: Unite::Mois(1),
        }
    }

    /// Debut du seau qui contient `t`.
    pub fn plancher(&self, t: f64) -> f64 {
        match self.unite {
            Unite::Fixe(u) => {
                let p = u * self.n;
                // Marge contre les fractions binaires (0.3 / 0.1).
                (t / p + 1e-9).floor() * p
            }
            Unite::Semaine => {
                // Le 4 janvier 1970 etait un dimanche.
                let (p, o) = (604800.0 * self.n, 3.0 * 86400.0);
                ((t - o) / p).floor() * p + o
            }
            Unite::Mois(m) => {
                let Some(d) = date(t) else { return t };
                let k = (m as f64 * self.n) as i32;
                let rang = (d.year() * 12 + d.month0() as i32).div_euclid(k.max(1)) * k.max(1);
                debut_mois(rang)
            }
        }
    }

    pub fn suivant(&self, t: f64) -> f64 {
        match self.unite {
            Unite::Fixe(u) => t + u * self.n,
            Unite::Semaine => t + 604800.0 * self.n,
            Unite::Mois(m) => decaler_mois(t, (m as f64 * self.n) as i64),
        }
    }

    pub fn secondes(&self) -> f64 {
        match self.unite {
            Unite::Fixe(u) => u * self.n,
            Unite::Semaine => 604800.0 * self.n,
            Unite::Mois(m) => f64::from(m) * self.n * 2592000.0,
        }
    }
}

fn debut_mois(rang: i32) -> f64 {
    NaiveDate::from_ymd_opt(rang.div_euclid(12), rang.rem_euclid(12) as u32 + 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|d: NaiveDateTime| Utc.from_utc_datetime(&d).timestamp() as f64)
        .unwrap_or(0.0)
}

pub fn decaler_mois(t: f64, n: i64) -> f64 {
    let Some(d) = date(t) else { return t };
    let m = Months::new(n.unsigned_abs() as u32);
    let r = if n >= 0 {
        d.checked_add_months(m)
    } else {
        d.checked_sub_months(m)
    };
    r.map_or(t, |r| r.timestamp() as f64 + (t - t.floor()))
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
                let d = date(t)?;
                let ecart = (7 + d.weekday().num_days_from_sunday() - cible) % 7;
                let minuit = d.date_naive().and_hms_opt(0, 0, 0)?.and_utc();
                t = (minuit - Duration::days(i64::from(ecart))).timestamp() as f64;
            } else {
                t = Pas {
                    n: 1.0,
                    unite: unite(&u)?,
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
                Unite::Semaine => t + n * 604800.0,
                Unite::Mois(m) => decaler_mois(t, (n * f64::from(m)) as i64),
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

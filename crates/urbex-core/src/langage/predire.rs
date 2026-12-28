//! `predict` : lissages de Kalman a niveau local, a tendance locale et
//! periodique. L'ordre des operations compte : la recherche du parametre mesure
//! des ecarts de l'ordre de l'arrondi, et s'arrete ailleurs s'il change.

use super::temps;
use super::valeur::Val;
use super::{nu, Tab};
use anyhow::{anyhow, bail, Result};
use chrono::Datelike;

/// Prevision et variance de chaque point.
type Courbe = Vec<(f64, f64)>;
type Serie = [Option<f64>];

struct Demande {
    champ: String,
    nom: Option<String>,
}

struct Reglages {
    champs: Vec<Demande>,
    algorithme: String,
    futur: usize,
    retenus: usize,
    periode: Option<usize>,
    haut: (f64, String),
    bas: (f64, String),
    positif: bool,
    tus: Vec<String>,
}

/// Mots separes par des blancs ou des virgules, hors guillemets.
fn decouper(args: &str) -> Vec<String> {
    let mut cite = false;
    args.split(|c: char| {
        cite ^= c == '"';
        !cite && (c.is_whitespace() || c == ',')
    })
    .filter(|m| !m.is_empty())
    .map(String::from)
    .collect()
}

/// `upper80=nom` : ecart type de l'intervalle et prefixe de la colonne.
fn intervalle(taux: &str, prefixe: &str, sens: &str) -> Result<(f64, String)> {
    let taux = if taux.is_empty() { "95" } else { taux };
    match taux.parse::<f64>() {
        Ok(t) if (0.0..100.0).contains(&t) => Ok((quantile(0.5 + t / 200.0), prefixe.to_string())),
        _ => bail!("bad {sens} confidence interval"),
    }
}

impl Reglages {
    /// Les arguments forment des groupes « options, champs, options » : un champ
    /// cite apres les options d'autres champs reprend les reglages par defaut.
    fn lire(args: &str) -> Result<Vec<Reglages>> {
        let mut groupes: Vec<Vec<String>> = vec![Vec::new()];
        // Le groupe a un champ ; puis une option l'a suivi.
        let (mut champ, mut option, mut nom) = (false, false, false);
        for m in decouper(args) {
            if m.contains('=') {
                option = champ;
            } else if champ && m.eq_ignore_ascii_case("as") {
                nom = true;
            } else if !std::mem::take(&mut nom) {
                if option {
                    groupes.push(Vec::new());
                    option = false;
                }
                champ = true;
            }
            groupes.last_mut().unwrap().push(m);
        }
        groupes.into_iter().map(Reglages::du_groupe).collect()
    }

    fn du_groupe(mots: Vec<String>) -> Result<Reglages> {
        let mut r = Reglages {
            champs: Vec::new(),
            algorithme: "LLP5".into(),
            futur: 5,
            retenus: 0,
            periode: None,
            haut: intervalle("", "upper95", "upper")?,
            bas: intervalle("", "lower95", "lower")?,
            positif: false,
            tus: Vec::new(),
        };
        let entier = |k: &str, v: &str| {
            v.parse::<usize>()
                .map_err(|_| anyhow!("Invalid {k}: '{v}'"))
        };
        let mut mots = mots.into_iter().peekable();
        let mut dernier: Option<usize> = None;
        while let Some(m) = mots.next() {
            let Some((k, v)) = m.split_once('=') else {
                // Des options peuvent separer `as` de son champ.
                if let Some(i) = dernier.filter(|_| m.eq_ignore_ascii_case("as")) {
                    let Some(nom) = mots.next_if(|m| !m.contains('=')) else {
                        bail!("missing new name after 'as'");
                    };
                    r.champs[i].nom = Some(nu(&nom));
                    dernier = None;
                    continue;
                }
                let champ = nu(&m);
                let i = r.champs.iter().position(|d| d.champ == champ);
                let i = i.unwrap_or_else(|| {
                    r.champs.push(Demande { champ, nom: None });
                    r.champs.len() - 1
                });
                r.champs[i].nom = None;
                dernier = Some(i);
                continue;
            };
            let v = nu(v);
            match nu(k).as_str() {
                "algorithm" => r.algorithme = v,
                "future_timespan" => r.futur = entier("future_timespan", &v)?,
                "holdback" => r.retenus = entier("holdback", &v)?,
                "period" => match entier("period", &v)? {
                    0 => bail!("Invalid period: '0'"),
                    p => r.periode = Some(p),
                },
                "nonnegative" => r.positif = v.eq_ignore_ascii_case("t"),
                "suppress" => r.tus.push(v),
                "correlate" => {}
                k => {
                    if let Some(t) = k.strip_prefix("upper") {
                        r.haut = intervalle(t, &v, "upper")?;
                    } else if let Some(t) = k.strip_prefix("lower") {
                        r.bas = intervalle(t, &v, "lower")?;
                    } else {
                        bail!("unknown option {m}");
                    }
                }
            }
        }
        if r.champs.is_empty() {
            bail!("No field specified");
        }
        match r.algorithme.as_str() {
            "LL" | "LLT" | "LLP" | "LLP5" => Ok(r),
            a @ ("LLB" | "BiLL") => bail!("The algorithm '{a}' is not supported by urbex."),
            a => bail!("Unknown algorithm: {a}"),
        }
    }

    fn courbe(&self, y: &Serie) -> Result<Courbe> {
        let n = y.len();
        let minimum = match self.algorithme.as_str() {
            "LL" | "LLP" => 1,
            _ => 2,
        };
        if n < minimum {
            bail!(
                "Too few data points: {n}. Need at least {minimum}{}",
                if n == 0 {
                    format!(" (too many holdbacks ({}) maybe?)", self.retenus)
                } else {
                    String::new()
                }
            );
        }
        let total = n + self.futur;
        match self.algorithme.as_str() {
            "LL" => return Ok(niveau(y, total)),
            "LLT" => return Ok(tendance(y, total)),
            _ => {}
        }
        let periode = match self.periode.filter(|p| *p > 1) {
            Some(p) if p > n => bail!("Too few data points: {n}. Need at least {p}"),
            Some(p) => Some(p),
            None => periode(y),
        };
        match (periode, self.algorithme.as_str()) {
            (Some(p), "LLP") => periodique(y, total, p),
            (None, "LLP") => bail!("data is not periodic"),
            (Some(p), _) => {
                // La tendance laisse son deuxieme point a la serie.
                let mut rempli = y.to_vec();
                rempli[1] = Some(second(y));
                Ok(melange(tendance(y, total), periodique(&rempli, total, p)?))
            }
            (None, _) => Ok(tendance(y, total)),
        }
    }
}

pub(super) fn predict(args: &str, mut tab: Tab) -> Result<Tab> {
    let groupes = Reglages::lire(args)?;
    let demandes = || {
        let g = groupes.iter();
        g.flat_map(|r| r.champs.iter().map(move |d| (r, d)))
    };
    if tab.lignes.is_empty() {
        bail!("No data");
    }
    let presents = tab.colonnes();
    if let Some((_, d)) = demandes().find(|(_, d)| !presents.contains(&d.champ)) {
        bail!("Unknown field: {}", d.champ);
    }
    // Splunk passe les valeurs en texte, ou une chaine vide ne se distingue pas
    // d'une valeur absente.
    for v in tab.lignes.iter_mut().flat_map(|l| l.values_mut()) {
        if !matches!(v, Val::Mv(_)) {
            *v = Some(v.texte())
                .filter(|t| !t.is_empty())
                .map_or(Val::Nul, Val::Txt);
        }
    }
    let mut courbes = Vec::new();
    for (r, d) in demandes() {
        let (debut, mut y) = serie(&tab, &d.champ)?;
        y.truncate(y.len().saturating_sub(r.retenus));
        courbes.push((debut, r.courbe(&y)?));
    }
    let fin = courbes.iter().map(|(d, c)| d + c.len()).max().unwrap_or(0);
    prolonger(&mut tab, fin)?;

    for ((r, d), (debut, courbe)) in demandes().zip(&courbes) {
        if r.tus.contains(&d.champ) {
            continue;
        }
        let nom = d
            .nom
            .clone()
            .unwrap_or_else(|| format!("prediction({})", d.champ));
        let haut = format!("{}({nom})", r.haut.1);
        let bas = format!("{}({nom})", r.bas.1);
        for (i, l) in tab.lignes.iter_mut().take(debut + courbe.len()).enumerate() {
            for (prefixe, colonne) in [("lower", &bas), ("predicted", &nom), ("upper", &haut)] {
                l.insert(format!("_{prefixe}{}", d.champ), Val::txt(colonne.clone()));
            }
            // Une colonne existante du meme nom est remplacee.
            for c in [&nom, &haut, &bas] {
                l.remove(c);
            }
            let Some((p, v)) = i.checked_sub(*debut).map(|i| courbe[i]) else {
                continue;
            };
            let e = v.sqrt();
            let plancher = if r.positif { 0.0 } else { f64::NEG_INFINITY };
            l.insert(nom.clone(), decimal(p));
            l.insert(haut.clone(), decimal(p + r.haut.0 * e));
            l.insert(bas.clone(), decimal((p - r.bas.0 * e).max(plancher)));
        }
    }
    Ok(tab)
}

/// Rang de la premiere valeur et valeurs a partir d'elle. Ce qui n'est pas un
/// nombre est saute, une valeur absente est gardee.
fn serie(tab: &Tab, champ: &str) -> Result<(usize, Vec<Option<f64>>)> {
    let mut debut = tab.lignes.len();
    let mut y = Vec::new();
    for (i, l) in tab.lignes.iter().enumerate() {
        let texte = match l.get(champ) {
            None | Some(Val::Nul) => String::new(),
            Some(Val::Mv(_)) => continue,
            Some(v) => v.texte(),
        };
        let v = texte.trim().parse::<f64>().ok();
        if v.is_some_and(|v| !v.is_finite()) {
            bail!("Invalid value '{texte}' for field '{champ}'");
        }
        if v.is_some() && y.is_empty() {
            debut = i;
        }
        if v.is_some() || (texte.is_empty() && !y.is_empty()) {
            y.push(v);
        }
    }
    Ok((debut, y))
}

/// Ajoute les lignes a venir. Leur pas est celui de `timechart`, sinon l'ecart
/// entre les deux premieres lignes.
fn prolonger(tab: &mut Tab, fin: usize) -> Result<()> {
    let dates: Option<Vec<f64>> = tab
        .lignes
        .iter()
        .map(|l| l.get("_time").and_then(Val::f64))
        .collect();
    let dates = dates.ok_or_else(|| anyhow!("Unable to predict: data has no time"))?;
    let pas = |c: &str| -> Result<Option<i64>> {
        if !tab
            .lignes
            .iter()
            .any(|l| l.get(c).is_some_and(|v| !v.est_nul()))
        {
            return Ok(None);
        }
        let v = tab.lignes[0].get(c).map(Val::texte).unwrap_or_default();
        let v = v.parse().map_err(|_| anyhow!("Invalid {c}: '{v}'"))?;
        Ok(Some(v))
    };
    let secondes = match (pas("_span")?, dates.as_slice()) {
        (Some(s), _) => s,
        (None, [a, b, ..]) => (b - a) as i64,
        _ => bail!("Unable to predict: data has no span"),
    };
    let jours = pas("_spandays")?;
    let mut t = dates[dates.len() - 1];
    while tab.lignes.len() < fin {
        t = match jours {
            // Splunk compte un mois par tranche de 28 jours.
            // Le 31 d'un mois plus court deborde sur le suivant.
            Some(j) if j >= 28 => {
                let avant = temps::date(t).map_or(0, |d| i64::from(d.day0()));
                let premier = temps::decaler_jours(t, -avant);
                temps::decaler_jours(temps::decaler_mois(premier, j / 28), avant)
            }
            Some(j) => temps::decaler_jours(t, j),
            None => t + secondes as f64,
        };
        tab.lignes.push([("_time".into(), Val::nb(t))].into());
    }
    Ok(())
}

/// Ecriture d'un nombre par Python : toujours une decimale, et un exposant
/// sous 1e-4 ou des 1e16.
fn decimal(v: f64) -> Val {
    let e = format!("{v:e}");
    let (m, x) = e.split_once('e').unwrap_or((&e, "0"));
    let x: i32 = x.parse().unwrap_or(0);
    Val::Txt(if v != 0.0 && !(-4..16).contains(&x) {
        let signe = if x < 0 { '-' } else { '+' };
        format!("{m}e{signe}{:02}", x.abs())
    } else if v.fract() == 0.0 {
        format!("{v:.1}")
    } else {
        v.to_string()
    })
}

/// Quantile de la loi normale, par la methode de Newton.
fn quantile(p: f64) -> f64 {
    let mut z = 0.0;
    for _ in 0..100 {
        let densite = (-z * z / 2.0f64).exp() / (2.0 * std::f64::consts::PI).sqrt();
        // Loin du centre, la serie de la repartition perd ses decimales :
        // la fraction continue de la queue prend le relais.
        let queue = if z < 2.0 {
            let (mut terme, mut somme) = (z, z);
            for k in 1..100 {
                terme *= z * z / (2 * k + 1) as f64;
                somme += terme;
            }
            0.5 - densite * somme
        } else {
            densite / (1..200).rev().fold(z, |f, k| z + k as f64 / f)
        };
        let pas = (queue - (1.0 - p)) / densite;
        z += pas;
        if pas.abs() < 1e-15 * z {
            break;
        }
    }
    z
}

/// Bruit, vraisemblance et courbe d'un passage du filtre.
#[derive(Default)]
struct Passage {
    carres: f64,
    logs: f64,
    courbe: Courbe,
}

impl Passage {
    /// Vraisemblance concentree, pour `m` ecarts.
    fn cout(&self, m: usize) -> f64 {
        if self.carres > 0.0 {
            m as f64 * self.carres.ln() + self.logs
        } else {
            0.0
        }
    }
}

/// Niveau local (`LL`).
fn niveau(y: &Serie, total: usize) -> Courbe {
    let n = y.len();
    let passer = |q: f64| {
        let mut r = Passage::default();
        let (mut a, mut p) = (y[0].unwrap_or(0.0), 1.0 + q);
        r.courbe.push((a, p + 1.0));
        for v in &y[1..] {
            let f = p + 1.0;
            r.logs += f.ln();
            if let Some(v) = v {
                let e = v - a;
                let k = p / f;
                r.carres += e * e / f;
                a += k * e;
                p = k + q;
            } else {
                p += q;
            }
            r.courbe.push((a, p + 1.0));
        }
        r
    };
    let x = if n > 1 {
        minimiser(|x| passer(x.exp()).cout(n - 1))
    } else {
        1.0
    };
    let q = x.exp();
    let mut r = passer(q);
    let s = if n > 1 {
        r.carres / (n - 1) as f64
    } else {
        0.0
    };
    for _ in n..total {
        let (a, h) = r.courbe[r.courbe.len() - 1];
        r.courbe.push((a, h + q));
    }
    r.courbe.iter().map(|(a, h)| (*a, s * h)).collect()
}

/// Deuxieme point, a mi-chemin du suivant s'il est absent.
fn second(y: &Serie) -> f64 {
    let y0 = y[0].unwrap_or(0.0);
    y[1].unwrap_or_else(|| suivante(y, 1).map_or(y0, |(_, v)| (y0 + v) / 2.0))
}

/// Tendance locale (`LLT`), pour deux points au moins.
fn tendance(y: &Serie, total: usize) -> Courbe {
    let m = y.len() - 2;
    let y0 = y[0].unwrap_or(0.0);
    let y1 = second(y);
    let passer = |q: f64| {
        let mut r = Passage::default();
        let (mut a, mut b) = (y1, y1 - y0);
        let (mut p11, mut p12, mut p21, mut p22) = (5.0 + 2.0 * q, 3.0 + q, 3.0 + q, 2.0 + q);
        r.courbe = vec![(y0, 1.0 + q), (a, p11)];
        for w in &y[2..] {
            if let Some(w) = w {
                let f = p11 + 1.0;
                let e = (w - a) - b;
                let (a1, a2) = (p11 + p21, p12 + p22);
                let (k1, k2) = (a1 / f, p21 / f);
                r.carres += e * e / f;
                r.logs += f.ln();
                a = a + b + k1 * e;
                b += k2 * e;
                (p11, p12, p21, p22) = (
                    a1 * (1.0 - k1) + a2 + q,
                    a2 - a1 * k2,
                    p21 * (1.0 - k1) + p22,
                    p22 - p21 * k2,
                );
            } else {
                p11 += q;
                r.logs += (p11 + 1.0).ln();
                a += b;
            }
            r.courbe.push((a, p11 + 2.0));
        }
        (r, b)
    };
    let x = if m > 0 {
        minimiser(|x| passer(x.exp()).0.cout(m))
    } else {
        1.0
    };
    let q = x.exp();
    let (mut r, b) = passer(q);
    let s = if m > 0 { r.carres / m as f64 } else { 1.0 };
    for _ in y.len()..total {
        let (a, h) = r.courbe[r.courbe.len() - 1];
        r.courbe.push((a + b, h + q));
    }
    r.courbe.iter().map(|(a, h)| (*a, s * h)).collect()
}

/// Remplit en ligne droite les valeurs absentes a partir du rang `i > 0`,
/// jusqu'a `suivante`, le rang et la valeur du point connu qui les suit.
fn combler(y: &mut Serie, i: usize, (fin, b): (usize, f64)) {
    let n = (fin - i + 1) as f64;
    let (a, b) = (y[i - 1].unwrap_or(0.0) / n, b / n);
    let (mut avant, mut apres) = (a * (n - 1.0), 0.0);
    for v in &mut y[i..fin] {
        apres += b;
        *v = Some(avant + apres);
        avant -= a;
    }
}

fn suivante(y: &Serie, i: usize) -> Option<(usize, f64)> {
    (i..y.len()).find_map(|j| Some((j, y[j]?)))
}

/// Une prevision a niveau local par rang dans la periode (`LLP`).
fn periodique(y: &Serie, total: usize, periode: usize) -> Result<Courbe> {
    let mut y = y.to_vec();
    for i in 1..periode {
        if y[i].is_none() {
            let fin = suivante(&y, i)
                .ok_or_else(|| anyhow!("Unable to predict: a whole phase has no value"))?;
            combler(&mut y, i, fin);
        }
    }
    let mut out = vec![(0.0, 0.0); total];
    for i in 0..periode {
        let phase: Vec<_> = y[i..].iter().step_by(periode).copied().collect();
        let rangs = (i..total).step_by(periode);
        for (j, v) in rangs.clone().zip(niveau(&phase, rangs.len())) {
            out[j] = v;
        }
    }
    Ok(out)
}

/// Periode de la serie : le plus haut des maximums locaux de
/// l'autocorrelation, un maximum plus tardif devant depasser de 0,01.
fn periode(y: &Serie) -> Option<usize> {
    let mut y = y.to_vec();
    for i in 1..y.len() {
        if y[i].is_none() {
            let fin = suivante(&y, i).unwrap_or((y.len(), y[i - 1].unwrap_or(0.0)));
            combler(&mut y, i, fin);
        }
    }
    let n = y.len();
    let v: Vec<f64> = y.into_iter().flatten().collect();
    let moyenne = v.iter().sum::<f64>() / n as f64;
    let d: Vec<f64> = v.iter().map(|v| v - moyenne).collect();
    let c = |k: usize| d.iter().zip(&d[k..]).map(|(a, b)| a * b).sum::<f64>();
    let c0 = c(0);
    if c0 == 0.0 {
        return None;
    }
    let c: Vec<f64> = (0..n).map(|k| c(k) / c0).collect();
    let (mut haut, mut periode) = (0.0, None);
    for k in 1..n.saturating_sub(1) {
        if c[k] > c[k - 1] && c[k] > c[k + 1] && c[k] > haut + 0.01 {
            (haut, periode) = (c[k], Some(k));
        }
    }
    periode
}

/// Moyenne de la tendance et de la periode, selon leurs variances (`LLP5`).
fn melange(tendance: Courbe, periodique: Courbe) -> Courbe {
    let mut pire = 0.0f64;
    tendance
        .iter()
        .zip(&periodique)
        .map(|((a, v), (b, w))| {
            pire = pire.max(*w);
            let part = if v + pire > 0.0 {
                pire / (v + pire)
            } else {
                0.0
            };
            (part * a + (1.0 - part) * b, part * v)
        })
        .collect()
}

/// Minimum d'une fonction d'une variable, depuis 1 : quasi-Newton (BFGS) a
/// derivee calculee par difference.
fn minimiser(f: impl Fn(f64) -> f64) -> f64 {
    let pente = |x: f64, fx: f64| {
        let z = x + 1e-10 * x.abs().max(1.0);
        (f(z) - fx) / (z - x)
    };
    let mut x = 1.0f64;
    let mut fx = f(x);
    let mut g = pente(x, fx);
    let mut h = 1.0;
    let mut pas = -g;
    for _ in 0..200 {
        let (xn, fnv) = avancer(&f, x, fx, g, pas);
        pas = xn - x;
        (x, fx) = (xn, fnv);
        if !fx.is_finite() || pas.abs() / x.abs().max(1.0) < PRECISION {
            break;
        }
        let avant = g;
        g = pente(x, fx);
        if g.abs() * x.abs().max(1.0) / fx.max(1.0) < 1e-3 {
            break;
        }
        let dg = g - avant;
        let hd = h * dg;
        if dg * pas > (3e-8 * (dg * dg) * (pas * pas)).sqrt() {
            let fac = 1.0 / (dg * pas);
            let fae = dg * hd;
            let fad = 1.0 / fae;
            let u = fac * pas - fad * hd;
            h += fac * pas * pas - fad * hd * hd + fae * u * u;
        }
        pas = -(h * g);
    }
    x
}

/// Plus petit pas utile de la recherche.
const PRECISION: f64 = 4.0 * f64::EPSILON;

/// Recule depuis `x0 + p` jusqu'a une baisse suffisante, par interpolation.
fn avancer(f: impl Fn(f64) -> f64, x0: f64, f0: f64, g: f64, p: f64) -> (f64, f64) {
    let p = p.clamp(-100.0, 100.0);
    let pente = g * p;
    let test = p.abs() / x0.abs().max(1.0);
    let minimum = if test == 0.0 { 1.0 } else { PRECISION / test };
    let mut al = 1.0;
    let (mut al2, mut f2) = (0.0, 0.0);
    loop {
        let x = x0 + al * p;
        let fx = f(x);
        if !fx.is_finite() || al < minimum || fx <= f0 + 1e-4 * al * pente {
            return (x, fx);
        }
        let mut t;
        if al == 1.0 {
            t = -pente / (2.0 * (fx - f0 - pente));
        } else {
            let r1 = fx - f0 - al * pente;
            let r2 = f2 - f0 - al2 * pente;
            let a = (r1 / (al * al) - r2 / (al2 * al2)) / (al - al2);
            let b = (-al2 * r1 / (al * al) + al * r2 / (al2 * al2)) / (al - al2);
            let d = b * b - 3.0 * a * pente;
            t = if a == 0.0 {
                -pente / (2.0 * b)
            } else if d < 0.0 {
                0.5 * al
            } else if b <= 0.0 {
                (-b + d.sqrt()) / (3.0 * a)
            } else {
                -pente / (b + d.sqrt())
            };
            t = t.min(0.5 * al);
        }
        (al2, f2) = (al, fx);
        al = t.max(0.1 * al);
    }
}

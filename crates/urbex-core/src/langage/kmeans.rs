//! `kmeans` : partage les lignes en `k` groupes par l'algorithme de Lloyd.

use super::commandes::poser;
use super::geo::{booleen, option};
use super::valeur::{Ligne, Nb, Val};
use super::{nu, Options, Tab};
use anyhow::{bail, Result};

#[derive(Clone, Copy)]
enum Distance {
    L1,
    L2,
    Cosinus,
}

impl Distance {
    fn entre(self, a: &[f64], b: &[f64]) -> f64 {
        let somme = |f: fn(f64, f64) -> f64| a.iter().zip(b).map(|(x, y)| f(*x, *y)).sum::<f64>();
        match self {
            Distance::L1 => somme(|x, y| (x - y).abs()),
            Distance::L2 => somme(|x, y| (x - y).powi(2)).sqrt(),
            Distance::Cosinus => {
                let norme = |v: &[f64]| v.iter().map(|x| x * x).sum::<f64>().sqrt();
                let (n, m) = (norme(a), norme(b));
                if n == 0.0 || m == 0.0 {
                    return f64::from(u8::from(n != m));
                }
                1.0 - somme(|x, y| x * y) / n / m
            }
        }
    }
}

/// Un partage : le groupe de chaque point, les centres et la somme des
/// distances de chaque point a son centre.
struct Partage {
    groupes: Vec<usize>,
    centres: Vec<Vec<f64>>,
    ecart: f64,
}

impl Partage {
    /// Nombre de points de chaque groupe.
    fn tailles(&self) -> Vec<usize> {
        let mut t = vec![0; self.centres.len()];
        self.groupes.iter().for_each(|g| t[*g] += 1);
        t
    }
}

struct Reglages {
    distance: Distance,
    essais: usize,
    tours: usize,
    seuil: f64,
}

/// Suite pseudo-aleatoire (xorshift64*), toujours la meme : Splunk en change a
/// chaque recherche.
struct Alea(u64);

impl Alea {
    fn sous(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        // Les bits de poids fort sont les mieux repartis.
        (((self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) * n as u64) >> 32) as usize
    }
}

impl Reglages {
    /// Met chaque point dans le groupe du centre le plus proche.
    fn placer(&self, points: &[Vec<f64>], p: &mut Partage) {
        p.ecart = 0.0;
        p.groupes.clear();
        for x in points {
            let mut proche = (0, f64::INFINITY);
            for (i, c) in p.centres.iter().enumerate() {
                let d = self.distance.entre(x, c);
                if d < proche.1 {
                    proche = (i, d);
                }
            }
            p.groupes.push(proche.0);
            p.ecart += proche.1;
        }
    }

    /// Place chaque centre a la moyenne de ses points.
    fn centrer(points: &[Vec<f64>], p: &mut Partage) {
        let tailles = p.tailles();
        for (c, n) in p.centres.iter_mut().zip(&tailles) {
            if *n > 0 {
                c.fill(0.0);
            }
        }
        for (x, g) in points.iter().zip(&p.groupes) {
            for (c, v) in p.centres[*g].iter_mut().zip(x) {
                *c += v / tailles[*g] as f64;
            }
        }
    }

    fn essayer(&self, points: &[Vec<f64>], k: usize, alea: &mut Alea) -> Partage {
        // Les centres de depart sont `k` points distincts, tires au hasard.
        let mut rangs: Vec<usize> = (0..points.len()).collect();
        for i in 0..k {
            let j = i + alea.sous(points.len() - i);
            rangs.swap(i, j);
        }
        let mut p = Partage {
            groupes: Vec::new(),
            centres: rangs[..k].iter().map(|i| points[*i].clone()).collect(),
            ecart: f64::INFINITY,
        };
        self.placer(points, &mut p);
        for _ in 0..self.tours {
            let (ecart, groupes) = (p.ecart, p.groupes.clone());
            Self::centrer(points, &mut p);
            self.placer(points, &mut p);
            if p.groupes == groupes || (ecart - p.ecart).abs() < self.seuil {
                break;
            }
        }
        Self::centrer(points, &mut p);
        p.ecart = points
            .iter()
            .zip(&p.groupes)
            .map(|(x, g)| self.distance.entre(x, &p.centres[*g]))
            .sum();
        p
    }

    /// Le meilleur de plusieurs essais.
    fn partager(&self, points: &[Vec<f64>], k: usize, alea: &mut Alea) -> Partage {
        let mut meilleur = self.essayer(points, k, alea);
        for _ in 1..self.essais {
            let p = self.essayer(points, k, alea);
            if p.ecart < meilleur.ecart {
                meilleur = p;
            }
        }
        meilleur
    }
}

/// `k=3` ou `k=2-5`.
fn bornes(s: &str) -> Result<(usize, usize)> {
    let lus = match s.split_once('-') {
        Some((a, b)) => (a.parse().ok(), b.parse().ok()),
        None => (s.parse().ok(), s.parse().ok()),
    };
    match lus {
        (Some(a), Some(b)) if a >= 2 && a <= b && b <= 1000 && b - a < 100 => Ok((a, b)),
        _ => bail!("The number of clusters ({s}) is invalid."),
    }
}

fn nombre(l: &Ligne, champ: &str) -> Option<f64> {
    match l.get(champ)? {
        Val::Txt(s) => Nb::lire(s.trim()).map(|n| n.v),
        v => v.f64(),
    }
}

fn six(v: f64) -> Val {
    Val::Txt(format!("{v:.6}"))
}

pub(super) fn commande(args: &str, mut tab: Tab) -> Result<Tab> {
    let o = Options::lire(
        args,
        &["k", "reps", "maxiters", "t", "cfield", "dt", "showcentroid"],
    );
    if let Some(x) = o
        .reste
        .iter()
        .find(|x| !x.starts_with('"') && x.contains('='))
    {
        bail!("Invalid argument: '{x}'");
    }
    let entier = |nom, defaut| -> Result<usize> {
        Ok(option(&o, nom, "non-negative integer", |v| v.parse().ok())?.unwrap_or(defaut))
    };
    let (k, max) = bornes(&o.ou("k", "2"))?;
    let r = Reglages {
        distance: match o.ou("dt", "sq").to_lowercase().as_str() {
            "l1" | "l1norm" | "cityblock" | "cb" => Distance::L1,
            // La distance au carre donne les memes groupes, et Splunk compte
            // alors l'ecart comme pour `l2`.
            "l2" | "l2norm" | "sq" | "sqeuclidean" => Distance::L2,
            "cos" | "cosine" => Distance::Cosinus,
            _ => bail!("The distance type '{}' is invalid.", o.ou("dt", "")),
        },
        essais: entier("reps", 10)?,
        tours: entier("maxiters", 10_000)?,
        seuil: option(&o, "t", "numerical", |v| Nb::lire(v).map(|n| n.v))?.unwrap_or(0.0),
    };
    if r.essais == 0 || r.tours == 0 {
        bail!("The reps or maxIter value is invalid.");
    }
    if r.seuil < 0.0 {
        bail!("The threshold '{:.6}' is invalid.", r.seuil);
    }
    let montrer = booleen(&o, "showcentroid", true)?;
    let mut champs: Vec<String> = Vec::new();
    for c in o.reste.iter().map(|c| nu(c)) {
        if champs.contains(&c) {
            bail!("Field '{c}' should not be specified more than once.");
        }
        champs.push(c);
    }
    if champs.is_empty() {
        // Tous les champs dont chaque ligne porte un nombre.
        champs = tab.colonnes();
        champs.retain(|c| !c.starts_with('_') && tab.lignes.iter().all(|l| nombre(l, c).is_some()));
    }

    let mut points = Vec::new();
    tab.lignes.retain(|l| {
        let p: Option<Vec<f64>> = champs.iter().map(|c| nombre(l, c)).collect();
        let garde = p.is_some();
        points.extend(p);
        garde
    });
    if points.is_empty() || champs.is_empty() {
        return Ok(Tab::default());
    }
    let mut alea = Alea(0x9E37_79B9_7F4A_7C15);
    if k < max {
        if points.len() <= max {
            return Ok(Tab::default());
        }
        let taille = |i: usize| format!("cluster{i}_size");
        let mut cols = vec!["clusters".to_string(), "distortion".to_string()];
        cols.extend((1..=max).map(taille));
        let lignes = (k..=max).map(|k| {
            let p = r.partager(&points, k, &mut alea);
            let mut l = Ligne::from([
                (cols[0].clone(), Val::nb(k as f64)),
                (cols[1].clone(), six(p.ecart)),
            ]);
            let tailles = p.tailles().into_iter().enumerate();
            l.extend(tailles.map(|(i, n)| (taille(i + 1), Val::nb(n as f64))));
            l
        });
        let lignes = lignes.collect();
        return Ok(Tab::de(cols, lignes));
    }

    // Le numero du groupe est la premiere colonne.
    let groupe = o.ou("cfield", "CLUSTERNUM");
    let fixe = !tab.cols.is_empty();
    if !fixe {
        let centres = champs.iter().filter(|_| montrer && points.len() > k);
        tab.cols = tab.colonnes();
        tab.cols.extend(centres.map(|c| format!("centroid_{c}")));
        tab.cols.sort();
        tab.cols.dedup();
    }
    tab.cols.retain(|c| *c != groupe);
    if points.len() > k || !fixe {
        tab.cols.insert(0, groupe.clone());
    }
    if points.len() <= k {
        tab.lignes.iter_mut().for_each(|l| drop(l.remove(&groupe)));
        return Ok(tab);
    }
    let p = r.partager(&points, k, &mut alea);
    let mut lignes: Vec<(usize, Ligne)> = p.groupes.iter().copied().zip(tab.lignes).collect();
    lignes.sort_by_key(|l| l.0);
    for (g, l) in &mut lignes {
        if montrer {
            for (c, v) in champs.iter().zip(&p.centres[*g]) {
                poser(l, format!("centroid_{c}"), six(*v));
            }
        }
        poser(l, groupe.clone(), Val::nb((*g + 1) as f64));
    }
    tab.lignes = lignes.into_iter().map(|l| l.1).collect();
    Ok(tab)
}

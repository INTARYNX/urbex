//! `anomalydetection` : lignes dont les valeurs sont rares ou eloignees des autres. Les formules sont relevees
//! sur les reponses de Splunk.

use super::commandes::{outlier, poser};
use super::geo::option;
use super::valeur::{arrondir, Ligne, Nb, Val};
use super::{mots, nu, Options, Tab};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

pub(super) fn commande(args: &str, mut tab: Tab) -> Result<Tab> {
    let m = mots(args);
    let methode = Options::des_mots(m.clone(), &["method"]);
    let genre = methode.ou("method", "histogram").to_lowercase();
    if genre == "iqr" {
        // `filter`, l'action par defaut des autres methodes, est toleree.
        let mut reste = methode.reste;
        reste.retain(|x| !x.eq_ignore_ascii_case("action=filter"));
        outlier(&reste.join(" "), &mut tab)?;
        return Ok(tab);
    }
    let noms: &[&str] = match genre.as_str() {
        "histogram" => &["method", "action", "pthresh", "cutoff"],
        "zscore" => &["method", "action", "pthresh"],
        _ => bail!(
            "The 'method' option value is invalid. It must be 'histogram', 'zscore', or 'iqr'."
        ),
    };
    let o = Options::des_mots(m, noms);
    let action = o.ou("action", "filter").to_lowercase();
    if !["filter", "annotate", "summary"].contains(&action.as_str()) {
        bail!("The 'action' option value is invalid for this method. It must be 'filter' (default), 'annotate', or 'summary'.");
    }
    let seuil = option(&o, "pthresh", "numerical", |v| Nb::lire(v).map(|n| n.v))?;
    if seuil.is_some_and(|s| !(0.0..=1.0).contains(&s)) {
        bail!("The 'pthresh' option value is invalid. It must be >= 0.0 and <= 1.0.");
    }
    let mut voulus: Vec<String> = Vec::new();
    for x in &o.reste {
        if !x.starts_with('"') && x.contains('=') {
            bail!("Invalid argument: '{x}'");
        }
        let x = nu(x);
        if voulus.contains(&x) {
            bail!("Field '{x}' should not be specified more than once.");
        }
        voulus.push(x);
    }
    let mut champs = tab.colonnes();
    champs.retain(|c| match voulus.is_empty() {
        true => !c.starts_with('_'),
        false => voulus.contains(c),
    });
    champs.sort();
    let champs: Vec<Champ> = champs
        .into_iter()
        .map(|c| Champ::lire(c, &tab.lignes))
        .filter(|c| c.n > 0)
        .collect();
    if champs.is_empty() {
        return Ok(Tab::default());
    }
    let mut avant = tab.colonnes();
    let mut rendu = match genre.as_str() {
        "zscore" => ecarts(champs, tab, &action, seuil.unwrap_or(0.01)),
        _ => {
            let abaisser = super::geo::booleen(&o, "cutoff", true)?;
            let seuil = seuil.filter(|s| *s > 0.0);
            histogramme(champs, tab, &action, seuil, abaisser)
        }
    };
    // Un champ que les lignes gardees n'ont pas reste une colonne.
    if rendu.cols.is_empty() && action != "summary" {
        avant.extend(rendu.colonnes());
        avant.sort();
        avant.dedup();
        rendu.cols = avant;
    }
    Ok(rendu)
}

/// Les valeurs d'un champ, ligne par ligne.
struct Champ {
    nom: String,
    textes: Vec<Option<String>>,
    /// Lignes ou le champ n'est ni absent ni vide.
    n: usize,
    /// Nombres des lignes remplies, s'ils le sont tous.
    nombres: Option<Vec<f64>>,
}

impl Champ {
    fn lire(nom: String, lignes: &[Ligne]) -> Champ {
        let textes: Vec<Option<String>> =
            lignes.iter().map(|l| l.get(&nom).map(Val::texte)).collect();
        let remplis = || textes.iter().flatten().filter(|t| !t.is_empty());
        Champ {
            n: remplis().count(),
            nombres: remplis().map(|t| Nb::lire(t.trim()).map(|n| n.v)).collect(),
            nom,
            textes,
        }
    }

    fn comptes(&self) -> BTreeMap<&str, usize> {
        let mut m = BTreeMap::new();
        for t in self.textes.iter().flatten().filter(|t| !t.is_empty()) {
            *m.entry(t.as_str()).or_default() += 1;
        }
        m
    }

    /// Probabilite de la valeur de chaque ligne : frequence de sa valeur ou,
    /// pour des nombres, de son intervalle.
    fn probabilites(&self) -> Vec<f64> {
        let total = self.textes.len();
        let manquants = total - self.n;
        // Chaque valeur distincte ajoute 0,1 a son compte.
        let lisser = |compte: usize, distincts: usize| {
            (compte as f64 + 0.1) / (self.n as f64 + 0.1 * distincts as f64)
        };
        let Some(v) = self.nombres.as_ref().filter(|_| manquants == 0) else {
            let comptes = self.comptes();
            let distincts = comptes.len() + usize::from(manquants > 0);
            let compte = |t: &Option<String>| match t {
                None => manquants,
                // Un texte vide compte comme absent, mais ne se retrouve pas.
                Some(t) => comptes.get(t.as_str()).copied().unwrap_or(0),
            };
            return self
                .textes
                .iter()
                .map(|t| lisser(compte(t), distincts))
                .collect();
        };
        let min = v.iter().copied().fold(f64::INFINITY, f64::min);
        let (_, ecart) = moyenne_et_ecart(v);
        let largeur = 3.5 * ecart / (total as f64).cbrt();
        // Sans largeur, seule compte la derniere ecriture du nombre.
        let dernier = self.textes.last().cloned().flatten().unwrap_or_default();
        let place = |x: f64| match largeur > 0.0 {
            true => ((x - min) / largeur).floor() as i64,
            false => 0,
        };
        let mut comptes: BTreeMap<i64, usize> = BTreeMap::new();
        for (x, t) in v.iter().zip(self.textes.iter().flatten()) {
            *comptes.entry(place(*x)).or_default() += usize::from(largeur > 0.0 || *t == dernier);
        }
        let textes = self.textes.iter().flatten();
        v.iter()
            .zip(textes)
            .map(|(x, t)| {
                // Un nombre borde de blancs ne se retrouve pas non plus.
                let compte = match t.trim() == t {
                    true => comptes[&place(*x)],
                    false => 0,
                };
                lisser(compte, comptes.len())
            })
            .collect()
    }
}

/// Moyenne et ecart-type de l'echantillon.
fn moyenne_et_ecart(v: &[f64]) -> (f64, f64) {
    let n = v.len() as f64;
    if v.iter().all(|x| *x == v[0]) {
        return (v[0], 0.0);
    }
    let m = v.iter().sum::<f64>() / n;
    let carres: f64 = v.iter().map(|x| (x - m).powi(2)).sum();
    (m, (carres / (n - 1.0)).sqrt())
}

fn dec(v: f64, n: usize) -> Val {
    let s = format!("{v:.n$}");
    // Splunk n'ecrit pas « -0.0000 ».
    Val::Txt(match s.trim_start_matches(['-', '0', '.']).is_empty() {
        true => s.trim_start_matches('-').into(),
        false => s,
    })
}

fn oui(b: bool) -> Val {
    Val::txt(if b { "YES" } else { "NO" })
}

fn histogramme(
    champs: Vec<Champ>,
    mut tab: Tab,
    action: &str,
    seuil: Option<f64>,
    abaisser: bool,
) -> Tab {
    let probas: Vec<Vec<f64>> = champs.iter().map(Champ::probabilites).collect();
    let n = tab.lignes.len();
    let logs: Vec<f64> = (0..n)
        .map(|i| probas.iter().map(|p| p[i].ln()).sum())
        .collect();
    let mut tries = logs.clone();
    tries.sort_by(f64::total_cmp);
    let (q1, q3) = (tries[n / 4], tries[n / 4 * 3]);
    let jusqu_a = |s: f64| tries.partition_point(|x| *x <= s);
    let limite = match seuil {
        Some(p) => p.ln(),
        None => {
            let formule = q1 - 1.5 * (q3 - q1);
            // `cutoff` retient la plus petite probabilite, ou la troisieme a
            // partir de 10 000 lignes, si cela laisse moins d'anomalies.
            let bas = tries[if n < 10_000 { 0 } else { 2 }];
            match abaisser && jusqu_a(bas) < jusqu_a(formule) {
                true => bas,
                false => formule,
            }
        }
    };
    if action == "summary" {
        tab.lignes = vec![Ligne::from([
            ("1st_quartile".to_string(), dec(q1, 6)),
            ("3rd_quartile".into(), dec(q3, 6)),
            ("max_logprob".into(), dec(tries[n - 1], 6)),
            ("min_logprob".into(), dec(tries[0], 6)),
            ("num_anomalies".into(), Val::nb(jusqu_a(limite) as f64)),
            ("thresh".into(), dec(limite, 6)),
        ])];
        return tab;
    }
    // Plus forte probabilite de chaque champ depuis la premiere ligne.
    let mut max = vec![0.0f64; champs.len()];
    let mut lignes = Vec::new();
    for (i, mut l) in std::mem::take(&mut tab.lignes).into_iter().enumerate() {
        let mut cause = (0, f64::INFINITY);
        for (c, p) in probas.iter().enumerate() {
            max[c] = max[c].max(p[i]);
            if p[i] / max[c] < cause.1 {
                cause = (c, p[i] / max[c]);
            }
        }
        if logs[i] <= limite {
            let c = cause.0;
            for (nom, v) in [
                ("log_event_prob", dec(logs[i], 4)),
                ("max_freq", dec(max[c], 5)),
                ("probable_cause", Val::txt(&champs[c].nom)),
                ("probable_cause_freq", dec(probas[c][i], 5)),
            ] {
                poser(&mut l, nom.into(), v);
            }
        } else if action == "filter" {
            continue;
        }
        lignes.push(l);
    }
    tab.lignes = lignes;
    tab
}

/// Probabilite qu'une loi normale depasse `z` ecarts-types, `z` positif.
fn queue_normale(z: f64) -> f64 {
    let densite = (-z * z / 2.0).exp() / (2.0 * std::f64::consts::PI).sqrt();
    if z < 3.0 {
        // Serie de la fonction de repartition.
        let (mut terme, mut somme, mut k) = (z, z, 1.0);
        while terme > 1e-17 {
            k += 2.0;
            terme *= z * z / k;
            somme += terme;
        }
        return 0.5 - densite * somme;
    }
    let fraction = (1..=60).rev().fold(z, |f, k| z + f64::from(k) / f);
    densite / fraction
}

/// Lignes qu'il faut a un champ pour que `zscore` le retienne.
const LIGNES_MIN: usize = 100;
/// Part d'anomalies au-dela de laquelle un champ est ignore.
const ANOMALIES_MAX: f64 = 0.05;
/// Part moyenne minimale des valeurs normales d'un champ.
const NORMALE_MIN: f64 = 0.01;

/// Ce que `zscore` sait d'un champ. Une frequence se juge a la moyenne des
/// comptes, un nombre a sa place dans une loi normale.
struct Bilan<'a> {
    champ: &'a Champ,
    comptes: BTreeMap<&'a str, usize>,
    /// Compte moyen des valeurs frequentes.
    usuel: f64,
    moyenne: f64,
    ecart: f64,
    rares: f64,
    eloignes: f64,
    soutien: f64,
    par_valeur: bool,
    par_nombre: bool,
}

impl<'a> Bilan<'a> {
    fn new(champ: &'a Champ, seuil: f64) -> Bilan<'a> {
        let (n, total) = (champ.n as f64, champ.textes.len() as f64);
        let comptes = champ.comptes();
        let moyen = n / comptes.len() as f64;
        let usuels: Vec<f64> = comptes
            .values()
            .map(|c| *c as f64)
            .filter(|c| c / moyen > seuil)
            .collect();
        // A 1, le seuil ne laisse aucune valeur normale.
        let connu = seuil < 1.0;
        let soutien = n / total;
        let mut b = Bilan {
            champ,
            comptes,
            usuel: n,
            moyenne: 0.0,
            ecart: 0.0,
            rares: 0.0,
            eloignes: 0.0,
            soutien: if connu { soutien } else { 0.0 },
            par_valeur: false,
            par_nombre: false,
        };
        if champ.n < LIGNES_MIN || !connu {
            return b;
        }
        b.usuel = usuels.iter().sum::<f64>() / usuels.len() as f64;
        let rares = b.comptes.values().map(|c| *c as f64);
        b.rares = rares
            .filter(|c| c / b.usuel * soutien <= seuil)
            .sum::<f64>()
            / n;
        b.par_valeur =
            b.comptes.len() > 1 && b.rares <= ANOMALIES_MAX && b.usuel / n >= NORMALE_MIN;
        if let Some(v) = &champ.nombres {
            (b.moyenne, b.ecart) = moyenne_et_ecart(v);
            if b.ecart > 0.0 {
                let loin = v.iter().filter(|x| b.queue(**x) <= seuil).count();
                b.eloignes = loin as f64 / total;
                b.par_nombre = b.eloignes <= ANOMALIES_MAX;
            }
        }
        b
    }

    fn queue(&self, x: f64) -> f64 {
        // Passer par le complement donne 0 aux valeurs tres eloignees.
        1.0 - (1.0 - queue_normale((x - self.moyenne).abs() / self.ecart))
    }

    fn resume(&self) -> Ligne {
        let pour_cent = |v: f64| dec(arrondir(v * 100.0, 4), 4);
        let mut l = Ligne::from([
            ("catAnoFreq%".to_string(), pour_cent(self.rares)),
            (
                "catNormFreq%".into(),
                pour_cent(self.usuel / self.champ.n as f64),
            ),
            ("count".into(), Val::nb(self.champ.n as f64)),
            ("distinct_count".into(), Val::nb(self.comptes.len() as f64)),
            ("fieldname".into(), Val::txt(&self.champ.nom)),
            ("isNum".into(), oui(self.champ.nombres.is_some())),
            ("supportFreq%".into(), pour_cent(self.soutien)),
            ("useCat".into(), oui(self.par_valeur)),
        ]);
        if self.champ.nombres.is_some() {
            l.insert("mean".into(), dec(self.moyenne, 6));
            l.insert("numAnoFreq%".into(), pour_cent(self.eloignes));
            l.insert("stdev".into(), dec(self.ecart, 6));
            l.insert("useNum".into(), oui(self.par_nombre));
        }
        l
    }
}

fn ecarts(champs: Vec<Champ>, mut tab: Tab, action: &str, seuil: f64) -> Tab {
    let bilans: Vec<Bilan> = champs.iter().map(|c| Bilan::new(c, seuil)).collect();
    if action == "summary" {
        tab.lignes = bilans.iter().map(Bilan::resume).collect();
        return tab;
    }
    let mut lignes = Vec::new();
    for (i, mut l) in std::mem::take(&mut tab.lignes).into_iter().enumerate() {
        let mut rare = false;
        for b in &bilans {
            let Some(t) = &b.champ.textes[i] else {
                continue;
            };
            let compte = b.comptes.get(t.as_str()).copied().unwrap_or(0);
            let valeur = b.par_valeur.then_some(compte as f64 / b.usuel * b.soutien);
            let nombre = Nb::lire(t.trim()).filter(|_| b.par_nombre);
            let nombre = nombre.map(|x| b.queue(x.v));
            for (genre, score) in [("Cat", valeur), ("Num", nombre)] {
                if let Some(s) = score.filter(|s| *s <= seuil) {
                    rare = true;
                    let nom = format!("Anomaly_Score_{genre}({})", b.champ.nom);
                    poser(&mut l, nom, dec(s, 6));
                }
            }
        }
        if rare || action == "annotate" {
            lignes.push(l);
        }
    }
    tab.lignes = lignes;
    tab
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_queue_de_la_loi_normale_est_continue() {
        assert!((queue_normale(1.96) - 0.024997895).abs() < 1e-8);
        assert!((queue_normale(2.9999999) - queue_normale(3.0)).abs() < 1e-8);
        assert!((queue_normale(3.0) - 0.0013498980).abs() < 1e-9);
        assert_eq!(queue_normale(0.0), 0.5);
    }
}

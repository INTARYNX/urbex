//! `iplocation` et `geostats`.

use super::agregats::{Accu, Agregat, Arg, Plan, Reduit, F};
use super::commandes::{arguments_de_stats, poser, sparkline};
use super::flux::{Connu, Prepare};
use super::valeur::{court, Ligne, Nb, Val};
use super::{nu, Moteur, Options, Tab};
use anyhow::{anyhow, bail, Result};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Valeur d'une option, lue par `f`, ou le refus de Splunk.
pub(super) fn option<T>(
    o: &Options,
    nom: &str,
    attendu: &str,
    f: impl Fn(&str) -> Option<T>,
) -> Result<Option<T>> {
    let Some(v) = o.texte(nom) else {
        return Ok(None);
    };
    match f(v) {
        Some(x) => Ok(Some(x)),
        None => bail!("Error in 'SearchProcessor': Invalid option value. Expecting a '{attendu}' for option '{nom}'. Instead got '{v}'."),
    }
}

pub(super) fn booleen(o: &Options, nom: &str, defaut: bool) -> Result<bool> {
    let lu = option(o, nom, "boolean", |v| match v.to_lowercase().as_str() {
        "t" | "true" | "1" | "yes" => Some(true),
        "f" | "false" | "0" | "no" => Some(false),
        _ => None,
    })?;
    Ok(lu.unwrap_or(defaut))
}

/// Cases d'une carte, a chaque niveau de zoom.
#[derive(Clone)]
pub struct Grille {
    lat: String,
    lon: String,
    pas_lat: f64,
    pas_lon: f64,
    zoom: i32,
}

/// Coordonnee a cinq decimales. Une moitie s'arrondit vers le haut, jugee sur
/// l'ecriture decimale du nombre et non sur sa valeur binaire.
fn degres(v: f64) -> Val {
    let texte = court(v);
    let moitie = texte
        .split_once('.')
        .is_some_and(|(_, d)| d.len() == 6 && d.ends_with('5'));
    Val::Txt(format!("{:.5}", if moitie { v + 1e-7 } else { v }))
}

/// Groupe des evenements dont la position est hors du globe.
const HORS_DU_GLOBE: &str = "";

impl Grille {
    fn lire(o: &Options) -> Result<Grille> {
        let nombre = |nom| option(o, nom, "numerical", |v| Nb::lire(v).map(|n| n.v));
        let (pas_lat, pas_lon) = match (nombre("binspanlat")?, nombre("binspanlong")?) {
            (Some(a), Some(b)) => (a, b),
            (None, None) => (22.5, 45.0),
            _ => bail!("binspanlat and binspanlong need to be set together."),
        };
        for (nom, pas, max) in [("latspan", pas_lat, 180.0), ("longspan", pas_lon, 360.0)] {
            if pas <= 0.0 || pas >= max {
                bail!("Error in 'GeoStatsProcessor': Invalid {nom}={pas:.6}. {nom} must be within the valid range of 0.0 and {max:.1}.");
            }
        }
        if (180.0 / pas_lat) * (360.0 / pas_lon) > f64::from(i32::MAX) {
            bail!("Error in 'GeoStatsProcessor': Invalid Quad tree");
        }
        let zoom = option(o, "maxzoomlevel", "integer", |v| v.parse().ok())?.unwrap_or(9);
        if !(0..=18).contains(&zoom) {
            bail!("Error in 'GeoStatsProcessor': Invalid maxzoomlevel={zoom}. Maxzoomlevel must be within the valid range of 0 and 18.");
        }
        Ok(Grille {
            lat: o.ou("latfield", "lat"),
            lon: o.ou("longfield", "lon"),
            pas_lat,
            pas_lon,
            zoom,
        })
    }

    pub fn champs(&self) -> [&str; 2] {
        [&self.lat, &self.lon]
    }

    /// Case de la ligne a chaque niveau ; aucune si elle n'a pas de position.
    pub fn cases(&self, l: &Ligne) -> Vec<String> {
        let [lat, lon] = self.champs().map(|c| l.get(c).and_then(Val::f64));
        let (Some(lat), Some(lon)) = (lat, lon) else {
            return Vec::new();
        };
        if !(-90.0..90.0).contains(&lat) || !(-180.0..180.0).contains(&lon) {
            return vec![HORS_DU_GLOBE.into()];
        }
        let cases = (0..=self.zoom).map(|z| {
            let n = f64::from(1 << z);
            let y = ((lat + 90.0) / (self.pas_lat / n)).floor();
            let x = ((lon + 180.0) / (self.pas_lon / n)).floor();
            format!("bin_id_zl_{z}_y_{y}_x_{x}")
        });
        cases.collect()
    }

    /// Ajoute a la ligne d'une case ses bornes et les champs de position.
    fn borner(&self, l: &mut Ligne, case: &str) {
        let n: Vec<f64> = case.split('_').filter_map(|s| s.parse().ok()).collect();
        let [z, y, x] = n[..] else { return };
        let (lat, lon) = (self.pas_lat / z.exp2(), self.pas_lon / z.exp2());
        for (nom, v) in [
            ("east", (x + 1.0) * lon - 180.0),
            ("north", (y + 1.0) * lat - 90.0),
            ("south", y * lat - 90.0),
            ("west", x * lon - 180.0),
        ] {
            l.insert(format!("_geo_bounds_{nom}"), degres(v));
        }
        l.insert("_geo_lat_field".into(), Val::txt(&self.lat));
        l.insert("_geo_long_field".into(), Val::txt(&self.lon));
    }
}

/// Series qui gardent leur nom, les autres allant dans `OTHER`. Splunk calcule
/// `score` dans chaque case, puis classe les series sur la somme des cases.
fn series_gardees(
    lignes: &[(String, Ligne)],
    by: &str,
    score: &Agregat,
    limite: usize,
) -> HashSet<String> {
    let mut sommes: BTreeMap<String, Option<f64>> = BTreeMap::new();
    for (_, l) in lignes {
        let mut a = score.accu();
        score.pousser(&mut a, l);
        let serie = l.get(by).map(Val::texte).unwrap_or_default();
        let somme = sommes.entry(serie).or_default();
        if let Some(v) = a.resultat().f64() {
            *somme = Some(somme.unwrap_or(0.0) + v);
        }
    }
    let mut series: Vec<_> = sommes.into_iter().collect();
    // Une serie sans score passe apres les autres ; a egalite, ordre des noms.
    series.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(Ordering::Equal));
    series.into_iter().take(limite).map(|s| s.0).collect()
}

impl Moteur<'_> {
    pub(super) fn geostats<'a>(&'a self, args: &str, connu: &Connu) -> Result<Prepare<'a>> {
        let o = Options::lire(
            args,
            &[
                "translatetoxy",
                "latfield",
                "longfield",
                "outputlatfield",
                "outputlongfield",
                "globallimit",
                "locallimit",
                "binspanlat",
                "binspanlong",
                "maxzoomlevel",
            ],
        );
        if args.is_empty() {
            bail!("Invalid search arguments for geostats.");
        }
        let entier = |nom| option(&o, nom, "non-negative integer", |v| v.parse::<usize>().ok());
        let limite = entier("globallimit")?.unwrap_or(10);
        // Splunk accepte `locallimit`, sans effet.
        entier("locallimit")?;
        let croise = booleen(&o, "translatetoxy", true)?;
        let grille = Grille::lire(&o)?;
        let (sortie_lat, sortie_lon) = (
            o.ou("outputlatfield", "latitude"),
            o.ou("outputlongfield", "longitude"),
        );

        let (aggs, by) = arguments_de_stats(&o.reste.join(" "))?;
        if by.iter().any(|c| c == "geobin") {
            bail!("Repeated group-by field 'geobin'.");
        }
        if croise && by.len() > 1 {
            bail!("Multiple split-by/group-by fields not allowed in geoviz when rendering using pie-chart. Use translatetoxy=false.");
        }
        let mut noms = BTreeSet::new();
        if let Some(a) = aggs.iter().find(|a| !noms.insert(a.nom.clone())) {
            bail!(
                "1 duplicate rename field(s). Duplicate renames: [{}].",
                a.nom
            );
        }
        // Le classement des series prend pour fonction le premier nom de colonne.
        let croise_par = by.first().filter(|_| croise).cloned();
        let mut score = None;
        if croise_par.is_some() {
            let Some(premier) = noms.first() else {
                bail!("At least one data field must be specified.");
            };
            if limite > 0 {
                let s = Agregat::lire(premier)?;
                if matches!(&s.arg, Arg::Champ(c) if c.contains('*')) {
                    bail!("The number of wildcards between field specifier '{premier}' and rename specifier 'score' do not match.");
                }
                score = Some(s);
            }
        }

        let a_joker = |a: &Agregat| matches!(&a.arg, Arg::Champ(c) if c.contains('*'));
        let aggs = match &connu.colonnes {
            None if aggs.iter().any(a_joker) => return Ok(Prepare::Colonnes),
            None => aggs,
            Some(cols) => {
                let cols = cols.iter().filter(|c| !by.contains(c)).cloned();
                Agregat::developper(aggs, &cols.collect::<Vec<_>>())
            }
        };
        // Splunk calcule la position avec ces memes fonctions, et ne rend pas
        // celles que la recherche demande.
        let prises: Vec<bool> = aggs
            .iter()
            .map(|a| {
                matches!(a.f, F::Sum | F::Count)
                    && matches!(&a.arg, Arg::Champ(c) if grille.champs().contains(&c.as_str()))
            })
            .collect();
        let mut calculs = aggs.clone();
        for c in grille.champs() {
            calculs.push(Agregat {
                f: F::Sum,
                arg: Arg::Champ(c.to_string()),
                nom: String::new(),
                par_defaut: true,
            });
        }
        let plan = Plan::sur_une_carte(calculs, grille.clone(), by.clone());
        let periode = self.periode;
        Ok(Prepare::pret(plan, move |r: Reduit| {
            let etendue = r.etendue;
            let mut positions: BTreeMap<String, (f64, f64, f64)> = BTreeMap::new();
            let mut lignes: Vec<(String, Ligne)> = Vec::new();
            let mut hors = 0;
            for (mut k, accus) in r.tries() {
                let case = k.remove(0);
                let (accus, position) = accus.split_at(aggs.len());
                let n = position[0].compte();
                if case == HORS_DU_GLOBE {
                    hors += n;
                    continue;
                }
                let somme = |a: &Accu| a.resultat().f64().unwrap_or(0.0);
                let p = positions.entry(case.clone()).or_default();
                p.0 += somme(&position[0]);
                p.1 += somme(&position[1]);
                p.2 += n as f64;
                let mut l: Ligne = by
                    .iter()
                    .cloned()
                    .zip(k.into_iter().map(Val::Txt))
                    .collect();
                for ((g, a), prise) in aggs.iter().zip(accus).zip(&prises) {
                    let v = match g.f {
                        _ if *prise => Val::Nul,
                        F::Sparkline => sparkline(a, etendue, periode),
                        _ => a.resultat(),
                    };
                    poser(&mut l, g.nom.clone(), v);
                }
                lignes.push((case, l));
            }

            if hors > 0 {
                self.backend.avertir(format!("Forced to skip results in geostats due to invalid latitude/longitude count='{hors}'."));
            }

            let mut cols = vec!["geobin".to_string()];
            if let Some(serie) = &croise_par {
                let gardees = score.map(|s| series_gardees(&lignes, serie, &s, limite));
                let mut cases: BTreeMap<String, Ligne> = BTreeMap::new();
                for (case, mut l) in lignes {
                    let s = l.remove(serie).map(|v| v.texte()).unwrap_or_default();
                    let s = match &gardees {
                        Some(g) if !g.contains(&s) => "OTHER",
                        _ if s.is_empty() => "VALUE",
                        _ => &s,
                    };
                    for a in &aggs {
                        // Dans `OTHER`, la derniere serie remplace les autres.
                        if let Some(v) = l.remove(&a.nom) {
                            let nom = match aggs.len() {
                                1 => s.to_string(),
                                _ => format!("{}: {s}", a.nom),
                            };
                            cases.entry(case.clone()).or_default().insert(nom, v);
                        }
                    }
                }
                lignes = cases.into_iter().collect();
            } else if croise {
                cols.extend([sortie_lat.clone(), sortie_lon.clone()]);
                let presents: BTreeSet<&String> = lignes.iter().flat_map(|l| l.1.keys()).collect();
                cols.extend(presents.into_iter().cloned());
            } else {
                cols.extend(by);
                cols.extend(aggs.iter().map(|a| a.nom.clone()));
            }
            let mut vues = HashSet::new();
            cols.retain(|c| vues.insert(c.clone()));

            let lignes = lignes.into_iter().map(|(case, mut l)| {
                let (lat, lon, n) = positions[&case];
                grille.borner(&mut l, &case);
                for (nom, somme) in [(&sortie_lat, lat), (&sortie_lon, lon)] {
                    l.insert(nom.clone(), degres(somme / n));
                }
                l.insert("geobin".into(), Val::Txt(case));
                l
            });
            Ok(Tab::de(cols, lignes.collect()))
        }))
    }

    pub(super) fn iplocation(&self, args: &str, mut tab: Tab) -> Result<Tab> {
        let o = Options::lire(args, &["prefix", "allfields", "lang"]);
        let tous = booleen(&o, "allfields", false)?;
        let champ = o
            .reste
            .first()
            .map(|s| nu(s))
            .ok_or_else(|| anyhow!("An IP Address field is required."))?;
        let lieux = self.contexte()?.geoip.lieux()?;
        let (prefixe, langue) = (o.ou("prefix", ""), o.ou("lang", "en"));
        let nom = |n: &str| format!("{prefixe}{n}");
        // Les champs s'ajoutent des qu'une ligne a une adresse, meme invalide.
        if !tab.cols.is_empty() && tab.lignes.iter().any(|l| l.contains_key(&champ)) {
            for (c, toujours) in [
                ("City", true),
                ("Continent", false),
                ("Country", true),
                ("MetroCode", false),
                ("Region", true),
                ("Timezone", false),
                ("lat", true),
                ("lon", true),
            ] {
                if (tous || toujours) && !tab.cols.contains(&nom(c)) {
                    tab.cols.push(nom(c));
                }
            }
        }
        for l in &mut tab.lignes {
            let Some(ip) = l.get(&champ).filter(|v| !matches!(v, Val::Mv(_))) else {
                continue;
            };
            let Some(lieu) = lieux.chercher(&ip.texte(), &langue)? else {
                continue;
            };
            let mut champs = vec![
                ("City", lieu.ville),
                ("Country", lieu.pays),
                ("Region", lieu.region),
            ];
            if tous {
                champs.extend([
                    ("Continent", lieu.continent),
                    ("MetroCode", lieu.metro),
                    ("Timezone", lieu.fuseau),
                ]);
            }
            l.extend(champs.into_iter().map(|(c, v)| (nom(c), Val::Txt(v))));
            for (c, v) in [("lat", lieu.latitude), ("lon", lieu.longitude)] {
                l.insert(nom(c), v.map_or(Val::txt(""), degres));
            }
        }
        Ok(tab)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_coordonnees_s_arrondissent_comme_chez_splunk() {
        for (v, attendu) in [
            (0.320715, "0.32072"),
            (-0.021495, "-0.02149"),
            (20.390625, "20.39063"),
            (7.743124999999999, "7.74312"),
            (-0.000003, "-0.00000"),
            (12.0, "12.00000"),
        ] {
            assert_eq!(degres(v).texte(), attendu);
        }
    }
}

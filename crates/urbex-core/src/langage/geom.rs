//! `geom`: the outline of the country each row names, as Splunk adds it from its
//! `geo_countries` collection.

use super::valeur::Val;
use super::{nu, Moteur, Options, Tab};
use anyhow::{anyhow, bail, Result};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

/// Outlines of the countries: Natural Earth, public domain, as packaged by world-atlas.
const ATLAS: &str = include_str!("geom/pays.json");

/// Names under which a country of the atlas is also asked: those of Splunk's
/// collection, then those of the databases `iplocation` reads.
const AUTRES_NOMS: &[(&str, &[&str])] = &[
    ("Antigua and Barb.", &["Antigua and Barbuda"]),
    ("Bosnia and Herz.", &["Bosnia and Herzegovina"]),
    ("Br. Indian Ocean Ter.", &["British Indian Ocean Territory"]),
    ("British Virgin Is.", &["British Virgin Islands"]),
    ("Cayman Is.", &["Cayman Islands"]),
    ("Central African Rep.", &["Central African Republic"]),
    ("Congo", &["Republic of the Congo"]),
    ("Cook Is.", &["Cook Islands"]),
    ("Curaçao", &["Curacao"]),
    ("Côte d'Ivoire", &["Ivory Coast"]),
    ("Czechia", &["Czech Republic"]),
    ("Dem. Rep. Congo", &["Democratic Republic of the Congo"]),
    ("Dominican Rep.", &["Dominican Republic"]),
    ("Eq. Guinea", &["Equatorial Guinea"]),
    ("Faeroe Is.", &["Faroe Islands"]),
    ("Falkland Is.", &["Falkland Islands"]),
    ("Fr. Polynesia", &["French Polynesia"]),
    ("Fr. S. Antarctic Lands", &["French Southern Territories"]),
    (
        "Heard I. and McDonald Is.",
        &["Heard Island and McDonald Islands"],
    ),
    ("Jordan", &["Hashemite Kingdom of Jordan"]),
    ("Lithuania", &["Republic of Lithuania"]),
    ("Macedonia", &["North Macedonia"]),
    ("Marshall Is.", &["Marshall Islands"]),
    ("Moldova", &["Republic of Moldova"]),
    ("Myanmar", &["Myanmar [Burma]"]),
    ("N. Mariana Is.", &["Northern Mariana Islands"]),
    ("Netherlands", &["The Netherlands"]),
    ("Palestine", &["Palestinian Territory"]),
    ("Pitcairn Is.", &["Pitcairn Islands", "Pitcairn"]),
    (
        "S. Geo. and the Is.",
        &["South Georgia and the South Sandwich Islands"],
    ),
    ("S. Sudan", &["South Sudan"]),
    ("Slovakia", &["Slovak Republic"]),
    ("Solomon Is.", &["Solomon Islands"]),
    ("South Korea", &["Republic of Korea"]),
    ("St-Barthélemy", &["Saint-Barthélemy", "Saint Barthelemy"]),
    ("St-Martin", &["Saint Martin"]),
    ("St. Kitts and Nevis", &["Saint Kitts and Nevis"]),
    ("St. Pierre and Miquelon", &["Saint Pierre and Miquelon"]),
    ("St. Vin. and Gren.", &["Saint Vincent and the Grenadines"]),
    ("São Tomé and Principe", &["Sao Tome and Principe"]),
    ("Timor-Leste", &["East Timor", "Timor Leste"]),
    ("Turks and Caicos Is.", &["Turks and Caicos Islands"]),
    ("U.S. Virgin Is.", &["U.S. Virgin Islands"]),
    ("United States of America", &["United States"]),
    ("W. Sahara", &["Western Sahara"]),
    ("Wallis and Futuna Is.", &["Wallis and Futuna"]),
    ("eSwatini", &["Eswatini", "Swaziland"]),
    ("Åland", &["Aland Islands"]),
];

/// GeoJSON geometry of each country, under its name in the atlas.
fn contours() -> &'static BTreeMap<String, String> {
    static CONTOURS: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    CONTOURS.get_or_init(|| decoder(&serde_json::from_str(ATLAS).expect("atlas embarque")))
}

/// Reads a TopoJSON: borders are shared arcs, written as differences between
/// integer points.
fn decoder(topo: &Value) -> BTreeMap<String, String> {
    let nombre = |v: &Value| v.as_f64().unwrap_or_default();
    let paire = |v: &Value| (nombre(&v[0]), nombre(&v[1]));
    let (echelle, origine) = (
        paire(&topo["transform"]["scale"]),
        paire(&topo["transform"]["translate"]),
    );
    let liste = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let arcs: Vec<Vec<(f64, f64)>> = liste(&topo["arcs"])
        .iter()
        .map(|arc| {
            let (mut x, mut y) = (0.0, 0.0);
            let points = liste(arc);
            points
                .iter()
                .map(|p| {
                    let (dx, dy) = paire(p);
                    (x, y) = (x + dx, y + dy);
                    (x * echelle.0 + origine.0, y * echelle.1 + origine.1)
                })
                .collect()
        })
        .collect();
    let anneau = |indices: &Value| {
        let mut points: Vec<(f64, f64)> = Vec::new();
        for i in liste(indices).iter().filter_map(Value::as_i64) {
            // A negative rank means the arc is walked backwards.
            let mut arc = arcs[if i < 0 { !i } else { i } as usize].clone();
            if i < 0 {
                arc.reverse();
            }
            // Its first point is the last one of the previous arc.
            points.extend(arc.into_iter().skip(usize::from(!points.is_empty())));
        }
        let points: Vec<String> = points
            .iter()
            .map(|(x, y)| format!("[{x:.3},{y:.3}]"))
            .collect();
        format!("[{}]", points.join(","))
    };
    let polygone = |a: &Value| {
        let l: Vec<String> = liste(a).iter().map(anneau).collect();
        format!("[{}]", l.join(","))
    };
    let mut out = BTreeMap::new();
    for g in liste(&topo["objects"]["countries"]["geometries"]) {
        let polygones: Vec<String> = match g["type"].as_str() {
            Some("Polygon") => vec![polygone(&g["arcs"])],
            Some("MultiPolygon") => liste(&g["arcs"]).iter().map(polygone).collect(),
            _ => continue,
        };
        if let Some(nom) = g["properties"]["name"].as_str() {
            let coordonnees = polygones.join(",");
            out.insert(
                nom.to_string(),
                format!("{{\"type\":\"MultiPolygon\",\"coordinates\":[{coordonnees}]}}"),
            );
        }
    }
    out
}

/// The name in the atlas of a country asked under `nom`.
fn dans_l_atlas(nom: &str) -> &str {
    let autre = AUTRES_NOMS.iter().find(|(_, l)| l.contains(&nom));
    autre.map_or(nom, |(atlas, _)| atlas)
}

impl Moteur<'_> {
    pub(super) fn geom(&self, args: &str, mut tab: Tab) -> Result<Tab> {
        let o = Options::lire(
            args,
            &[
                "featurecollection",
                "allfeatures",
                "featureidfield",
                "gen",
                "min_x",
                "min_y",
                "max_x",
                "max_y",
            ],
        );
        let collection = o
            .texte("featurecollection")
            .map(str::to_string)
            .or_else(|| o.reste.first().map(|s| nu(s)))
            .unwrap_or_else(|| "geo_countries".into());
        if collection != "geo_countries" {
            bail!("Unknown feature collection '{collection}': urbex only knows geo_countries.");
        }
        let champ = o
            .texte("featureidfield")
            .map_or_else(|| "featureId".into(), |c| c.to_string());
        let toutes = super::geo::booleen(&o, "allfeatures", false)?;
        let ajoutes = ["featureCollection", "_featureIdField", "geom"];
        if !tab.cols.is_empty() {
            for c in ajoutes {
                if !tab.cols.iter().any(|x| x == c) {
                    tab.cols.push(c.into());
                }
            }
        }
        let contours = contours();
        if contours.is_empty() {
            return Err(anyhow!("No country outline."));
        }
        let mut vus = HashSet::new();
        for l in &mut tab.lignes {
            l.insert("featureCollection".into(), Val::txt(&collection));
            l.insert("_featureIdField".into(), Val::txt(&champ));
            let Some(nom) = l.get(&champ).map(Val::texte) else {
                continue;
            };
            let atlas = dans_l_atlas(&nom);
            if let Some(g) = contours.get(atlas) {
                l.insert("geom".into(), Val::txt(g));
                vus.insert(atlas.to_string());
            }
        }
        if toutes {
            for (nom, g) in contours.iter().filter(|(n, _)| !vus.contains(*n)) {
                // Under Splunk's name when it differs.
                let autre = AUTRES_NOMS.iter().find(|(a, _)| a == nom);
                let nom = autre.map_or(nom.as_str(), |(_, l)| l[0]);
                tab.lignes.push(
                    [
                        ("featureCollection", collection.as_str()),
                        ("_featureIdField", champ.as_str()),
                        (champ.as_str(), nom),
                        ("geom", g.as_str()),
                    ]
                    .into_iter()
                    .map(|(c, v)| (c.to_string(), Val::txt(v)))
                    .collect(),
                );
            }
        }
        Ok(tab)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chaque_autre_nom_mene_a_un_contour() {
        for (atlas, autres) in AUTRES_NOMS {
            assert!(contours().contains_key(*atlas), "{atlas}");
            for a in *autres {
                assert_eq!(dans_l_atlas(a), *atlas);
            }
        }
        let france: Value = serde_json::from_str(&contours()["France"]).unwrap();
        // Rings are closed: arcs join without a gap.
        for polygone in france["coordinates"].as_array().unwrap() {
            let anneau = polygone[0].as_array().unwrap();
            assert_eq!(anneau.first(), anneau.last());
        }
    }
}

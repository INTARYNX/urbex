//! Base de geolocalisation d'adresses IP, au format MMDB. Urbex n'en livre
//! aucune.

use anyhow::{anyhow, Result};
use maxminddb::{PathElement, Reader};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Base designee par `limits.conf`, lue a la premiere demande.
#[derive(Debug, Default)]
pub struct Geoip {
    chemin: PathBuf,
    lue: Mutex<Option<Arc<Lieux>>>,
}

#[derive(Debug)]
pub struct Lieux(Reader<Vec<u8>>);

/// Ce que la base sait d'une adresse ; un champ inconnu est vide.
#[derive(Debug)]
pub struct Lieu {
    pub ville: String,
    pub continent: String,
    pub pays: String,
    pub metro: String,
    pub region: String,
    pub fuseau: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

impl Geoip {
    pub fn new(chemin: PathBuf) -> Geoip {
        Geoip {
            chemin,
            lue: Mutex::default(),
        }
    }

    pub fn lieux(&self) -> Result<Arc<Lieux>> {
        // Le verrou evite que chaque lot d'evenements lise la base.
        let mut lue = self.lue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = &*lue {
            return Ok(l.clone());
        }
        let base = Reader::open_readfile(&self.chemin).map_err(|e| {
            anyhow!(
                "The geolocation database '{}' cannot be read: {e}. urbex does not ship one: set db_path in the [iplocation] stanza of limits.conf.",
                self.chemin.display()
            )
        })?;
        Ok(lue.insert(Arc::new(Lieux(base))).clone())
    }
}

/// Lit une adresse ; les zeros en tete d'un groupe ne comptent pas. Comme
/// Splunk, ignore les adresses Teredo (2001::/32), que les bases renvoient
/// pourtant vers IPv4.
fn adresse(s: &str) -> Option<IpAddr> {
    let mut net = String::new();
    for groupe in s.split_inclusive(['.', ':']) {
        let fin = groupe.trim_end_matches(['.', ':']).len();
        let utile = groupe[..fin].trim_start_matches('0');
        if utile.is_empty() && fin > 0 {
            net.push('0');
        }
        net += utile;
        net += &groupe[fin..];
    }
    let teredo = |ip: &IpAddr| matches!(ip, IpAddr::V6(v) if v.segments()[..2] == [0x2001, 0]);
    net.parse().ok().filter(|ip| !teredo(ip))
}

impl Lieux {
    /// `langue` vaut un code de langue, ou `code` pour les abreviations.
    /// Rien si l'adresse est invalide ou absente de la base.
    pub fn chercher(&self, ip: &str, langue: &str) -> Result<Option<Lieu>> {
        use PathElement::{Index, Key};
        let Some(ip) = adresse(ip) else {
            return Ok(None);
        };
        let r = self.0.lookup(ip)?;
        if !r.has_data() {
            return Ok(None);
        }
        let langues = &self.0.metadata().languages;
        let langue = langues
            .iter()
            .find(|l| l.eq_ignore_ascii_case(langue))
            .map_or(langue, |l| l);
        let texte = |chemin: &[PathElement]| r.decode_path::<String>(chemin);
        let nom = |objet: &str, abrege: &str| -> Result<String> {
            let dans = |cles: &[&str]| {
                let mut chemin = vec![Key(objet)];
                // La premiere subdivision est la plus grande.
                if objet == "subdivisions" {
                    chemin.push(Index(0));
                }
                chemin.extend(cles.iter().map(|c| Key(c)));
                texte(&chemin)
            };
            let v = match langue {
                "code" => dans(&[abrege])?,
                l => dans(&["names", l])?,
            };
            Ok(v.map_or_else(|| dans(&["names", "en"]), |v| Ok(Some(v)))?
                .unwrap_or_default())
        };
        let coordonnee = |c: &str| r.decode_path::<f64>(&[Key("location"), Key(c)]);
        Ok(Some(Lieu {
            ville: nom("city", "code")?,
            continent: nom("continent", "code")?,
            pays: nom("country", "iso_code")?,
            metro: r
                .decode_path::<u32>(&[Key("location"), Key("metro_code")])?
                .map(|v| v.to_string())
                .unwrap_or_default(),
            region: nom("subdivisions", "iso_code")?,
            fuseau: texte(&[Key("location"), Key("time_zone")])?.unwrap_or_default(),
            latitude: coordonnee("latitude")?,
            longitude: coordonnee("longitude")?,
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Valeur a ecrire dans une base d'essai.
    pub enum V<'a> {
        S(&'a str),
        /// Entier de 2, 4 ou 8 octets.
        N(u8, u64),
        D(f64),
        L(Vec<V<'a>>),
        M(Vec<(&'a str, V<'a>)>),
    }
    use V::*;

    fn ecrire(v: &V, out: &mut Vec<u8>) {
        let entete = |genre: u8, n: usize, out: &mut Vec<u8>| {
            let (taille, reste) = match n {
                0..=28 => (n as u8, None),
                _ => (29, Some((n - 29) as u8)),
            };
            match genre {
                0..=7 => out.push(genre << 5 | taille),
                _ => out.extend([taille, genre - 7]),
            }
            out.extend(reste);
        };
        match v {
            S(s) => {
                entete(2, s.len(), out);
                out.extend(s.as_bytes());
            }
            D(d) => {
                entete(3, 8, out);
                out.extend(d.to_be_bytes());
            }
            N(taille, n) => {
                let genre = [5, 6, 9][taille.trailing_zeros() as usize - 1];
                entete(genre, *taille as usize, out);
                out.extend(&n.to_be_bytes()[8 - *taille as usize..]);
            }
            L(l) => {
                entete(11, l.len(), out);
                l.iter().for_each(|v| ecrire(v, out));
            }
            M(l) => {
                entete(7, l.len(), out);
                for (k, v) in l {
                    ecrire(&S(k), out);
                    ecrire(v, out);
                }
            }
        }
    }

    /// Base IPv6 d'un seul reseau, 203.0.113.0/24, dont les noms sont inventes.
    pub fn base_d_essai(dossier: &str) -> PathBuf {
        let noms = |en, fr| ("names", M(vec![("en", S(en)), ("fr", S(fr))]));
        let lieu = M(vec![
            ("city", M(vec![("names", M(vec![("en", S("Testville"))]))])),
            (
                "continent",
                M(vec![("code", S("EU")), noms("Europe", "Europe")]),
            ),
            (
                "country",
                M(vec![
                    ("iso_code", S("XX")),
                    noms("Testland", "Pays d'essai"),
                ]),
            ),
            (
                "location",
                M(vec![
                    ("latitude", D(48.5)),
                    ("longitude", D(-2.25)),
                    ("metro_code", N(2, 807)),
                    ("time_zone", S("Europe/Paris")),
                ]),
            ),
            (
                "subdivisions",
                L(vec![
                    M(vec![("iso_code", S("R1")), noms("North", "Nord")]),
                    M(vec![("iso_code", S("R2")), noms("South", "Sud")]),
                ]),
            ),
        ]);
        // Un noeud par bit : l'autre branche est vide.
        let bits: Vec<u8> = [0; 12]
            .into_iter()
            .chain([203, 0, 113])
            .flat_map(|o: u8| (0..8).rev().map(move |i| o >> i & 1))
            .collect();
        let n = bits.len() as u32;
        let mut octets = Vec::new();
        for (i, bit) in (1..).zip(&bits) {
            let suite = if i == n { n + 16 } else { i };
            let paire = if *bit == 0 { [suite, n] } else { [n, suite] };
            paire
                .iter()
                .for_each(|x| octets.extend(&x.to_be_bytes()[1..]));
        }
        octets.extend([0; 16]);
        ecrire(&lieu, &mut octets);
        octets.extend(b"\xab\xcd\xefMaxMind.com");
        let meta = M(vec![
            ("binary_format_major_version", N(2, 2)),
            ("binary_format_minor_version", N(2, 0)),
            ("build_epoch", N(8, 1)),
            ("database_type", S("essai")),
            ("description", M(vec![])),
            ("ip_version", N(2, 6)),
            ("languages", L(vec![S("en"), S("fr")])),
            ("node_count", N(4, n.into())),
            ("record_size", N(2, 24)),
        ]);
        ecrire(&meta, &mut octets);
        let dossier = std::env::temp_dir().join(format!("{dossier}-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).unwrap();
        let f = dossier.join("essai.mmdb");
        std::fs::write(&f, octets).unwrap();
        f
    }

    #[test]
    fn une_adresse_se_lit_comme_chez_splunk() {
        let v4 = |s: &str| adresse(s).map(|a| a.to_string());
        assert_eq!(v4("008.0.08.000").as_deref(), Some("8.0.8.0"));
        assert_eq!(v4("2001:db8::00001").as_deref(), Some("2001:db8::1"));
        assert_eq!(v4("::").as_deref(), Some("::"));
        for s in [
            "",
            " 8.8.8.8",
            "8.8.8.8 ",
            "8.8.8",
            "8.8..8",
            "8.8.8.8.",
            "8.8.8.256",
            "8.8.8.8:80",
            "8.8.8.8/24",
            "+8.8.8.8",
            "0x8.8.8.8",
            "[2001:db8::1]",
            "2001:db8::1%eth0",
            "2001:0:808:808::1",
        ] {
            assert_eq!(v4(s), None, "{s}");
        }
    }

    #[test]
    fn une_base_absente_dit_quoi_regler() {
        let e = Geoip::new("absente.mmdb".into()).lieux().unwrap_err();
        let e = e.to_string();
        assert!(e.contains("absente.mmdb") && e.contains("db_path"), "{e}");
    }
}

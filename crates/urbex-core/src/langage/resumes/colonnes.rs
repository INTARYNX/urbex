//! Fichier d'un resume : les champs d'un data model, une colonne par champ.
//!
//! Une colonne est un dictionnaire de valeurs, puis un numero par evenement ; 0
//! dit que le champ manque. `_time` est en millisecondes. Chaque partie est
//! compressee et controlee : une lecture ne touche que les champs utiles.

use super::super::valeur::{Ligne, Nb, Val};
use crate::cluster::hash64;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const SIGNATURE: &[u8; 6] = b"URES1\n";

/// Champs que chaque evenement porte ici autrement que par une colonne.
const HORS_COLONNES: [&str; 2] = ["_time", "_raw"];

#[derive(Serialize, Deserialize)]
struct Partie {
    nom: String,
    debut: u64,
    taille: u64,
    controle: u64,
}

#[derive(Serialize, Deserialize)]
struct EnTete {
    lignes: usize,
    /// Dates extremes, en millisecondes.
    dates: Option<(i64, i64)>,
    temps: Partie,
    colonnes: Vec<Partie>,
}

/// Dictionnaire en cours de constitution, et numeros des evenements.
#[derive(Default)]
struct EnCours {
    rangs: HashMap<Vec<u8>, u32>,
    valeurs: Vec<Vec<u8>>,
    codes: Vec<u32>,
}

impl EnCours {
    fn code(&mut self, v: Vec<u8>) -> u32 {
        if let Some(c) = self.rangs.get(&v) {
            return *c;
        }
        self.valeurs.push(v.clone());
        let c = self.valeurs.len() as u32;
        self.rangs.insert(v, c);
        c
    }

    fn poser(&mut self, ligne: usize, code: u32) {
        self.codes.resize(ligne, 0);
        self.codes.push(code);
    }
}

/// Colonnes d'un resume qui se construit.
#[derive(Default)]
pub struct Colonnes {
    temps: Vec<i64>,
    colonnes: BTreeMap<String, EnCours>,
}

impl Colonnes {
    pub fn ajouter(&mut self, l: &Ligne) {
        let n = self.temps.len();
        let t = l.get("_time").and_then(Val::f64).unwrap_or(0.0);
        self.temps.push((t * 1000.0).round() as i64);
        for (nom, v) in l {
            if v.est_nul() || HORS_COLONNES.contains(&nom.as_str()) {
                continue;
            }
            if !self.colonnes.contains_key(nom) {
                self.colonnes.insert(nom.clone(), EnCours::default());
            }
            let c = self.colonnes.get_mut(nom).unwrap();
            let code = c.code(ecrire(v));
            c.poser(n, code);
        }
    }

    /// Ajoute les evenements d'un resume deja ecrit.
    pub fn absorber(&mut self, f: &mut Fichier) -> Result<()> {
        let debut = self.temps.len();
        self.temps.extend(f.temps()?);
        let noms: Vec<String> = f.en_tete.colonnes.iter().map(|c| c.nom.clone()).collect();
        for nom in noms {
            let (valeurs, codes) = f.colonne(&nom)?.context("colonne absente")?;
            let c = self.colonnes.entry(nom).or_default();
            let nouveaux: Vec<u32> = valeurs.iter().map(|v| c.code(ecrire(v))).collect();
            c.codes.resize(debut, 0);
            let codes = codes.iter().map(|k| match k {
                0 => 0,
                k => nouveaux[*k as usize - 1],
            });
            c.codes.extend(codes);
        }
        Ok(())
    }

    pub fn octets(mut self) -> Result<Vec<u8>> {
        let lignes = self.temps.len();
        let mut corps = Vec::new();
        let mut partie = |nom: String, brut: &[u8]| {
            let c = lz4_flex::compress_prepend_size(brut);
            let p = Partie {
                nom,
                debut: corps.len() as u64,
                taille: c.len() as u64,
                controle: hash64(&c),
            };
            corps.extend(c);
            p
        };
        let temps: Vec<u8> = self.temps.iter().flat_map(|t| t.to_le_bytes()).collect();
        let temps = partie("_time".into(), &temps);
        let mut colonnes = Vec::new();
        for (nom, mut c) in std::mem::take(&mut self.colonnes) {
            c.codes.resize(lignes, 0);
            let mut brut = u32::try_from(c.valeurs.len())?.to_le_bytes().to_vec();
            brut.extend(c.valeurs.concat());
            brut.extend(c.codes.iter().flat_map(|k| k.to_le_bytes()));
            u32::try_from(brut.len()).context("colonne trop grande")?;
            colonnes.push(partie(nom, &brut));
        }
        let dates = self.temps.iter().min().zip(self.temps.iter().max());
        let en_tete = serde_json::to_vec(&EnTete {
            lignes,
            dates: dates.map(|(a, b)| (*a, *b)),
            temps,
            colonnes,
        })?;
        let mut out = SIGNATURE.to_vec();
        out.extend(u32::try_from(en_tete.len())?.to_le_bytes());
        out.extend(hash64(&en_tete).to_le_bytes());
        out.extend(en_tete);
        out.extend(corps);
        Ok(out)
    }
}

/// Un resume ouvert en lecture.
pub struct Fichier {
    fichier: File,
    en_tete: EnTete,
    /// Ou commencent les parties.
    corps: u64,
}

impl Fichier {
    pub fn ouvrir(chemin: &Path) -> Result<Fichier> {
        let mut fichier = File::open(chemin)?;
        let mut debut = [0; 18];
        fichier.read_exact(&mut debut)?;
        ensure!(&debut[..6] == SIGNATURE, "signature inconnue");
        let taille = u32::from_le_bytes(debut[6..10].try_into()?);
        ensure!(
            u64::from(taille) <= fichier.metadata()?.len(),
            "en-tete coupe"
        );
        let mut en_tete = vec![0; taille as usize];
        fichier.read_exact(&mut en_tete)?;
        let controle = u64::from_le_bytes(debut[10..].try_into()?);
        ensure!(hash64(&en_tete) == controle, "en-tete abime");
        Ok(Fichier {
            en_tete: serde_json::from_slice(&en_tete)?,
            fichier,
            corps: 18 + u64::from(taille),
        })
    }

    pub fn lignes(&self) -> usize {
        self.en_tete.lignes
    }

    pub fn dates(&self) -> Option<(i64, i64)> {
        self.en_tete.dates
    }

    fn partie(&mut self, i: Option<usize>) -> Result<Vec<u8>> {
        let p = match i {
            Some(i) => &self.en_tete.colonnes[i],
            None => &self.en_tete.temps,
        };
        let fin = self.corps + p.debut + p.taille;
        ensure!(fin <= self.fichier.metadata()?.len(), "resume coupe");
        self.fichier.seek(SeekFrom::Start(self.corps + p.debut))?;
        let mut c = vec![0; p.taille as usize];
        self.fichier.read_exact(&mut c)?;
        ensure!(hash64(&c) == p.controle, "partie abimee : {}", p.nom);
        Ok(lz4_flex::decompress_size_prepended(&c)?)
    }

    /// Date de chaque evenement.
    pub fn temps(&mut self) -> Result<Vec<i64>> {
        let brut = self.partie(None)?;
        let t = brut.as_chunks().0.iter();
        Ok(t.map(|t| i64::from_le_bytes(*t)).collect())
    }

    /// Valeurs d'un champ, et numero de celle de chaque evenement ; `None` si
    /// aucun evenement ne l'a.
    pub fn colonne(&mut self, nom: &str) -> Result<Option<(Vec<Val>, Vec<u32>)>> {
        let Some(i) = self.en_tete.colonnes.iter().position(|c| c.nom == nom) else {
            return Ok(None);
        };
        let brut = self.partie(Some(i))?;
        let mut reste = &brut[..];
        let n = entier(&mut reste)?;
        let mut valeurs = Vec::with_capacity((n as usize).min(reste.len()));
        for _ in 0..n {
            valeurs.push(lire(&mut reste)?);
        }
        let codes: Vec<u32> = reste
            .as_chunks()
            .0
            .iter()
            .map(|k| u32::from_le_bytes(*k))
            .collect();
        ensure!(
            codes.len() == self.en_tete.lignes && codes.iter().all(|k| *k <= n),
            "colonne incoherente : {nom}"
        );
        Ok(Some((valeurs, codes)))
    }
}

// Une valeur garde son genre et ses decimales : `1.50` ne devient pas `1.5`.

pub(super) fn ecrire(v: &Val) -> Vec<u8> {
    let texte = |o: &mut Vec<u8>, s: &str| {
        o.extend((s.len() as u32).to_le_bytes());
        o.extend(s.as_bytes());
    };
    let mut o = Vec::new();
    match v {
        Val::Nul => o.push(0),
        Val::Bool(b) => o.extend([1, u8::from(*b)]),
        Val::Txt(s) => {
            o.push(2);
            texte(&mut o, s);
        }
        Val::Num(n) => {
            let marques = u8::from(n.dec.is_some()) | u8::from(n.txt.is_some()) << 1;
            o.extend([3, marques]);
            o.extend(n.v.to_le_bytes());
            o.extend(n.dec.unwrap_or(0).to_le_bytes());
            texte(&mut o, n.txt.as_deref().unwrap_or_default());
        }
        Val::Mv(l) => {
            o.push(4);
            o.extend((l.len() as u32).to_le_bytes());
            l.iter().for_each(|s| texte(&mut o, s));
        }
    }
    o
}

fn prendre<'a>(o: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = o.split_at_checked(n).context("valeur coupee")?;
    *o = b;
    Ok(a)
}

pub(super) fn nombre(o: &mut &[u8]) -> Result<i64> {
    Ok(i64::from_le_bytes(prendre(o, 8)?.try_into()?))
}

fn entier(o: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(prendre(o, 4)?.try_into()?))
}

fn chaine(o: &mut &[u8]) -> Result<String> {
    let n = entier(o)? as usize;
    Ok(std::str::from_utf8(prendre(o, n)?)?.to_string())
}

pub(super) fn lire(o: &mut &[u8]) -> Result<Val> {
    Ok(match prendre(o, 1)?[0] {
        0 => Val::Nul,
        1 => Val::Bool(prendre(o, 1)?[0] == 1),
        2 => Val::Txt(chaine(o)?),
        3 => {
            let marques = prendre(o, 1)?[0];
            let v = f64::from_le_bytes(prendre(o, 8)?.try_into()?);
            let dec = i32::from_le_bytes(prendre(o, 4)?.try_into()?);
            let txt = chaine(o)?;
            Val::Num(Nb {
                v,
                dec: (marques & 1 != 0).then_some(dec),
                txt: (marques & 2 != 0).then_some(txt),
            })
        }
        4 => {
            let n = entier(o)?;
            Val::Mv((0..n).map(|_| chaine(o)).collect::<Result<_>>()?)
        }
        x => bail!("genre de valeur inconnu : {x}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier(nom: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("urbex-colonnes-{nom}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn lignes() -> Vec<Ligne> {
        let l = |t: f64, v: &[(&str, Val)]| {
            let mut l = Ligne::from([("_time".to_string(), Val::Num(Nb::avec(t, 3)))]);
            l.extend(v.iter().map(|(k, v)| (k.to_string(), v.clone())));
            l
        };
        vec![
            l(1.001, &[("a", Val::txt("x")), ("_raw", Val::txt("perdu"))]),
            l(2.0, &[("b", Val::Num(Nb::lire("1.50").unwrap()))]),
            l(3.0, &[("a", Val::txt("x")), ("c", Val::Nul)]),
            l(
                4.0,
                &[
                    ("a", Val::Mv(vec!["y".into(), "".into()])),
                    ("b", Val::Bool(true)),
                ],
            ),
            l(5.0, &[("b", Val::nb(2.0))]),
        ]
    }

    fn relire(f: &mut Fichier, nom: &str) -> Vec<Option<Val>> {
        let Some((v, k)) = f.colonne(nom).unwrap() else {
            return Vec::new();
        };
        let val = |k: &u32| (*k > 0).then(|| v[*k as usize - 1].clone());
        k.iter().map(val).collect()
    }

    #[test]
    fn les_valeurs_se_relisent_avec_leur_genre() {
        let d = dossier("genre");
        let l = lignes();
        let mut c = Colonnes::default();
        l.iter().for_each(|l| c.ajouter(l));
        let chemin = d.join("a");
        std::fs::write(&chemin, c.octets().unwrap()).unwrap();
        let mut f = Fichier::ouvrir(&chemin).unwrap();
        assert_eq!((f.lignes(), f.dates()), (5, Some((1001, 5000))));
        assert_eq!(f.temps().unwrap(), [1001, 2000, 3000, 4000, 5000]);
        for nom in ["a", "b"] {
            let attendu: Vec<_> = l.iter().map(|l| l.get(nom).cloned()).collect();
            assert_eq!(relire(&mut f, nom), attendu);
        }
        assert!(f.colonne("c").unwrap().is_none());
        assert!(f.colonne("_raw").unwrap().is_none());

        // Deux resumes reunis valent celui du tout.
        let mut c = Colonnes::default();
        c.absorber(&mut f).unwrap();
        c.ajouter(&l[1]);
        c.absorber(&mut f).unwrap();
        let double = d.join("b");
        std::fs::write(&double, c.octets().unwrap()).unwrap();
        let mut f = Fichier::ouvrir(&double).unwrap();
        let tout = [&l[..], &l[1..2], &l[..]].concat();
        for nom in ["a", "b"] {
            let attendu: Vec<_> = tout.iter().map(|l| l.get(nom).cloned()).collect();
            assert_eq!(relire(&mut f, nom), attendu);
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn un_fichier_abime_est_refuse() {
        let d = dossier("abime");
        let mut c = Colonnes::default();
        lignes().iter().for_each(|l| c.ajouter(l));
        let bon = c.octets().unwrap();
        let chemin = d.join("a");
        let tout_lire = || -> Result<()> {
            let mut f = Fichier::ouvrir(&chemin)?;
            f.temps()?;
            f.colonne("a")?;
            f.colonne("b")?;
            Ok(())
        };
        for i in 0..bon.len() {
            let mut x = bon.clone();
            x[i] ^= 1;
            std::fs::write(&chemin, x).unwrap();
            assert!(tout_lire().is_err(), "octet {i}");
        }
        for n in [0, 10, 40, bon.len() - 1] {
            std::fs::write(&chemin, &bon[..n]).unwrap();
            assert!(tout_lire().is_err(), "coupe a {n}");
        }
        std::fs::write(&chemin, &bon).unwrap();
        tout_lire().unwrap();
        let _ = std::fs::remove_dir_all(d);
    }
}

//! Sorties (`db_outputs.conf`) et correspondances (`db_lookups.conf`) de DB
//! Connect, et le SQL qui ecrit des lignes dans une table.

use super::{Base, Classe, Colonne};
use crate::config::{booleen, ConfFile};
use anyhow::{anyhow, bail, Result};
use serde_json::Value;

/// Lignes d'un `INSERT` ; SQL Server en refuse plus de 1 000.
const LOT: usize = 500;
/// Taille au-dela de laquelle un texte SQL part.
const TAILLE: usize = 1 << 20;

/// Une stanza de `db_outputs.conf`.
#[derive(Debug, Clone, Default)]
pub struct Sortie {
    pub nom: String,
    pub connexion: String,
    /// Deja entre guillemets s'il le faut, comme l'ecrit DB Connect.
    pub table: String,
    /// Champ des resultats, colonne de la table.
    pub colonnes: Vec<(String, String)>,
    /// Colonne qui designe la ligne a remplacer.
    pub cle: Option<String>,
    /// Lignes par transaction ; 0 : toutes ensemble.
    pub lot: usize,
    /// Secondes ; 0 : sans limite.
    pub delai: u64,
}

/// Une stanza de `db_lookups.conf`.
#[derive(Debug, Clone, Default)]
pub struct Consultation {
    pub connexion: String,
    pub sql: String,
    /// Colonne de la requete, champ des evenements.
    pub cles: Vec<(String, String)>,
    pub sorties: Vec<(String, String)>,
}

/// `champ:colonne:type,...`. Le type, un code JDBC, ne sert pas : la base dit
/// le sien.
fn champs_et_colonnes(v: &str) -> Result<Vec<(String, String)>> {
    let paire = |p: &str| {
        let mut l: Vec<&str> = p.split(':').map(str::trim).collect();
        if l.len() > 2 && l.last().is_some_and(|t| t.parse::<i32>().is_ok()) {
            l.pop();
        }
        // Un nom de champ peut contenir un deux-points.
        let colonne = l.pop().filter(|c| !c.is_empty());
        let champ = Some(l.join(":")).filter(|c| !c.is_empty());
        champ
            .zip(colonne.map(String::from))
            .ok_or_else(|| anyhow!("customized_mappings: '{p}' is not field:column:type."))
    };
    let l = v.split(',').map(str::trim).filter(|p| !p.is_empty());
    l.map(paire).collect()
}

/// `[{"name": "a", "alias": "b"}]` ou `{"a": "b"}`.
fn paires_json(cle: &str, v: &str) -> Result<Vec<(String, String)>> {
    if v.trim().is_empty() {
        return Ok(Vec::new());
    }
    let faux = || anyhow!("{cle} must be a JSON list of name and alias.");
    let texte = |v: &Value| v.as_str().map(String::from);
    let l: Option<Vec<_>> = match serde_json::from_str(v).map_err(|_| faux())? {
        Value::Array(l) => l
            .iter()
            .map(|p| {
                let nom = texte(p.get("name")?)?;
                let alias = p.get("alias").and_then(texte).filter(|a| !a.is_empty());
                Some((nom.clone(), alias.unwrap_or(nom)))
            })
            .collect(),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| Some((k.clone(), texte(v)?)))
            .collect(),
        _ => None,
    };
    l.ok_or_else(faux)
}

impl Sortie {
    pub fn lire(conf: &ConfFile, nom: &str) -> Result<Sortie> {
        let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default().trim();
        let voulu = |cle: &str| match v(cle) {
            "" => Err(anyhow!("The output '{nom}' has no '{cle}'.")),
            t => Ok(t.to_string()),
        };
        let nombre = |cle: &str, defaut: i64| match v(cle) {
            "" => Ok(defaut),
            t => t
                .parse::<i64>()
                .map_err(|_| anyhow!("The '{cle}' of the output '{nom}' is not a number.")),
        };
        let s = Sortie {
            nom: nom.to_string(),
            connexion: voulu("connection")?,
            table: voulu("table_name")?,
            colonnes: champs_et_colonnes(&voulu("customized_mappings")?)?,
            cle: match booleen(v("using_upsert")) {
                true => Some(voulu("unique_key")?),
                false => None,
            },
            lot: nombre("batch_size", 0)?.max(0) as usize,
            delai: nombre("query_timeout", 30)?.max(0) as u64,
        };
        if let Some(c) = s.cle.iter().find(|c| s.colonnes.iter().all(|x| x.1 != **c)) {
            bail!("The unique_key '{c}' of the output '{nom}' is not in its customized_mappings.");
        }
        Ok(s)
    }

    /// Colonnes de la table, dans l'ordre de la sortie. Rien n'est ecrit.
    pub fn decrire(&self, base: &mut dyn Base) -> Result<Vec<Colonne>> {
        let d = base.dialecte();
        let noms: Vec<String> = self.colonnes.iter().map(|c| d.nom(&c.1)).collect();
        base.decrire(&format!("SELECT {} FROM {}", noms.join(", "), self.table))
    }

    /// Textes SQL qui ecrivent ces lignes, a jouer dans une transaction.
    pub fn textes(&self, base: &dyn Base, lignes: &[Vec<Option<String>>]) -> Vec<String> {
        let d = base.dialecte();
        let noms: Vec<String> = self.colonnes.iter().map(|c| d.nom(&c.1)).collect();
        let (table, liste) = (&self.table, noms.join(", "));
        let valeur = |v: &Option<String>| match v {
            Some(v) => d.litteral(v),
            None => "NULL".to_string(),
        };
        let mut out: Vec<String> = Vec::new();
        let rang = |c: &String| self.colonnes.iter().position(|x| x.1 == *c);
        let Some(k) = self.cle.as_ref().and_then(rang) else {
            for l in lignes.chunks(LOT) {
                let l = l.iter().map(|l| {
                    let v: Vec<String> = l.iter().map(valeur).collect();
                    format!("({})", v.join(", "))
                });
                let l: Vec<String> = l.collect();
                out.push(format!(
                    "INSERT INTO {table} ({liste}) VALUES {}",
                    l.join(", ")
                ));
            }
            return out;
        };
        // Sans supposer d'index unique : remplacer, puis ajouter si la cle manque.
        let mut texte = String::new();
        for l in lignes {
            let v: Vec<String> = l.iter().map(valeur).collect();
            let meme = format!("{} = {}", noms[k], v[k]);
            let autres = (0..v.len()).filter(|i| *i != k);
            let autres: Vec<String> = autres.map(|i| format!("{} = {}", noms[i], v[i])).collect();
            if !autres.is_empty() {
                texte += &format!("UPDATE {table} SET {} WHERE {meme};\n", autres.join(", "));
            }
            texte += &format!(
                "INSERT INTO {table} ({liste}) SELECT {} WHERE NOT EXISTS (SELECT 1 FROM {table}{} WHERE {meme});\n",
                v.join(", "),
                d.verrou()
            );
            if texte.len() > TAILLE {
                out.push(std::mem::take(&mut texte));
            }
        }
        out.extend(Some(texte).filter(|t| !t.is_empty()));
        out
    }
}

/// `1766188800.5` devient une date UTC, a la milliseconde.
pub fn date(v: &str, c: &Colonne) -> Option<String> {
    let ms = (v.parse::<f64>().ok()? * 1000.0).round();
    let t = chrono::DateTime::from_timestamp_millis(ms as i64)?;
    match c.classe {
        Classe::Date => Some(t.format("%Y-%m-%d").to_string()),
        Classe::Instant => Some(t.format("%Y-%m-%d %H:%M:%S%.3f").to_string()),
        _ => None,
    }
}

impl Consultation {
    pub fn lire(conf: &ConfFile, nom: &str) -> Result<Consultation> {
        let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default().trim();
        let voulu = |cle: &str| match v(cle) {
            "" => Err(anyhow!("The lookup '{nom}' has no '{cle}'.")),
            t => Ok(t.to_string()),
        };
        // Avant DB Connect 3.1 : une liste, et parfois les noms de l'ecran.
        let ancienne = |cle: &str, noms: &str| -> Result<Vec<(String, String)>> {
            let noms = paires_json(noms, v(noms))?;
            let l = v(cle).split(',').map(str::trim).filter(|c| !c.is_empty());
            let paire = |c: &str| {
                let autre = noms.iter().find(|n| n.0 == c).map(|n| n.1.clone());
                (c.to_string(), autre.unwrap_or_else(|| c.to_string()))
            };
            Ok(l.map(paire).collect())
        };
        let mut cles = paires_json("input_column_map", v("input_column_map"))?;
        if cles.is_empty() {
            cles = ancienne("input_fields", "ui_field_column_map")?;
        }
        let mut sorties = paires_json("output_column_map", v("output_column_map"))?;
        if sorties.is_empty() {
            sorties = ancienne("output_fields", "ui_column_output_map")?;
        }
        if cles.is_empty() {
            bail!("The lookup '{nom}' has no 'input_column_map'.");
        }
        Ok(Consultation {
            connexion: voulu("connection")?,
            sql: voulu("lookupSQL")?,
            cles: cles.into_iter().map(|(champ, col)| (col, champ)).collect(),
            sorties,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_conf;

    fn p(l: &[(&str, &str)]) -> Vec<(String, String)> {
        l.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn une_sortie_dit_ses_champs_et_sa_cle() {
        let conf = parse_conf(
            "[bonne]\nconnection = c\ntable_name = \"public\".\"t\"\nusing_upsert = 1\nunique_key = id\n\
             customized_mappings = client:id:4, a:b:nom:-9,vieux:ancien\nbatch_size = -1\n\
             [sans_cle]\nconnection = c\ntable_name = t\nusing_upsert = true\ncustomized_mappings = a:b:12\n\
             [autre_cle]\nconnection = c\ntable_name = t\nusing_upsert = 1\nunique_key = z\ncustomized_mappings = a:b:12\n\
             [bancale]\nconnection = c\ntable_name = t\ncustomized_mappings = a\n",
        );
        let s = Sortie::lire(&conf, "bonne").unwrap();
        assert_eq!(
            s.colonnes,
            p(&[("client", "id"), ("a:b", "nom"), ("vieux", "ancien")])
        );
        assert_eq!((s.cle.as_deref(), s.lot, s.delai), (Some("id"), 0, 30));
        let e = |nom| Sortie::lire(&conf, nom).unwrap_err().to_string();
        assert!(e("sans_cle").contains("'unique_key'"));
        assert!(e("autre_cle").contains("'z'"));
        assert!(e("bancale").contains("field:column"));
    }

    #[test]
    fn une_consultation_se_lit_sous_ses_deux_formes() {
        let conf = parse_conf(
            "[neuve]\nconnection = c\nlookupSQL = SELECT * FROM t\n\
             input_column_map = [{\"name\":\"client\",\"alias\":\"id\"}]\n\
             output_column_map = [{\"name\":\"nom\",\"alias\":\"nom_client\"},{\"name\":\"ville\"}]\n\
             [vieille]\nconnection = c\nlookupSQL = SELECT * FROM t\ninput_fields = client\n\
             ui_field_column_map = {\"client\":\"id\"}\noutput_fields = nom,ville\n\
             [fausse]\nconnection = c\nlookupSQL = x\ninput_column_map = client\n",
        );
        let c = Consultation::lire(&conf, "neuve").unwrap();
        assert_eq!(c.cles, p(&[("id", "client")]));
        assert_eq!(c.sorties, p(&[("nom", "nom_client"), ("ville", "ville")]));
        let c = Consultation::lire(&conf, "vieille").unwrap();
        assert_eq!(c.cles, p(&[("id", "client")]));
        assert_eq!(c.sorties, p(&[("nom", "nom"), ("ville", "ville")]));
        let e = Consultation::lire(&conf, "fausse").unwrap_err().to_string();
        assert!(e.contains("input_column_map"));
    }
}

//! Data models de Splunk : fichiers `data/models/<nom>.json`.
//!
//! Un modele est une arborescence d'objets. Un objet racine a une contrainte
//! (`BaseEvent`) ou une recherche complete (`BaseSearch`) ; un objet fils
//! herite des champs de son pere et ajoute sa propre contrainte.
//! `datamodels.conf` ne porte que les reglages d'acceleration.

use crate::config::ConfFile;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Champs que tout objet a evenements recoit sans les declarer.
pub const CHAMPS_DE_BASE: &[&str] = &["_time", "host", "source", "sourcetype"];

/// Champ declare par un objet, ou produit par un de ses calculs.
#[derive(Debug, Clone, PartialEq)]
pub struct Champ {
    pub nom: String,
    /// Lignee de l'objet qui le definit : un fils peut redeclarer un champ de
    /// son pere, pour le montrer ou le cacher.
    pub proprietaire: String,
    pub requis: bool,
    pub cache: bool,
}

/// Un calcul, sous la forme de la commande UPL qui le realise.
#[derive(Debug, Clone, PartialEq)]
pub struct Calcul {
    pub commande: &'static str,
    pub arguments: String,
}

#[derive(Debug, Clone)]
pub struct Objet {
    pub nom: String,
    /// `BaseEvent`, `BaseSearch`, `BaseTransaction` ou un autre objet.
    pub parent: String,
    /// Noms des ancetres puis de l'objet, separes par des points.
    pub lignee: String,
    /// Champs propres, puis ceux que les calculs produisent.
    pub champs: Vec<Champ>,
    pub calculs: Vec<Calcul>,
    pub contraintes: Vec<String>,
    /// Recherche d'un objet `BaseSearch`.
    pub recherche: String,
    json: Value,
}

impl Objet {
    pub fn est_racine(&self) -> bool {
        self.parent.starts_with("Base")
    }

    /// Filtre de l'objet : ses contraintes et la presence des champs requis.
    pub fn filtre(&self) -> String {
        let requis = self.champs.iter().filter(|c| c.requis);
        self.contraintes
            .iter()
            .map(|c| format!("({c})"))
            .chain(requis.map(|c| format!("\"{}\"=*", c.nom)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[derive(Debug, Clone)]
pub struct Modele {
    pub nom: String,
    /// Application qui le porte, ou `system`.
    pub app: String,
    pub acceleration: bool,
    /// Debut de ce qui est resume (`acceleration.earliest_time`) ; vide : tout.
    pub depuis: String,
    pub objets: Vec<Objet>,
    /// Description completee, telle que Splunk la rend.
    pub json: Value,
}

fn texte(v: &Value, cle: &str) -> String {
    v[cle].as_str().unwrap_or_default().to_string()
}

fn liste<'a>(v: &'a mut Value, cle: &str) -> &'a mut Vec<Value> {
    if !v[cle].is_array() {
        v[cle] = json!([]);
    }
    v[cle].as_array_mut().unwrap()
}

/// Un booleen JSON ; certains modeles l'ecrivent en texte.
pub fn vrai(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| matches!(v.as_str(), Some("true" | "1")))
}

fn completer_champ(c: &mut Value, lignee: &str) -> Champ {
    let declare = texte(c, "owner");
    let herite = !declare.is_empty() && lignee.starts_with(&format!("{declare}."));
    let proprietaire = if herite { declare } else { lignee.to_string() };
    let nom = texte(c, "fieldName");
    let requis = vrai(&c["required"]);
    c["owner"] = proprietaire.clone().into();
    let recherche = if requis {
        format!("{nom}=*")
    } else {
        String::new()
    };
    for (cle, defaut) in [
        ("type", json!("string")),
        ("required", json!(false)),
        ("multivalue", json!(false)),
        ("hidden", json!(false)),
        ("editable", json!(true)),
        ("displayName", json!(nom)),
        ("comment", json!("")),
    ] {
        if c[cle].is_null() {
            c[cle] = defaut;
        }
    }
    c["fieldSearch"] = recherche.into();
    Champ {
        cache: vrai(&c["hidden"]),
        nom,
        proprietaire,
        requis,
    }
}

/// Vrai si une barre `|` separe deux commandes, hors guillemets et
/// sous-recherches.
fn a_un_tube(s: &str) -> bool {
    let (mut cite, mut fonds, mut brut) = (false, 0, false);
    for c in s.chars() {
        match c {
            _ if brut => brut = false,
            '\\' => brut = true,
            '"' => cite = !cite,
            _ if cite => {}
            '[' => fonds += 1,
            ']' => fonds -= 1,
            '|' if fonds == 0 => return true,
            _ => {}
        }
    }
    false
}

fn citer(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn lire_calcul(c: &Value) -> Result<Calcul> {
    let sorties: Vec<String> = c["outputFields"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| texte(f, "fieldName"))
        .collect();
    let expression = texte(c, "expression");
    let entree = texte(c, "inputField");
    Ok(match c["calculationType"].as_str().unwrap_or_default() {
        "Eval" => Calcul {
            commande: "eval",
            arguments: format!(
                "\"{}\"={expression}",
                sorties
                    .first()
                    .ok_or_else(|| anyhow!("calcul Eval sans champ de sortie"))?
            ),
        },
        "Rex" => Calcul {
            commande: "rex",
            // `rex` lit l'expression entre guillemets sans autre echappement
            // que celui du guillemet.
            arguments: format!(
                "field={} \"{}\" max_match=1",
                if entree.is_empty() { "_raw" } else { &entree },
                expression.replace('"', "\\\"")
            ),
        },
        "Lookup" => {
            let paires = |cle: &str| -> Vec<String> {
                c[cle]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| {
                        format!(
                            "{} AS {}",
                            citer(&texte(p, "lookupField")),
                            citer(&texte(p, "inputField"))
                        )
                    })
                    .collect()
            };
            let rendus: Vec<String> = c["outputFields"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| {
                    let nom = texte(f, "fieldName");
                    let de = match f["lookupOutputFieldName"].as_str() {
                        Some(n) if !n.is_empty() => n.to_string(),
                        _ => nom.clone(),
                    };
                    format!("{} AS {}", citer(&de), citer(&nom))
                })
                .collect();
            Calcul {
                commande: "lookup",
                arguments: format!(
                    "{} {} OUTPUT {}",
                    texte(c, "lookupName"),
                    paires("lookupInputs").join(" "),
                    rendus.join(" ")
                ),
            }
        }
        autre => return Err(anyhow!("type de calcul non pris en charge : '{autre}'")),
    })
}

impl Modele {
    /// Lit un modele, et complete sa description comme le fait Splunk.
    pub fn lire(nom: &str, contenu: &str) -> Result<Modele> {
        let mut j: Value = serde_json::from_str(contenu)?;
        let mut objets: Vec<Objet> = Vec::new();
        let mut resume = [0, 0, 0];
        j["modelName"] = nom.into();
        for o in liste(&mut j, "objects") {
            let nom = texte(o, "objectName");
            let parent = texte(o, "parentName");
            let lignee = match objets.iter().find(|p| p.nom == parent) {
                Some(p) => format!("{}.{nom}", p.lignee),
                None if parent.starts_with("Base") => nom.clone(),
                None => return Err(anyhow!("l'objet '{nom}' a un parent inconnu : '{parent}'")),
            };
            let mut racine = parent.clone();
            while let Some(p) = objets.iter().find(|p| p.nom == racine) {
                racine = p.parent.clone();
            }
            resume[match racine.as_str() {
                "BaseTransaction" => 1,
                "BaseSearch" => 2,
                _ => 0,
            }] += 1;
            o["lineage"] = lignee.clone().into();
            let mut champs: Vec<Champ> = liste(o, "fields")
                .iter_mut()
                .map(|c| completer_champ(c, &lignee))
                .collect();
            let mut calculs = Vec::new();
            for c in liste(o, "calculations") {
                c["owner"] = lignee.clone().into();
                c["editable"] = true.into();
                for f in liste(c, "outputFields") {
                    champs.push(Champ {
                        ..completer_champ(f, &lignee)
                    });
                }
                calculs.push(lire_calcul(c)?);
            }
            let contraintes = liste(o, "constraints")
                .iter_mut()
                .map(|c| {
                    c["owner"] = lignee.clone().into();
                    texte(c, "search")
                })
                .filter(|c| !c.trim().is_empty())
                .collect();
            objets.push(Objet {
                recherche: texte(o, "baseSearch"),
                nom,
                parent,
                lignee,
                champs,
                calculs,
                contraintes,
                json: o.clone(),
            });
        }
        j["objectSummary"] = json!({
            "Event-Based": resume[0], "Transaction-Based": resume[1], "Search-Based": resume[2],
        });
        j["objectNameList"] = objets.iter().map(|o| o.nom.clone()).collect();
        Ok(Modele {
            nom: nom.to_string(),
            app: "search".into(),
            acceleration: false,
            depuis: String::new(),
            objets,
            json: j,
        })
    }

    /// Refuse ce que Splunk refuse d'enregistrer.
    pub fn verifier(&self) -> Result<()> {
        for (i, o) in self.objets.iter().enumerate() {
            let permis = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
            if o.nom.is_empty() || !o.nom.chars().all(permis) {
                bail!("Error in 'DataModel': Dataset ID '{}' contains invalid characters. Use only letters, digits, underscores, or hyphens.", o.nom);
            }
            if self.objets[..i].iter().any(|p| p.nom == o.nom) {
                bail!("Error in 'DataModel': Cannot add dataset '{}' because a dataset with that ID already exists.", o.nom);
            }
            if o.contraintes.iter().any(|c| a_un_tube(c)) {
                bail!("Dataset constraints cannot contain pipes.");
            }
        }
        Ok(())
    }

    pub fn objet(&self, nom: &str) -> Option<&Objet> {
        self.objets.iter().find(|o| o.nom == nom)
    }

    /// Objets que `tstats` sait lire.
    pub fn racines(&self) -> impl Iterator<Item = &Objet> {
        self.objets.iter().filter(|o| o.parent == "BaseEvent")
    }

    pub fn enfants<'a>(&'a self, o: &'a Objet) -> impl Iterator<Item = &'a Objet> {
        self.objets.iter().filter(move |e| e.parent == o.nom)
    }

    /// De la racine jusqu'a l'objet.
    pub fn chaine<'a>(&'a self, o: &'a Objet) -> Vec<&'a Objet> {
        let mut l = vec![o];
        while let Some(p) = self.objet(&l[l.len() - 1].parent) {
            l.push(p);
        }
        l.reverse();
        l
    }

    /// Description d'un objet, avec ce qu'il herite.
    pub fn objet_json(&self, o: &Objet) -> Value {
        let mut j = o.json.clone();
        let chaine = self.chaine(o);
        for cle in ["fields", "calculations", "constraints"] {
            let tout = chaine
                .iter()
                .flat_map(|a| a.json[cle].as_array().cloned().unwrap_or_default());
            j[cle] = tout.collect();
        }
        // Le fils a le dernier mot sur un champ redeclare.
        let mut vus: Vec<Value> = Vec::new();
        for c in std::mem::take(liste(&mut j, "fields")) {
            let meme = |v: &&mut Value| ["owner", "fieldName"].iter().all(|k| v[*k] == c[*k]);
            match vus.iter_mut().find(meme) {
                Some(v) => *v = c,
                None => vus.push(c),
            }
        }
        j["fields"] = vus.into();
        if chaine[0].parent == "BaseEvent" {
            let champs = liste(&mut j, "fields");
            for (i, nom) in CHAMPS_DE_BASE.iter().enumerate() {
                let mut c = json!({ "fieldName": nom, "editable": false });
                c["type"] = if i == 0 { "timestamp" } else { "string" }.into();
                completer_champ(&mut c, "BaseEvent");
                champs.insert(i, c);
            }
        }
        j
    }
}

/// Ensemble des modeles, par nom.
#[derive(Debug, Clone, Default)]
pub struct Modeles(pub BTreeMap<String, Modele>);

impl Modeles {
    /// Reunit les fichiers de modele et les reglages de `datamodels.conf`.
    /// Un modele illisible est ecarte et signale.
    pub fn charger(fichiers: &BTreeMap<String, String>, conf: &ConfFile) -> Modeles {
        let mut m = BTreeMap::new();
        for (nom, contenu) in fichiers {
            match Modele::lire(nom, contenu) {
                Ok(mut modele) => {
                    modele.acceleration = conf
                        .valeur(nom, "acceleration")
                        .is_some_and(crate::config::booleen);
                    let depuis = conf.valeur(nom, "acceleration.earliest_time");
                    modele.depuis = depuis.unwrap_or_default().to_string();
                    m.insert(nom.clone(), modele);
                }
                Err(e) => tracing::warn!("data model '{nom}' ignore : {e:#}"),
            }
        }
        Modeles(m)
    }

    pub fn trouver(&self, nom: &str) -> Result<&Modele> {
        self.0.get(nom).ok_or_else(|| {
            anyhow!("Error in 'DataModelEvaluator': Data model '{nom}' was not found.")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEB: &str = r#"{"modelName":"Web","displayName":"Web","objects":[
      {"objectName":"Acces","parentName":"BaseEvent","fields":[{"fieldName":"status","required":true}],
       "calculations":[{"calculationType":"Eval","expression":"status*2","outputFields":[{"fieldName":"double"}]}],
       "constraints":[{"search":"index=web"}]},
      {"objectName":"Erreurs","parentName":"Acces","fields":[{"fieldName":"duree","hidden":true}],
       "constraints":[{"search":"status>=400"}]},
      {"objectName":"Totaux","parentName":"BaseSearch","baseSearch":"index=web | stats count"}]}"#;

    #[test]
    fn un_modele_est_complete_comme_chez_splunk() {
        let m = Modele::lire("Web", WEB).unwrap();
        assert_eq!(m.json["objectSummary"]["Event-Based"], 2);
        assert_eq!(m.json["objectSummary"]["Search-Based"], 1);
        assert_eq!(m.json["objects"][1]["lineage"], "Acces.Erreurs");
        assert_eq!(m.json["objects"][0]["fields"][0]["fieldSearch"], "status=*");
        assert_eq!(m.objets[0].filtre(), "(index=web) \"status\"=*");
        let j = m.objet_json(&m.objets[1]);
        let noms: Vec<_> = j["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["fieldName"].as_str().unwrap(),
                    c["owner"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(noms[0], ("_time", "BaseEvent"));
        assert_eq!(noms[4..], [("status", "Acces"), ("duree", "Acces.Erreurs")]);
        assert_eq!(j["constraints"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn un_modele_invalide_est_refuse() {
        let essai = |objets: &str| {
            let m = Modele::lire("M", &format!(r#"{{"objects":[{objets}]}}"#)).unwrap();
            m.verifier().map_err(|e| e.to_string())
        };
        let o = |nom: &str, c: &str| {
            json!({ "objectName": nom, "parentName": "BaseEvent", "constraints": [{ "search": c }] })
                .to_string()
        };
        for c in ["index=a", "x=\"a|b\"", "x=1 [search y | head 1]"] {
            assert_eq!(essai(&o("A", c)), Ok(()), "{c}");
        }
        let e = essai(&o("A", "index=a | head 1")).unwrap_err();
        assert!(e.contains("cannot contain pipes"));
        assert!(essai(&o("A b", "x"))
            .unwrap_err()
            .contains("invalid characters"));
        let double = format!("{0},{0}", o("A", "x"));
        assert!(essai(&double).unwrap_err().contains("already exists"));
    }

    #[test]
    fn un_fils_redeclare_un_champ_de_son_pere() {
        let m = r#"{"objects":[
          {"objectName":"A","parentName":"BaseEvent","fields":[{"fieldName":"x","owner":"A","hidden":true}]},
          {"objectName":"B","parentName":"A","fields":[{"fieldName":"x","owner":"A"},{"fieldName":"y"}]}]}"#;
        let m = Modele::lire("M", m).unwrap();
        let j = m.objet_json(&m.objets[1]);
        let l: Vec<_> = j["fields"].as_array().unwrap()[4..]
            .iter()
            .map(|c| {
                (
                    c["owner"].as_str().unwrap(),
                    c["fieldName"].as_str().unwrap(),
                    vrai(&c["hidden"]),
                )
            })
            .collect();
        assert_eq!(l, [("A", "x", false), ("A.B", "y", false)]);
    }

    #[test]
    fn un_modele_illisible_est_ecarte() {
        let orphelin = r#"{"objects":[{"objectName":"A","parentName":"B"}]}"#;
        let f = [("a", "{"), ("b", orphelin), ("Web", WEB)]
            .map(|(n, c)| (n.to_string(), c.to_string()))
            .into();
        let conf = crate::config::parse_conf("[Web]\nacceleration = true\n");
        let m = Modeles::charger(&f, &conf);
        assert_eq!(m.0.keys().collect::<Vec<_>>(), ["Web"]);
        assert!(m.0["Web"].acceleration);
        assert!(m.trouver("a").is_err());
    }
}

//! Catalogue des outils exposes par le serveur et execution des appels.
//!
//! Un outil est decrit par son nom, sa description et le schema JSON Schema
//! de ses parametres ; son resultat est rendu sous forme de contenu texte,
//! comme l'attend le protocole MCP.

use crate::engine::{Engine, MAX_ABSOLU, MAX_PAR_DEFAUT};
use crate::protocol::{ErreurRpc, ERREUR_PARAMETRES};
use serde_json::{json, Value};

/// Recherche UPL sur les index locaux.
pub const OUTIL_RECHERCHE: &str = "urbex_search";
/// Inventaire des index.
pub const OUTIL_INDEX: &str = "urbex_list_indexes";
/// Informations sur le serveur.
pub const OUTIL_INFOS: &str = "urbex_server_info";
/// Inventaire des champs disponibles.
pub const OUTIL_CHAMPS: &str = "urbex_fields";
/// Inventaire des data models.
pub const OUTIL_DATAMODELS: &str = "urbex_datamodels";
/// Inventaire des tags.
pub const OUTIL_TAGS: &str = "urbex_tags";
/// Inventaire des recherches sauvegardees.
pub const OUTIL_RECHERCHES: &str = "urbex_saved_searches";

/// Description des outils : nom, description et schema des parametres.
pub fn catalogue() -> Vec<Value> {
    vec![
        json!({
            "name": OUTIL_RECHERCHE,
            "description": "Execute une recherche en UPL (Urbex Pipeline Language), langage compatible avec le SPL de Splunk, sur les index locaux et renvoie les lignes trouvees au format JSON.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Requete UPL, par exemple « search erreur | stats count by host ». Un terme simple est traite comme une recherche plein texte."
                    },
                    "max_count": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_ABSOLU,
                        "description": "Nombre maximum de lignes renvoyees (100 par defaut)."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": OUTIL_INDEX,
            "description": "Liste les index ouverts, avec le nombre de buckets et le nombre d'evenements de chacun.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": OUTIL_INFOS,
            "description": "Renseigne la version du moteur, le nombre d'index et l'instant de demarrage du serveur.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": OUTIL_CHAMPS,
            "description": "Liste les champs disponibles (metadonnees indexees et champs extraits) pour chaque index.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": OUTIL_DATAMODELS,
            "description": "Liste les data models declares, avec leurs objets, contraintes et champs.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": OUTIL_TAGS,
            "description": "Liste les tags de tags.conf, avec le champ et la valeur auxquels ils s'appliquent.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": OUTIL_RECHERCHES,
            "description": "Liste les recherches de savedsearches.conf, avec leur requete UPL et leur planification cron.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
    ]
}

/// Execute un outil et renvoie le resultat au format MCP.
///
/// Une erreur d'execution (requete UPL invalide, index absent...) est
/// signalee dans le contenu, avec « isError » a true : l'appel a bien eu
/// lieu, c'est son resultat qui est en erreur. Un outil inconnu, en
/// revanche, est une erreur de protocole (-32602).
pub fn executer(engine: &Engine, nom: &str, arguments: &Value) -> Result<Value, ErreurRpc> {
    match nom {
        OUTIL_RECHERCHE => {
            let requete = argument_texte(arguments, "query")?;
            let max = argument_entier(arguments, "max_count")?.unwrap_or(MAX_PAR_DEFAUT);
            match engine.rechercher(&requete, max) {
                Ok(resultats) => {
                    let nombre = resultats.len();
                    let texte = json_texte(&json!({
                        "nombre": nombre,
                        "resultats": resultats
                    }));
                    Ok(contenu(&texte, false))
                }
                Err(e) => Ok(contenu(&format!("{e:#}"), true)),
            }
        }
        OUTIL_INDEX => Ok(contenu(&json_texte(&engine.lister_index()), false)),
        OUTIL_INFOS => Ok(contenu(&json_texte(&engine.infos_serveur()), false)),
        OUTIL_CHAMPS => Ok(contenu(&json_texte(&engine.lister_champs()), false)),
        OUTIL_DATAMODELS => Ok(contenu(&json_texte(&engine.lister_datamodels()), false)),
        OUTIL_TAGS => Ok(contenu(&json_texte(&engine.lister_tags()), false)),
        OUTIL_RECHERCHES => Ok(contenu(&json_texte(&engine.lister_recherches()), false)),
        _ => Err(ErreurRpc::new(
            ERREUR_PARAMETRES,
            format!("outil inconnu : {nom}"),
        )),
    }
}

/// Construit le contenu de la reponse d'un appel d'outil.
fn contenu(texte: &str, erreur: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": texte }],
        "isError": erreur
    })
}

/// Rend une valeur JSON en texte indenté.
fn json_texte(valeur: &Value) -> String {
    serde_json::to_string_pretty(valeur).unwrap_or_default()
}

/// Extrait un parametre texte obligatoire.
fn argument_texte(arguments: &Value, nom: &str) -> Result<String, ErreurRpc> {
    match arguments.get(nom) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(ErreurRpc::new(
            ERREUR_PARAMETRES,
            format!("parametre « {nom} » : une chaine est attendue"),
        )),
        None => Err(ErreurRpc::new(
            ERREUR_PARAMETRES,
            format!("parametre « {nom} » manquant"),
        )),
    }
}

/// Extrait un parametre entier optionnel.
fn argument_entier(arguments: &Value, nom: &str) -> Result<Option<usize>, ErreurRpc> {
    match arguments.get(nom) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) => Ok(Some(v as usize)),
            None => Err(ErreurRpc::new(
                ERREUR_PARAMETRES,
                format!("parametre « {nom} » : un entier positif est attendu"),
            )),
        },
        Some(_) => Err(ErreurRpc::new(
            ERREUR_PARAMETRES,
            format!("parametre « {nom} » : un entier est attendu"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_catalogue_decrit_les_outils() {
        let catalogue = catalogue();
        let noms: Vec<&str> = catalogue
            .iter()
            .filter_map(|o| o.get("name").and_then(|v| v.as_str()))
            .collect();
        assert!(noms.contains(&OUTIL_RECHERCHE));
        assert!(noms.contains(&OUTIL_INDEX));
        assert!(noms.contains(&OUTIL_INFOS));
        assert!(noms.contains(&OUTIL_CHAMPS));
        assert!(noms.contains(&OUTIL_DATAMODELS));
        assert!(noms.contains(&OUTIL_TAGS));
        assert!(noms.contains(&OUTIL_RECHERCHES));
        for outil in &catalogue {
            assert!(
                outil.get("description").and_then(|v| v.as_str()).is_some(),
                "chaque outil a une description"
            );
            let schema = outil.get("inputSchema").expect("schema des parametres");
            assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
        }

        let recherche = catalogue
            .iter()
            .find(|o| o.get("name").and_then(|v| v.as_str()) == Some(OUTIL_RECHERCHE))
            .expect("outil de recherche");
        let requis = recherche
            .get("inputSchema")
            .and_then(|s| s.get("required"))
            .and_then(|r| r.get(0))
            .and_then(|v| v.as_str());
        assert_eq!(requis, Some("query"));
    }

    #[test]
    fn les_arguments_invalides_sont_refuses() {
        let erreur = argument_texte(&json!({}), "query").expect_err("parametre absent");
        assert_eq!(erreur.code, ERREUR_PARAMETRES);

        let erreur = argument_texte(&json!({ "query": 12 }), "query").expect_err("mauvais type");
        assert_eq!(erreur.code, ERREUR_PARAMETRES);

        assert_eq!(
            argument_entier(&json!({}), "max_count").expect("absent"),
            None
        );
        assert_eq!(
            argument_entier(&json!({ "max_count": 42 }), "max_count").expect("present"),
            Some(42)
        );
        let erreur =
            argument_entier(&json!({ "max_count": -1 }), "max_count").expect_err("valeur negative");
        assert_eq!(erreur.code, ERREUR_PARAMETRES);
    }

    #[test]
    fn le_contenu_signale_les_erreurs() {
        let succes = contenu("texte", false);
        assert_eq!(succes.get("isError").and_then(|v| v.as_bool()), Some(false));
        let echec = contenu("texte", true);
        assert_eq!(echec.get("isError").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            echec
                .get("content")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("type"))
                .and_then(|v| v.as_str()),
            Some("text")
        );
    }
}

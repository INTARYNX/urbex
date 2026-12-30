//! Catalogue of the tools the server exposes and execution of the calls.
//!
//! A tool is described by its name, its description and the JSON Schema of its
//! parameters; its result is returned as text content, as the MCP protocol expects.

use crate::engine::{Engine, MAX_ABSOLU, MAX_PAR_DEFAUT};
use crate::protocol::{ErreurRpc, ERREUR_PARAMETRES};
use serde_json::{json, Value};

/// UPL search on the local indexes.
pub const OUTIL_RECHERCHE: &str = "urbex_search";
/// Inventory of the indexes.
pub const OUTIL_INDEX: &str = "urbex_list_indexes";
/// Information about the server.
pub const OUTIL_INFOS: &str = "urbex_server_info";
/// Inventory of the available fields.
pub const OUTIL_CHAMPS: &str = "urbex_fields";
/// Inventory of the data models.
pub const OUTIL_DATAMODELS: &str = "urbex_datamodels";
/// Inventory of the tags.
pub const OUTIL_TAGS: &str = "urbex_tags";
/// Inventory of the saved searches.
pub const OUTIL_RECHERCHES: &str = "urbex_saved_searches";

/// Description of the tools: name, description and parameter schema.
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

/// Runs a tool and returns the result in MCP format.
///
/// An execution error (invalid UPL query, absent index...) is reported in the
/// content, with "isError" set to true: the call did take place, it is its result
/// that is in error. An unknown tool, on the other hand, is a protocol error
/// (-32602).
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

/// Builds the content of the response to a tool call.
fn contenu(texte: &str, erreur: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": texte }],
        "isError": erreur
    })
}

/// Renders a JSON value as indented text.
fn json_texte(valeur: &Value) -> String {
    serde_json::to_string_pretty(valeur).unwrap_or_default()
}

/// Extracts a mandatory text parameter.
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

/// Extracts an optional integer parameter.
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

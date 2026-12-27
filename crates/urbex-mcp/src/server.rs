//! Boucle du serveur MCP : lecture des requetes sur stdin, reponses sur stdout.
//!
//! Le transport est volontairement minimal : une ligne de stdin = une requete
//! JSON-RPC, une ligne de stdout = une reponse. Les notifications ne
//! produisent aucune reponse, et une ligne illisible n'interrompt jamais le
//! serveur.

use crate::engine::Engine;
use crate::protocol::{
    reponse_erreur, reponse_succes, ErreurRpc, Requete, ERREUR_METHODE, ERREUR_PARAMETRES,
};
use crate::tools;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

/// Version du protocole MCP annoncee par defaut.
pub const VERSION_PROTOCOLE: &str = "2025-11-25";
/// Versions du protocole reconnues a l'initialisation.
pub const VERSIONS_PROTOCOLE: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Sert le protocole MCP sur les flux fournis.
///
/// stdout est reserve au protocole : le journal de bord passe par stderr.
pub fn servir(lecture: impl BufRead, ecriture: impl Write, engine: &Engine) -> Result<()> {
    let mut lecture = lecture;
    let mut ecriture = ecriture;
    let mut ligne = String::new();
    loop {
        ligne.clear();
        if lecture.read_line(&mut ligne)? == 0 {
            // Fin de flux : le client a ferme la conversation.
            break;
        }
        let contenu = ligne.trim();
        if contenu.is_empty() {
            continue;
        }
        if let Some(reponse) = traiter(engine, contenu) {
            writeln!(ecriture, "{}", serde_json::to_string(&reponse)?)?;
            // Le client peut attendre la reponse avant d'ecrire la suite :
            // on vide donc le tampon apres chaque reponse.
            ecriture.flush()?;
        }
    }
    Ok(())
}

/// Traite une ligne : renvoie la reponse a ecrire, ou None si la ligne est
/// une notification.
pub fn traiter(engine: &Engine, ligne: &str) -> Option<Value> {
    let requete = match Requete::analyser(ligne) {
        Ok(requete) => requete,
        Err(e) => {
            // Une ligne illisible est signalee puis ignoree : le serveur
            // continue de servir les requetes suivantes.
            return Some(reponse_erreur(Value::Null, e.code, &e.message));
        }
    };
    let id = requete.id.clone().unwrap_or(Value::Null);
    let reponse = match router(engine, &requete) {
        Ok(resultat) => reponse_succes(id, resultat),
        Err(e) => reponse_erreur(id, e.code, &e.message),
    };
    // Une notification ne donne lieu a aucune reponse.
    if requete.est_notification() {
        None
    } else {
        Some(reponse)
    }
}

/// Aiguille une methode vers son traitement.
fn router(engine: &Engine, requete: &Requete) -> Result<Value, ErreurRpc> {
    match requete.methode.as_str() {
        "initialize" => Ok(initialiser(requete)),
        "notifications/initialized" | "initialized" | "notifications/cancelled" => Ok(json!({})),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools::catalogue() })),
        "tools/call" => {
            let nom = requete
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ErreurRpc::new(
                        ERREUR_PARAMETRES,
                        "parametre « name » manquant dans tools/call",
                    )
                })?
                .to_string();
            let arguments = requete
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            tools::executer(engine, &nom, &arguments)
        }
        autre => Err(ErreurRpc::new(
            ERREUR_METHODE,
            format!("methode inconnue : {autre}"),
        )),
    }
}

/// Resultat de l'initialisation.
fn initialiser(requete: &Requete) -> Value {
    // On reprend la version annoncee par le client si elle est connue,
    // sinon on annonce la version du serveur.
    let version = requete
        .params
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .filter(|v| VERSIONS_PROTOCOLE.contains(v))
        .unwrap_or(VERSION_PROTOCOLE);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "urbex", "version": urbex_core::VERSION }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::dossier_temporaire;
    use std::collections::{BTreeMap, HashMap};
    use std::io::{BufReader, Cursor};
    use std::path::PathBuf;
    use urbex_core::event::Event;
    use urbex_core::index::{BucketConfig, IndexStore};

    /// Prepare un moteur contenant deux evenements, puis le rouvre depuis le
    /// disque : c'est le chemin suivi par le serveur au demarrage.
    fn moteur_de_test(nom: &str) -> (PathBuf, Engine) {
        let dossier = dossier_temporaire(nom);
        let data = dossier.join("data");
        let etc = dossier.join("etc");
        std::fs::create_dir_all(&etc).expect("dossier de configuration");

        let store = IndexStore::open_with(&data, BucketConfig::default(), HashMap::new())
            .expect("ouverture du magasin");
        for (raw, hote) in [
            ("web01 erreur de connexion", "web01"),
            ("web02 page servie", "web02"),
        ] {
            store
                .write_event(
                    "main",
                    &Event {
                        time: 1_700_000_000_000,
                        index: "main".to_string(),
                        host: hote.to_string(),
                        source: "test.log".to_string(),
                        sourcetype: "test".to_string(),
                        raw: raw.to_string(),
                        fields: BTreeMap::new(),
                    },
                )
                .expect("ecriture de l'evenement");
        }
        store.commit().expect("commit des evenements");
        drop(store);

        let engine = Engine::open(&data, &etc).expect("ouverture du moteur");
        (dossier, engine)
    }

    /// Envoie des lignes au serveur et renvoie les reponses lues.
    fn reponses(engine: &Engine, lignes: &[&str]) -> Vec<Value> {
        let entree = BufReader::new(Cursor::new(format!(
            "{}
",
            lignes.join(
                "
"
            )
        )));
        let mut sortie: Vec<u8> = Vec::new();
        servir(entree, &mut sortie, engine).expect("service du serveur");
        String::from_utf8(sortie)
            .expect("sortie UTF-8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("reponse JSON"))
            .collect()
    }

    /// Extrait le champ « result » d'une reponse.
    fn resultat(reponse: &Value) -> &Value {
        reponse.get("result").expect("resultat de la reponse")
    }

    /// Extrait le code d'erreur d'une reponse.
    fn code_erreur(reponse: &Value) -> i64 {
        reponse
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64())
            .expect("code d'erreur")
    }

    #[test]
    fn initialisation_annonce_le_serveur() {
        let (dossier, engine) = moteur_de_test("initialisation");
        let reponses = reponses(
            &engine,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            ],
        );
        assert_eq!(reponses.len(), 1);
        let resultat = resultat(&reponses[0]);
        // La version du client est reprise quand elle est connue.
        assert_eq!(
            resultat.get("protocolVersion").and_then(|v| v.as_str()),
            Some("2025-06-18")
        );
        assert_eq!(
            resultat
                .get("serverInfo")
                .and_then(|s| s.get("name"))
                .and_then(|v| v.as_str()),
            Some("urbex")
        );
        assert!(resultat
            .get("capabilities")
            .and_then(|c| c.get("tools"))
            .is_some());
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn liste_des_outils() {
        let (dossier, engine) = moteur_de_test("liste-outils");
        let reponses = reponses(
            &engine,
            &[r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#],
        );
        let outils = resultat(&reponses[0])
            .get("tools")
            .and_then(|t| t.as_array())
            .expect("liste des outils");
        let noms: Vec<&str> = outils
            .iter()
            .filter_map(|o| o.get("name").and_then(|v| v.as_str()))
            .collect();
        assert!(noms.contains(&"urbex_search"));
        assert!(noms.contains(&"urbex_list_indexes"));
        assert!(noms.contains(&"urbex_server_info"));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn recherche_sur_le_moteur() {
        let (dossier, engine) = moteur_de_test("recherche");
        let reponses = reponses(
            &engine,
            &[
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"urbex_search","arguments":{"query":"erreur"}}}"#,
            ],
        );
        let resultat = resultat(&reponses[0]);
        assert_eq!(
            resultat.get("isError").and_then(|v| v.as_bool()),
            Some(false)
        );
        let texte = resultat
            .get("content")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("text"))
            .and_then(|v| v.as_str())
            .expect("contenu texte");
        assert!(texte.contains("erreur de connexion"), "contenu : {texte}");
        assert!(!texte.contains("page servie"), "contenu : {texte}");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn inventaire_et_informations() {
        let (dossier, engine) = moteur_de_test("inventaire");
        let reponses = reponses(
            &engine,
            &[
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"urbex_list_indexes"}}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"urbex_server_info"}}"#,
            ],
        );
        assert_eq!(reponses.len(), 2);
        let index = resultat(&reponses[0])
            .get("content")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("text"))
            .and_then(|v| v.as_str())
            .expect("contenu texte");
        assert!(index.contains("main"), "inventaire : {index}");
        let infos = resultat(&reponses[1])
            .get("content")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("text"))
            .and_then(|v| v.as_str())
            .expect("contenu texte");
        assert!(infos.contains("version"), "infos : {infos}");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn un_json_invalide_ne_tue_pas_le_serveur() {
        let (dossier, engine) = moteur_de_test("json-invalide");
        let reponses = reponses(
            &engine,
            &[
                "{ ceci n'est pas du json",
                r#"{"jsonrpc":"2.0","id":6,"method":"ping"}"#,
            ],
        );
        assert_eq!(
            reponses.len(),
            2,
            "le serveur continue apres une ligne illisible"
        );
        assert_eq!(code_erreur(&reponses[0]), -32700);
        assert!(reponses[0].get("id").is_some());
        // La requete suivante est bien servie.
        assert!(resultat(&reponses[1]).is_object());
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn un_outil_inconnu_renvoie_une_erreur_de_parametres() {
        let (dossier, engine) = moteur_de_test("outil-inconnu");
        let reponses = reponses(
            &engine,
            &[
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"urbex_inconnu"}}"#,
            ],
        );
        assert_eq!(code_erreur(&reponses[0]), -32602);
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn une_methode_inconnue_renvoie_une_erreur_de_methode() {
        let (dossier, engine) = moteur_de_test("methode-inconnue");
        let reponses = reponses(
            &engine,
            &[r#"{"jsonrpc":"2.0","id":8,"method":"inconnu/une_methode"}"#],
        );
        assert_eq!(code_erreur(&reponses[0]), -32601);
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn une_notification_ne_produit_aucune_reponse() {
        let (dossier, engine) = moteur_de_test("notification");
        let reponses = reponses(
            &engine,
            &[
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
            ],
        );
        assert_eq!(reponses.len(), 1, "seule la requete repond");
        assert_eq!(reponses[0].get("id").and_then(|v| v.as_i64()), Some(9));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    #[test]
    fn une_requete_spl_invalide_renvoie_une_erreur_d_outil() {
        let (dossier, engine) = moteur_de_test("requete-invalide");
        let reponses = reponses(
            &engine,
            &[
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"urbex_search","arguments":{"query":"| crosstab a b"}}}"#,
            ],
        );
        let resultat = resultat(&reponses[0]);
        assert_eq!(
            resultat.get("isError").and_then(|v| v.as_bool()),
            Some(true)
        );
        let _ = std::fs::remove_dir_all(&dossier);
    }
}

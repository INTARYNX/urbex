//! Encodage et decodage du protocole JSON-RPC 2.0 utilise par MCP.
//!
//! Le transport est ligne par ligne sur stdio : chaque ligne de stdin contient
//! une requete JSON complete, chaque reponse occupe une ligne de stdout.

use serde_json::{json, Value};

/// JSON invalide : la ligne n'a pas pu etre analysee.
pub const ERREUR_ANALYSE: i32 = -32700;
/// La requete est analysee mais n'est pas une requete JSON-RPC valide.
pub const ERREUR_REQUETE: i32 = -32600;
/// La methode demandee n'existe pas.
pub const ERREUR_METHODE: i32 = -32601;
/// Les parametres de la methode sont absents ou invalides.
pub const ERREUR_PARAMETRES: i32 = -32602;

/// Erreur protocole, transportable telle quelle dans la reponse.
#[derive(Debug, Clone)]
pub struct ErreurRpc {
    /// Code d'erreur JSON-RPC.
    pub code: i32,
    /// Message lisible, destine au client.
    pub message: String,
}

impl ErreurRpc {
    /// Construit une erreur protocole.
    pub fn new(code: i32, message: impl Into<String>) -> ErreurRpc {
        ErreurRpc {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ErreurRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for ErreurRpc {}

/// Requete JSON-RPC recue sur stdin.
#[derive(Debug, Clone)]
pub struct Requete {
    /// Identifiant de la requete : absent pour une notification.
    pub id: Option<Value>,
    /// Methode demandee.
    pub methode: String,
    /// Parametres de la methode (objet vide par defaut).
    pub params: Value,
}

impl Requete {
    /// Analyse une ligne JSON-RPC.
    pub fn analyser(ligne: &str) -> Result<Requete, ErreurRpc> {
        let valeur = serde_json::from_str::<Value>(ligne).map_err(|e| {
            ErreurRpc::new(ERREUR_ANALYSE, format!("JSON invalide : {e}"))
        })?;
        Requete::depuis_valeur(&valeur)
    }

    /// Analyse une valeur JSON deja analysee.
    pub fn depuis_valeur(valeur: &Value) -> Result<Requete, ErreurRpc> {
        let objet = valeur.as_object().ok_or_else(|| {
            ErreurRpc::new(ERREUR_REQUETE, "la requete doit etre un objet JSON")
        })?;
        match objet.get("jsonrpc").and_then(|v| v.as_str()) {
            Some("2.0") => {}
            Some(other) => {
                return Err(ErreurRpc::new(
                    ERREUR_REQUETE,
                    format!("version JSON-RPC non supportee : {other}"),
                ))
            }
            None => {
                return Err(ErreurRpc::new(
                    ERREUR_REQUETE,
                    "champ « jsonrpc » absent de la requete",
                ))
            }
        }
        let methode = objet
            .get("method")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ErreurRpc::new(
                    ERREUR_REQUETE,
                    "champ « method » absent ou invalide de la requete",
                )
            })?
            .to_string();
        let id = objet.get("id").cloned();
        let params = objet
            .get("params")
            .cloned()
            .unwrap_or_else(|| json!({}));
        Ok(Requete {
            id,
            methode,
            params,
        })
    }

    /// Vrai si la requete est une notification : aucune reponse n'est due.
    pub fn est_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// Construit une reponse de succes.
pub fn reponse_succes(id: Value, resultat: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": resultat })
}

/// Construit une reponse d'erreur.
pub fn reponse_erreur(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyse_une_requete_valide() {
        let requete = Requete::analyser(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"urbex_search"}}"#,
        )
        .expect("requete valide");
        assert_eq!(requete.methode, "tools/call");
        assert_eq!(requete.id, Some(json!(1)));
        assert_eq!(
            requete.params.get("name").and_then(|v| v.as_str()),
            Some("urbex_search")
        );
        assert!(!requete.est_notification());
    }

    #[test]
    fn une_notification_na_pas_d_identifiant() {
        let requete = Requete::analyser(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .expect("notification valide");
        assert!(requete.est_notification());
        assert_eq!(requete.params, json!({}));
    }

    #[test]
    fn un_json_invalide_produit_l_erreur_d_analyse() {
        let erreur = Requete::analyser("{pas du json").expect_err("la ligne doit etre rejetee");
        assert_eq!(erreur.code, ERREUR_ANALYSE);
    }

    #[test]
    fn une_requete_sans_methode_est_invalide() {
        let erreur = Requete::analyser(r#"{"jsonrpc":"2.0","id":1}"#).expect_err("methode absente");
        assert_eq!(erreur.code, ERREUR_REQUETE);
    }

    #[test]
    fn une_version_jsonrpc_inconnue_est_refusee() {
        let erreur = Requete::analyser(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
            .expect_err("version invalide");
        assert_eq!(erreur.code, ERREUR_REQUETE);
    }

    #[test]
    fn les_reponses_sont_bien_formees() {
        let succes = reponse_succes(json!(7), json!({}));
        assert_eq!(succes.get("jsonrpc").and_then(|v| v.as_str()), Some("2.0"));
        assert_eq!(succes.get("id"), Some(&json!(7)));
        assert!(succes.get("result").is_some());
        assert!(succes.get("error").is_none());

        let erreur = reponse_erreur(json!(7), ERREUR_METHODE, "methode inconnue");
        assert_eq!(
            erreur
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(|c| c.as_i64()),
            Some(ERREUR_METHODE as i64)
        );
        assert!(erreur.get("result").is_none());
    }
}

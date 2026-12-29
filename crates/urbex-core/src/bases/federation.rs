//! Index federes : `federated.conf` declare les sources, les stanzas
//! `[federated:<nom>]` d'`indexes.conf` ce qu'on y lit.

use super::fuseau_de_java;
use crate::config::ConfFile;
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::{anyhow, Result};
use std::collections::BTreeMap;

/// Une table lue comme un index. Seules les sources `type = db` le sont.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Federe {
    pub fournisseur: String,
    /// Stanza de `db_connections.conf`.
    pub connexion: String,
    /// `[schema.]table`, sans guillemets.
    pub table: String,
    /// Colonnes designees ; vides si elles ne le sont pas.
    pub date: String,
    pub texte: String,
    pub hote: String,
    pub sourcetype: String,
    /// `timezone` de la connexion.
    pub timezone: String,
}

impl Federe {
    /// Fuseau dans lequel la base garde les dates qui n'en portent pas.
    pub fn fuseau(&self) -> Result<Fuseau> {
        match self.timezone.as_str() {
            "" => Ok(fuseau_du_serveur()),
            v => fuseau_de_java(v).ok_or_else(|| {
                anyhow!(
                    "Unknown time zone '{v}' for the connection '{}'.",
                    self.connexion
                )
            }),
        }
    }
}

/// Les index federes lisibles, par nom sans `federated:`. Une declaration
/// inutilisable est signalee au journal et laissee de cote.
pub fn lire(
    sources: &ConfFile,
    indexes: &ConfFile,
    connexions: &ConfFile,
) -> BTreeMap<String, Federe> {
    let mut out = BTreeMap::new();
    for stanza in indexes.noms() {
        let Some(nom) = stanza.strip_prefix("federated:") else {
            continue;
        };
        let v = |cle: &str| indexes.valeur(stanza, cle).unwrap_or_default().trim();
        let fournisseur = v("federated.provider");
        let source = format!("provider://{fournisseur}");
        let s = |cle: &str| sources.valeur(&source, cle).unwrap_or_default().trim();
        let table = v("federated.dataset").strip_prefix("table:");
        let (Some(table), "db") = (table.filter(|t| !t.is_empty()), s("type")) else {
            tracing::warn!(
                "indexes.conf [{stanza}] ignoree : il faut un fournisseur 'type = db' \
                 et 'federated.dataset = table:<nom>'"
            );
            continue;
        };
        let federe = Federe {
            fournisseur: fournisseur.to_string(),
            connexion: s("connection").to_string(),
            table: table.to_string(),
            date: v("federated.timefield").to_string(),
            texte: v("federated.rawfield").to_string(),
            hote: v("federated.hostfield").to_string(),
            sourcetype: v("federated.sourcetypefield").to_string(),
            timezone: connexions
                .valeur(s("connection"), "timezone")
                .unwrap_or_default()
                .trim()
                .to_string(),
        };
        out.insert(nom.to_string(), federe);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_conf;

    #[test]
    fn un_index_federe_designe_une_table_d_une_connexion() {
        let sources = parse_conf(
            "[provider://boutique]\ntype = db\nconnection = c\n[provider://loin]\ntype = splunk\n",
        );
        let indexes = parse_conf(
            "[main]\n[federated:ventes]\nfederated.provider = boutique\n\
             federated.dataset = table:public.ventes\nfederated.timefield = jour\n\
             [federated:autre]\nfederated.provider = loin\nfederated.dataset = index:main\n\
             [federated:sans]\nfederated.provider = absent\nfederated.dataset = table:t\n",
        );
        let l = lire(&sources, &indexes, &ConfFile::default());
        assert_eq!(l.keys().collect::<Vec<_>>(), ["ventes"]);
        let v = &l["ventes"];
        assert_eq!(
            (&v.connexion[..], &v.table[..], &v.date[..]),
            ("c", "public.ventes", "jour")
        );
    }
}

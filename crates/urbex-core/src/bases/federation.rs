//! Index federes : `federated.conf` declare les sources, les stanzas
//! `[federated:<nom>]` d'`indexes.conf` ce qu'on y lit.

use super::fuseau_de_java;
use super::mongodb::{designee, serveurs, Collection};
use super::opensearch::Documents;
use super::splunk::Splunk;
use crate::config::{booleen, ConfFile};
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;

/// Une table lue comme un index, d'une source `type = db`.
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

/// Les index federes lisibles, par nom sans `federated:`.
#[derive(Debug, Clone, Default)]
pub struct Federes {
    pub tables: BTreeMap<String, Federe>,
    pub documents: BTreeMap<String, Documents>,
    pub collections: BTreeMap<String, Collection>,
    pub splunks: BTreeMap<String, Splunk>,
}

/// Un type absent vaut `splunk`, comme chez Splunk.
pub fn est_splunk(genre: &str) -> bool {
    matches!(genre, "" | "splunk")
}

/// L'index d'un Splunk que designe un jeu de donnees ; sans prefixe, c'est un
/// index. Les autres genres de Splunk ne sont pas lus.
pub fn index_de_splunk(jeu: &str) -> Result<&str> {
    let nom = match jeu.split_once(':') {
        None => jeu,
        Some(("index", nom)) => nom,
        Some((genre, _)) => bail!("The dataset type '{genre}' is not supported: use index:<name>."),
    };
    let permis = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    if nom.is_empty() || nom.starts_with('-') || !nom.chars().all(permis) {
        bail!("Invalid remote index name: '{nom}'.");
    }
    Ok(nom)
}

/// Une declaration inutilisable est signalee au journal et laissee de cote.
pub fn lire(
    sources: &ConfFile,
    indexes: &ConfFile,
    connexions: &ConfFile,
    identites: &ConfFile,
) -> Federes {
    let mut out = Federes::default();
    for stanza in indexes.noms() {
        let Some(nom) = stanza.strip_prefix("federated:") else {
            continue;
        };
        let v = |cle: &str| indexes.valeur(stanza, cle).unwrap_or_default().trim();
        let fournisseur = v("federated.provider");
        let source = format!("provider://{fournisseur}");
        let s = |cle: &str| sources.valeur(&source, cle).unwrap_or_default().trim();
        if sources.stanzas.contains_key(&source) && est_splunk(s("type")) {
            let adresse = s("hostPort");
            let (hote, port) = adresse.rsplit_once(':').unwrap_or((adresse, "8089"));
            let index = index_de_splunk(v("federated.dataset"));
            let compte = s("serviceAccount");
            let (Ok(port), Ok(index), false, false) =
                (port.parse(), index, hote.is_empty(), compte.is_empty())
            else {
                tracing::warn!(
                    "indexes.conf [{stanza}] ignoree : 'hostPort', 'serviceAccount' ou \
                     'federated.dataset = index:<nom>' absent ou invalide"
                );
                continue;
            };
            let sinon = |v: &str, d: &str| if v.is_empty() { d } else { v }.to_string();
            let splunk = Splunk {
                fournisseur: fournisseur.to_string(),
                hote: hote.to_string(),
                port,
                ssl: s("useSSL").is_empty() || booleen(s("useSSL")),
                autorite: (!s("sslRootCAPath").is_empty()).then(|| s("sslRootCAPath").into()),
                verifier: Some(s("sslVerifyServerCert"))
                    .filter(|v| !v.is_empty())
                    .map(booleen),
                compte: compte.to_string(),
                mot_de_passe: s("password").to_string(),
                application: sinon(s("appContext"), "search"),
                index: index.to_string(),
            };
            out.splunks.insert(nom.to_string(), splunk);
            continue;
        }
        let motif = v("federated.dataset").strip_prefix("index:");
        if let (Some(motif), genre @ ("opensearch" | "elasticsearch")) = (motif, s("type")) {
            let adresse = s("hostPort");
            let (hote, port) = adresse.rsplit_once(':').unwrap_or((adresse, "9200"));
            let (Ok(port), false, false) = (port.parse(), hote.is_empty(), motif.is_empty()) else {
                tracing::warn!(
                    "indexes.conf [{stanza}] ignoree : 'hostPort' ou jeu de donnees absent"
                );
                continue;
            };
            let identite = s("identity");
            let i = |cle: &str| identites.valeur(identite, cle).unwrap_or_default().trim();
            let ssl = s("useSSL");
            let autorite = s("sslRootCAPath");
            let documents = Documents {
                tout_lire: false,
                fournisseur: fournisseur.to_string(),
                genre: genre.to_string(),
                hote: hote.to_string(),
                port,
                ssl: ssl.is_empty() || booleen(ssl),
                autorite: (!autorite.is_empty()).then(|| autorite.into()),
                identite: identite.to_string(),
                utilisateur: i("username").to_string(),
                mot_de_passe: i("password").to_string(),
                motif: motif.to_string(),
                date: v("federated.timefield").to_string(),
                texte: v("federated.rawfield").to_string(),
                hote_champ: v("federated.hostfield").to_string(),
                sourcetype: v("federated.sourcetypefield").to_string(),
            };
            out.documents.insert(nom.to_string(), documents);
            continue;
        }
        if s("type") == "mongodb" {
            let jeu = designee(v("federated.dataset"));
            let (Ok((base, collection)), Ok(_)) = (jeu, serveurs(s("hostPort"))) else {
                tracing::warn!(
                    "indexes.conf [{stanza}] ignoree : 'hostPort' ou \
                     'federated.dataset = collection:<base>.<collection>' absent ou invalide"
                );
                continue;
            };
            let identite = s("identity");
            let i = |cle: &str| identites.valeur(identite, cle).unwrap_or_default().trim();
            let collection = Collection {
                tout_lire: false,
                fournisseur: fournisseur.to_string(),
                adresses: s("hostPort").to_string(),
                replicas: s("replicaSet").to_string(),
                base_du_compte: s("authDatabase").to_string(),
                ssl: s("useSSL").is_empty() || booleen(s("useSSL")),
                autorite: (!s("sslRootCAPath").is_empty()).then(|| s("sslRootCAPath").into()),
                identite: identite.to_string(),
                utilisateur: i("username").to_string(),
                mot_de_passe: i("password").to_string(),
                base: base.to_string(),
                collection: collection.to_string(),
                date: v("federated.timefield").to_string(),
                texte: v("federated.rawfield").to_string(),
                hote_champ: v("federated.hostfield").to_string(),
                sourcetype: v("federated.sourcetypefield").to_string(),
            };
            out.collections.insert(nom.to_string(), collection);
            continue;
        }
        let table = v("federated.dataset").strip_prefix("table:");
        let (Some(table), "db") = (table.filter(|t| !t.is_empty()), s("type")) else {
            tracing::warn!(
                "indexes.conf [{stanza}] ignoree : il faut un fournisseur 'type = db' \
                 et 'federated.dataset = table:<nom>', ou un fournisseur 'opensearch' ou \
                 'elasticsearch' et 'index:<motif>', ou 'mongodb' et \
                 'collection:<base>.<collection>'"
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
        out.tables.insert(nom.to_string(), federe);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_conf;

    #[test]
    fn un_moteur_de_texte_se_declare_par_son_adresse() {
        let sources = parse_conf(
            "[provider://j]\ntype = opensearch\nhostPort = loin:9201\nidentity = lecture\n\
             [provider://k]\ntype = elasticsearch\nhostPort = ici\nuseSSL = false\n",
        );
        let indexes = parse_conf(
            "[federated:a]\nfederated.provider = j\nfederated.dataset = index:logs-*\n\
             [federated:b]\nfederated.provider = k\nfederated.dataset = index:app\n\
             [federated:c]\nfederated.provider = k\nfederated.dataset = table:t\n",
        );
        let comptes = parse_conf("[lecture]\nusername = u\npassword = p\n");
        let l = lire(&sources, &indexes, &ConfFile::default(), &comptes).documents;
        assert_eq!(l.keys().collect::<Vec<_>>(), ["a", "b"]);
        let (a, b) = (&l["a"], &l["b"]);
        assert_eq!(
            (&a.hote[..], a.port, a.ssl, &a.utilisateur[..]),
            ("loin", 9201, true, "u")
        );
        assert_eq!(
            (&b.hote[..], b.port, b.ssl, &b.motif[..]),
            ("ici", 9200, false, "app")
        );
    }

    #[test]
    fn une_collection_se_declare_par_sa_base_et_son_nom() {
        let sources = parse_conf(
            "[provider://m]\ntype = mongodb\nhostPort = a:27018,b\nreplicaSet = rs\nidentity = l\n\
             [provider://n]\ntype = mongodb\nuseSSL = false\nhostPort = ici\n",
        );
        let indexes = parse_conf(
            "[federated:a]\nfederated.provider = m\nfederated.dataset = collection:app.logs.web\n\
             federated.timefield = ts\n\
             [federated:b]\nfederated.provider = n\nfederated.dataset = collection:app.x\n\
             [federated:c]\nfederated.provider = n\nfederated.dataset = index:app\n",
        );
        let comptes = parse_conf("[l]\nusername = u\npassword = p\n");
        let l = lire(&sources, &indexes, &ConfFile::default(), &comptes).collections;
        assert_eq!(l.keys().collect::<Vec<_>>(), ["a", "b"]);
        let a = &l["a"];
        assert_eq!(
            (
                &a.nom()[..],
                &a.replicas[..],
                a.ssl,
                &a.utilisateur[..],
                &a.date[..]
            ),
            ("app.logs.web", "rs", true, "u", "ts")
        );
        assert!(!l["b"].ssl);
    }

    #[test]
    fn un_splunk_se_declare_comme_chez_splunk() {
        let sources = parse_conf(
            "[provider://a]\nhostPort = loin:9089\nserviceAccount = u\npassword = p\nappContext = web\n\
             [provider://b]\ntype = splunk\nhostPort = ici\nserviceAccount = u\nuseSSL = 0\n\
             [provider://sans]\ntype = splunk\nhostPort = ici\n",
        );
        let indexes = parse_conf(
            "[federated:x]\nfederated.provider = a\nfederated.dataset = index:main\n\
             [federated:y]\nfederated.provider = b\nfederated.dataset = _internal\n\
             [federated:z]\nfederated.provider = a\nfederated.dataset = savedsearch:s\n\
             [federated:w]\nfederated.provider = a\nfederated.dataset = index:a OR index=b\n\
             [federated:v]\nfederated.provider = sans\nfederated.dataset = index:main\n",
        );
        let vide = ConfFile::default();
        let l = lire(&sources, &indexes, &vide, &vide).splunks;
        assert_eq!(l.keys().collect::<Vec<_>>(), ["x", "y"]);
        let (x, y) = (&l["x"], &l["y"]);
        assert_eq!(
            (&x.hote[..], x.port, x.ssl, &x.application[..], &x.index[..]),
            ("loin", 9089, true, "web", "main")
        );
        assert_eq!(
            (&y.hote[..], y.port, y.ssl, &y.application[..], &y.index[..]),
            ("ici", 8089, false, "search", "_internal")
        );
        assert!(!format!("{x:?}").contains("p\""));
    }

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
        let l = lire(
            &sources,
            &indexes,
            &ConfFile::default(),
            &ConfFile::default(),
        );
        assert_eq!(l.tables.keys().collect::<Vec<_>>(), ["ventes"]);
        let v = &l.tables["ventes"];
        assert_eq!(
            (&v.connexion[..], &v.table[..], &v.date[..]),
            ("c", "public.ventes", "jour")
        );
    }
}

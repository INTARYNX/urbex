//! Configuration du forwarder, dans les fichiers de Splunk : `inputs.conf`
//! pour ce qu'il surveille, `outputs.conf` pour les indexeurs.

use anyhow::{anyhow, bail, Context, Result};
use regex::Regex;
use std::path::Path;
use std::time::Duration;
use urbex_core::config::{booleen, ConfTree, ServerSettings};
use urbex_core::tls::Confiance;

/// Une entree `[monitor://<chemin>]`.
#[derive(Debug, Clone)]
pub struct Moniteur {
    /// Fichier, repertoire, ou motif avec `*` et `...`.
    pub chemin: String,
    pub index: Option<String>,
    pub sourcetype: Option<String>,
    pub source: Option<String>,
    pub host: String,
    pub whitelist: Option<Regex>,
    pub blacklist: Option<Regex>,
}

/// `outputs.conf`, `[httpout]`.
#[derive(Debug, Clone)]
pub struct Sortie {
    pub uris: Vec<String>,
    pub jeton: String,
    /// Octets par envoi.
    pub taille_lot: usize,
    /// Attente maximale d'un lot incomplet.
    pub attente: Duration,
    /// Certificats acceptes des indexeurs.
    pub confiance: Confiance,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub moniteurs: Vec<Moniteur>,
    pub sortie: Sortie,
}

/// Cles de `[monitor://]` que le forwarder applique.
const CLES: &[&str] = &[
    "disabled",
    "index",
    "sourcetype",
    "source",
    "host",
    "whitelist",
    "blacklist",
];

impl Config {
    pub fn charger(etc: &Path) -> Result<Config> {
        let arbre = ConfTree::load_etc(etc)?;
        let mut serveur = ServerSettings::load(etc, Path::new("."))?;

        let inputs = arbre.merged("inputs.conf");
        let mut moniteurs = Vec::new();
        for stanza in inputs.noms() {
            let v = |cle: &str| inputs.valeur(stanza, cle).filter(|v| !v.is_empty());
            if v("disabled").is_some_and(booleen) {
                continue;
            }
            let Some(chemin) = stanza.strip_prefix("monitor://") else {
                if stanza.contains("://") {
                    tracing::warn!("inputs.conf : [{stanza}] n'est pas pris en charge, ignore");
                }
                continue;
            };
            for (cle, _) in inputs.cles(stanza) {
                if !CLES.contains(&cle) {
                    tracing::warn!("inputs.conf [{stanza}] : {cle} n'est pas pris en charge");
                }
            }
            let regex = |cle: &str| {
                v(cle)
                    .map(Regex::new)
                    .transpose()
                    .with_context(|| format!("inputs.conf [{stanza}] : {cle}"))
            };
            let texte = |cle: &str| v(cle).map(str::to_string);
            moniteurs.push(Moniteur {
                chemin: chemin.to_string(),
                index: texte("index").filter(|i| i != "default"),
                sourcetype: texte("sourcetype"),
                source: texte("source"),
                host: texte("host")
                    .filter(|h| h != "$decideOnStartup")
                    .unwrap_or_else(|| serveur.nom.clone()),
                whitelist: regex("whitelist")?,
                blacklist: regex("blacklist")?,
            });
        }

        let outputs = arbre.merged("outputs.conf");
        let v = |cle: &str| outputs.get("httpout", cle).filter(|v| !v.is_empty());
        let Some(uris) = v("uri") else {
            if outputs.stanzas.keys().any(|s| s.starts_with("tcpout")) {
                bail!(
                    "outputs.conf : [tcpout] parle le protocole prive de Splunk (S2S), \
                     que urbex-forwarder ne connait pas ; utiliser [httpout]"
                );
            }
            bail!("outputs.conf : [httpout] uri est obligatoire");
        };
        let nombre = |cle: &str, defaut: f64| -> Result<f64> {
            v(cle).map_or(Ok(defaut), |n| {
                n.parse()
                    .ok()
                    .filter(|n: &f64| n.is_finite() && *n >= 0.0)
                    .ok_or_else(|| anyhow!("outputs.conf [httpout] : {cle} invalide '{n}'"))
            })
        };
        // `[httpout]` l'emporte sur `server.conf`.
        if let Some(p) = v("sslRootCAPath") {
            let home = etc.parent().unwrap_or(Path::new("."));
            serveur.autorite = Some(p.replace("$SPLUNK_HOME", &home.to_string_lossy()).into());
        }
        if let Some(b) = v("sslVerifyServerCert") {
            serveur.verifier = booleen(b);
        }
        Ok(Config {
            moniteurs,
            sortie: Sortie {
                uris: uris
                    .split(',')
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect(),
                jeton: v("httpEventCollectorToken")
                    .ok_or_else(|| {
                        anyhow!("outputs.conf : [httpout] httpEventCollectorToken est obligatoire")
                    })?
                    .to_string(),
                taille_lot: (nombre("batchSize", 65_536.0)? as usize).max(1024),
                attente: Duration::from_secs_f64(nombre("batchTimeout", 30.0)?.min(3600.0)),
                confiance: serveur.confiance()?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn charger(nom: &str, inputs: &str, outputs: &str) -> Result<Config> {
        let etc = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-forwarder")
            .join(nom);
        let local = etc.join("system/local");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::write(local.join("inputs.conf"), inputs).unwrap();
        std::fs::write(local.join("outputs.conf"), outputs).unwrap();
        Config::charger(&etc)
    }

    #[test]
    fn les_fichiers_de_splunk_sont_lus() {
        let c = charger(
            "conf",
            "[default]\nhost = web-01\n[monitor:///var/log/*.log]\nindex = web\nblacklist = \\.gz$\n[monitor:///tmp/x]\ndisabled = 1\n[http]\ndisabled = 1\n",
            "[httpout]\nhttpEventCollectorToken = abc\nuri = https://a:8088, https://b:8088\nbatchTimeout = 2\n",
        )
        .unwrap();
        assert_eq!(c.moniteurs.len(), 1);
        let m = &c.moniteurs[0];
        assert_eq!(
            (m.chemin.as_str(), m.host.as_str()),
            ("/var/log/*.log", "web-01")
        );
        assert_eq!(
            (m.index.as_deref(), m.sourcetype.as_deref()),
            (Some("web"), None)
        );
        assert_eq!(c.sortie.uris, ["https://a:8088", "https://b:8088"]);
        assert_eq!(c.sortie.taille_lot, 65_536);
        assert_eq!(c.sortie.attente, Duration::from_secs(2));
    }

    #[test]
    fn tcpout_est_refuse_clairement() {
        let e = charger("tcpout", "", "[tcpout:groupe]\nserver = a:9997\n").unwrap_err();
        assert!(e.to_string().contains("httpout"), "{e}");
    }
}

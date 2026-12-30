//! Configuration of the forwarder, in Splunk's files: `inputs.conf` for what it
//! reads, `outputs.conf` for the indexers, `props.conf` for the encoding and the
//! event limits.

use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;
use std::time::Duration;
use urbex_core::config::{booleen, guid, guid_neuf, ConfFile, ConfTree, ServerSettings};
use urbex_core::entrees::Entrees;
use urbex_core::ingest::Analyse;
use urbex_core::s2s::envoi::Reglages;
use urbex_core::tls::{config_client_nomme, Confiance};

/// Bytes awaiting an acknowledgement, like Splunk's queue with `useACK`.
const FENETRE: usize = 21 << 20;

/// `outputs.conf`, `[httpout]`.
#[derive(Debug, Clone)]
pub struct Sortie {
    pub uris: Vec<String>,
    pub jeton: String,
    /// Octets par envoi.
    pub taille_lot: usize,
    /// Maximum wait of an incomplete batch.
    pub attente: Duration,
    /// Certificates accepted from the indexers.
    pub confiance: Confiance,
}

/// Where the data goes out.
#[derive(Debug, Clone)]
pub enum Voie {
    /// `[httpout]`: the HTTP collector.
    Http(Sortie),
    /// `[tcpout]`: the protocol of Splunk forwarders, to each group.
    Tcp(Vec<Reglages>),
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Name and GUID under which this forwarder announces itself.
    pub nom: String,
    pub guid: String,
    pub entrees: Entrees,
    pub analyse: Analyse,
    pub voie: Voie,
}

impl Config {
    pub fn charger(etc: &Path) -> Result<Config> {
        let arbre = ConfTree::load_etc(etc)?;
        let mut serveur = ServerSettings::load(etc, Path::new("."))?;

        // The forwarder has neither a management port nor an HTTP collector.
        (serveur.tls, serveur.hec) = (false, None);
        if let Err(e) = serveur.preparer_certificat(etc) {
            tracing::error!("certificat des ports chiffres : {e:#}");
        }

        let mut entrees = Entrees::lire(&arbre, etc, &serveur.nom);
        entrees.ajouter_bases(&arbre, &serveur.nom, &serveur.bases);

        let outputs = arbre.merged("outputs.conf");
        let v = |cle: &str| outputs.get("httpout", cle).filter(|v| !v.is_empty());
        let guid = guid(etc).unwrap_or_else(|e| {
            tracing::warn!("GUID provisoire, change a chaque demarrage : {e:#}");
            guid_neuf()
        });
        let config = |voie| Config {
            nom: serveur.nom.clone(),
            guid: guid.clone(),
            entrees: entrees.clone(),
            analyse: serveur.analyse.clone(),
            voie,
        };
        let tcp = outputs.noms().any(|s| s.starts_with("tcpout"));
        let Some(uris) = v("uri") else {
            if tcp {
                return Ok(config(Voie::Tcp(groupes(&outputs, etc, &serveur)?)));
            }
            bail!("outputs.conf : [httpout] uri ou [tcpout:<groupe>] server est obligatoire");
        };
        if tcp {
            tracing::warn!("outputs.conf : [httpout] l'emporte, [tcpout] est ignore");
        }
        let nombre = |cle: &str, defaut: f64| -> Result<f64> {
            v(cle).map_or(Ok(defaut), |n| {
                n.parse()
                    .ok()
                    .filter(|n: &f64| n.is_finite() && *n >= 0.0)
                    .ok_or_else(|| anyhow!("outputs.conf [httpout] : {cle} invalide '{n}'"))
            })
        };
        // `[httpout]` takes precedence over `server.conf`.
        if let Some(p) = v("sslRootCAPath") {
            let home = etc.parent().unwrap_or(Path::new("."));
            serveur.autorite = Some(p.replace("$SPLUNK_HOME", &home.to_string_lossy()).into());
        }
        if let Some(b) = v("sslVerifyServerCert") {
            serveur.verifier = booleen(b);
        }
        let sortie = Sortie {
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
        };
        Ok(Config {
            nom: serveur.nom,
            guid,
            entrees,
            analyse: serveur.analyse,
            voie: Voie::Http(sortie),
        })
    }
}

/// The groups of `defaultGroup`: each receives everything.
fn groupes(outputs: &ConfFile, etc: &Path, serveur: &ServerSettings) -> Result<Vec<Reglages>> {
    let liste = |v: &str| -> Vec<String> {
        let l = v.split(',').map(str::trim).filter(|x| !x.is_empty());
        l.map(str::to_string).collect()
    };
    let noms = match outputs.valeur("tcpout", "defaultGroup") {
        Some(v) if !v.trim().is_empty() => liste(v),
        _ => {
            let l = outputs.noms().filter_map(|s| s.strip_prefix("tcpout:"));
            let l: Vec<String> = l.map(str::to_string).collect();
            if l.len() > 1 {
                bail!(
                    "outputs.conf : [tcpout] defaultGroup doit choisir parmi {}",
                    l.join(", ")
                );
            }
            l
        }
    };
    if outputs.noms().any(|s| s.starts_with("tcpout-server://")) {
        tracing::warn!("outputs.conf : les reglages de [tcpout-server://] sont ignores");
    }
    let groupes: Result<Vec<Reglages>> = noms
        .iter()
        .map(|g| {
            groupe(outputs, g, etc, serveur).with_context(|| format!("outputs.conf [tcpout:{g}]"))
        })
        .collect();
    let groupes = groupes?;
    if groupes.is_empty() {
        bail!("outputs.conf : [tcpout:<groupe>] server est obligatoire");
    }
    Ok(groupes)
}

fn groupe(outputs: &ConfFile, nom: &str, etc: &Path, serveur: &ServerSettings) -> Result<Reglages> {
    let stanza = format!("tcpout:{nom}");
    let v = |cle: &str| {
        let l = [stanza.as_str(), "tcpout"].map(|s| outputs.valeur(s, cle));
        l.into_iter()
            .flatten()
            .map(str::trim)
            .find(|v| !v.is_empty())
    };
    let oui = |cle: &str| v(cle).is_some_and(booleen);
    if v("indexerDiscovery").is_some() {
        bail!("indexerDiscovery n'est pas pris en charge : nommer les indexeurs dans server");
    }
    if v("s2sAuthMode") == Some("strict") {
        bail!("s2sAuthMode = strict n'est pas pris en charge");
    }
    if oui("compressed") {
        tracing::warn!("[{stanza}] compressed est ignore : l'envoi n'est pas compresse");
    }
    let serveurs: Vec<String> = v("server")
        .ok_or_else(|| anyhow!("server est obligatoire"))?
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if serveurs.is_empty() {
        bail!("server est obligatoire");
    }
    for s in &serveurs {
        let port = s.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
        if port.is_none() {
            bail!("server : '{s}' n'est pas de la forme hote:port");
        }
    }
    let home = etc.parent().unwrap_or(Path::new("."));
    let fichier = |cle: &str| -> Result<Option<Vec<u8>>> {
        let Some(p) = v(cle) else { return Ok(None) };
        let p = p.replace("$SPLUNK_HOME", &home.to_string_lossy());
        let lu = std::fs::read(&p).with_context(|| format!("{cle} : lecture de {p}"))?;
        Ok(Some(lu))
    };
    // `useSSL = legacy`, Splunk's default: encrypted if `clientCert` is there.
    let chiffre = match v("useSSL") {
        None | Some("legacy") => v("clientCert").is_some(),
        Some(u) => booleen(u),
    };
    let chiffre = match chiffre {
        false => None,
        true => {
            let mut confiance = serveur.confiance()?;
            if let Some(ca) = fichier("sslRootCAPath")? {
                confiance.autorite = Some(ca);
            }
            if let Some(b) = v("sslVerifyServerCert") {
                confiance.verifier = booleen(b);
            }
            let moi = fichier("clientCert")?.map(String::from_utf8).transpose()?;
            let c = config_client_nomme(&confiance, moi.as_deref()).context("clientCert")?;
            Some(c)
        }
    };
    let tour = match v("autoLBFrequency") {
        None => 30,
        Some(n) => n
            .parse()
            .map_err(|_| anyhow!("autoLBFrequency invalide '{n}'"))?,
    };
    Ok(Reglages {
        nom: nom.to_string(),
        serveurs,
        jeton: v("token").unwrap_or_default().to_string(),
        accuses: oui("useACK"),
        chiffre,
        tour: Duration::from_secs(tour),
        fenetre: FENETRE,
    })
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
        assert_eq!(c.entrees.moniteurs.len(), 1);
        assert_eq!(c.entrees.moniteurs[0].commun.host, "web-01");
        let Voie::Http(s) = c.voie else { panic!() };
        assert_eq!(s.uris, ["https://a:8088", "https://b:8088"]);
        assert_eq!(s.taille_lot, 65_536);
        assert_eq!(s.attente, Duration::from_secs(2));
    }

    #[test]
    fn tcpout_se_lit_comme_chez_splunk() {
        let lire = |outputs: &str| {
            let c = charger("tcpout", "", outputs)?;
            let Voie::Tcp(l) = c.voie else { panic!() };
            Ok::<_, anyhow::Error>(l)
        };
        let l = lire(
            "[tcpout]\ndefaultGroup = b, a\nuseACK = true\ntoken = t\n\
             [tcpout:a]\nserver = x:9997, [::1]:9998\nuseACK = false\nuseSSL = true\n\
             [tcpout:b]\nserver = y:1\nautoLBFrequency = 5\n[tcpout:c]\nserver = z:1\n",
        )
        .unwrap();
        let vus = l
            .iter()
            .map(|g| (g.nom.as_str(), g.accuses, g.chiffre.is_some()));
        assert_eq!(
            vus.collect::<Vec<_>>(),
            [("b", true, false), ("a", false, true)]
        );
        assert_eq!(l[1].serveurs, ["x:9997", "[::1]:9998"]);
        assert_eq!((l[0].jeton.as_str(), l[0].tour.as_secs()), ("t", 5));
        assert_eq!(
            lire("[tcpout:seul]\nserver = a:9997\n").unwrap()[0].nom,
            "seul"
        );
        for (outputs, dit) in [
            (
                "[tcpout:a]\nserver = a:1\n[tcpout:b]\nserver = b:1\n",
                "defaultGroup",
            ),
            ("[tcpout:a]\nserver = a\n", "hote:port"),
            ("[tcpout]\ndefaultGroup = a\n", "server est obligatoire"),
            (
                "[tcpout:a]\nserver = a:1\nindexerDiscovery = m\n",
                "indexerDiscovery",
            ),
            (
                "[tcpout:a]\nserver = a:1\nclientCert = /absent.pem\n",
                "clientCert",
            ),
        ] {
            let e = format!("{:#}", lire(outputs).unwrap_err());
            assert!(e.contains(dit), "{e}");
        }
    }
}

//! urbex : indexeur, search head ou manager de cluster, selon `server.conf`.
//!
//! La ligne de commande suit celle de Splunk : `start`, `search`,
//! `add oneshot`, `list index`, `btool`, `hash-passwd`. Les options
//! s'ecrivent avec un ou deux tirets.

mod accuses;
mod administration;
mod alertes;
mod api;
mod bases;
mod hec;
mod jobs;
mod noeud;
mod objets;
mod recherche;
mod rendu;
mod rest;
mod vues;

use anyhow::{anyhow, bail, Context, Result};
use axum::Router;
use clap::{Parser, Subcommand};
use noeud::{Grappe, Noeud};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_subscriber::EnvFilter;
use urbex_core::auth::{Comptes, Identity};
use urbex_core::cluster::Mode;
use urbex_core::config::{load_conf, ConfTree, ServerSettings};
use urbex_core::context::Contexte;
use urbex_core::entrees::releveurs::Releveurs;
use urbex_core::entrees::{fichiers::Refus, Arret, Donnees, Entrees, Sortie};
use urbex_core::geoip::Geoip;
use urbex_core::index::{BucketConfig, IndexStore};
use urbex_core::ingest::{EventMeta, EventSink, IngestConfig, IngestPipeline, RawLine};
use urbex_core::kvstore::KvStore;
use urbex_core::langage::{self as moteur, Periode, Resultat, MAX_EVENEMENTS};

#[derive(Parser)]
#[command(
    name = "urbex",
    version,
    about = "Urbex : indexation et recherche compatibles avec Splunk"
)]
struct Cli {
    /// Repertoire des index ; par defaut $SPLUNK_DB, sinon ./data.
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    /// Repertoire de configuration ; par defaut $SPLUNK_HOME/etc, sinon ./etc.
    #[arg(long, global = true)]
    etc: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Demarre le serveur, au premier plan.
    Start {
        /// Acceptee pour les scripts de Splunk : urbex reste toujours au
        /// premier plan.
        #[arg(long, hide = true)]
        nodaemon: bool,
        #[arg(long, hide = true)]
        accept_license: bool,
        #[arg(long, hide = true)]
        answer_yes: bool,
        #[arg(long, hide = true)]
        no_prompt: bool,
    },
    /// Execute une recherche UPL.
    Search {
        query: String,
        /// Nombre de lignes rendues ; 0 pour toutes.
        #[arg(long, default_value_t = 100)]
        maxout: usize,
        /// rawdata, table, csv, json ou auto.
        #[arg(long, default_value = "auto")]
        output: String,
        #[arg(long = "earliest_time", default_value = "")]
        earliest_time: String,
        #[arg(long = "latest_time", default_value = "")]
        latest_time: String,
    },
    /// Ajoute des donnees : `add oneshot <fichier>`.
    Add {
        #[command(subcommand)]
        quoi: Ajout,
    },
    /// Liste des objets : `list index`.
    List {
        #[command(subcommand)]
        quoi: Liste,
    },
    /// Affiche la configuration effective : `btool <fichier> list [stanza]`.
    Btool {
        conf: String,
        #[arg(value_parser = ["list"])]
        action: String,
        stanza: Option<String>,
    },
    /// Hache un mot de passe pour etc/passwd ou user-seed.conf.
    HashPasswd { password: String },
}

#[derive(Subcommand)]
enum Ajout {
    /// Indexe un fichier une seule fois.
    Oneshot {
        fichier: PathBuf,
        #[arg(long, default_value = "main")]
        index: String,
        #[arg(long)]
        sourcetype: Option<String>,
        #[arg(long, alias = "hostname")]
        host: Option<String>,
        #[arg(long = "rename-source")]
        rename_source: Option<String>,
    },
}

#[derive(Subcommand)]
enum Liste {
    Index,
}

/// Splunk ecrit ses options avec un seul tiret : `-index main`.
fn deux_tirets(arg: String) -> String {
    let option = arg.strip_prefix('-').is_some_and(|a| {
        a.len() > 1
            && a.starts_with(|c: char| c.is_ascii_lowercase())
            && a.chars()
                .all(|c| c.is_ascii_lowercase() || matches!(c, '_' | '-'))
    });
    if option {
        format!("-{arg}")
    } else {
        arg
    }
}

/// Identifiant du noeud, tire au premier demarrage et garde dans
/// `etc/instance.cfg`.
fn guid(etc: &Path) -> Result<String> {
    let fichier = etc.join("instance.cfg");
    if fichier.is_file() {
        if let Some(g) = load_conf(&fichier)?.get("general", "guid") {
            return Ok(g.to_string());
        }
    }
    let mut o = [0u8; 16];
    getrandom::fill(&mut o).map_err(|e| anyhow!("aleatoire indisponible : {e}"))?;
    o[6] = o[6] & 0x0f | 0x40;
    o[8] = o[8] & 0x3f | 0x80;
    let h: String = o.iter().map(|b| format!("{b:02X}")).collect();
    let g = format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    );
    std::fs::create_dir_all(etc)?;
    std::fs::write(&fichier, format!("[general]\nguid = {g}\n"))
        .with_context(|| format!("ecriture de {}", fichier.display()))?;
    Ok(g)
}

struct Ouvert {
    store: Arc<IndexStore>,
    contexte: Arc<Contexte>,
    noeud: Arc<Noeud>,
}

/// Ouvre les index et les connaissances du search head.
fn ouvrir(settings: &ServerSettings, etc: &Path, data: &Path) -> Result<Ouvert> {
    let tables = KvStore::des_applications(etc).unwrap_or_else(|e| {
        tracing::warn!("tables de correspondance indisponibles : {e:#}");
        KvStore::new()
    });
    let contexte = Contexte::new(
        settings.connaissances.clone(),
        tables,
        settings.bases.clone(),
        Geoip::new(settings.geoip.clone()),
    );
    let noeud = Arc::new(Noeud::new(settings, guid(etc)?)?);
    let par_index = settings
        .indexes
        .iter()
        .map(|c| (c.name.clone(), c.clone()))
        .collect();
    let mut store = IndexStore::open_with(data, BucketConfig::default(), par_index)?;
    store.set_context(contexte.clone());
    if settings.cluster.mode == Mode::Peer {
        store.set_guid(noeud.guid.clone());
    }
    for c in &settings.indexes {
        store.ensure_index(&c.name)?;
    }
    Ok(Ouvert {
        store: Arc::new(store),
        contexte,
        noeud,
    })
}

fn pipeline(settings: &ServerSettings, sortie: Arc<dyn EventSink>) -> IngestPipeline {
    IngestPipeline::start(
        sortie,
        IngestConfig {
            analyse: settings.analyse.clone(),
            default_host: settings.nom.clone(),
            ..Default::default()
        },
    )
}

/// Sortie des entrees locales : le pipeline de ce noeud.
struct Locale {
    pipeline: IngestPipeline,
    store: Arc<IndexStore>,
    tokio: tokio::runtime::Handle,
}

impl Sortie for Locale {
    fn envoyer(&self, d: &Donnees) -> Result<()> {
        let index = &d.meta.index;
        if !index.is_empty() && !self.store.index_names().contains(index) {
            return Err(Refus(format!("l'index {index} n'existe pas")).into());
        }
        for (temps, texte) in &d.evenements {
            let e = RawLine {
                entier: true,
                time: Some(*temps),
                ..RawLine::new(texte.as_str(), d.meta.clone())
            };
            self.tokio.block_on(self.pipeline.submit(e))?;
        }
        if d.texte.is_empty() {
            return Ok(());
        }
        let ligne = RawLine {
            modifie: d.modifie,
            ..RawLine::new(d.texte.as_str(), d.meta.clone())
        };
        // La file pleine fait attendre l'entree, sans rien perdre.
        self.tokio.block_on(self.pipeline.submit(ligne))
    }

    /// Chaque lot attend le disque : plus gros, il coute moins.
    fn taille_lot(&self) -> usize {
        1 << 20
    }

    fn enregistrer(&self) -> Result<()> {
        self.tokio.block_on(self.pipeline.enregistrer())
    }
}

/// Les entrees de `inputs.conf` et `db_inputs.conf` en marche.
struct EnMarche {
    releveurs: Arc<Mutex<Releveurs>>,
    arret: Arret,
    fils: Vec<std::thread::JoinHandle<()>>,
    sortie: Arc<Locale>,
}

fn demarrer_entrees(
    settings: &ServerSettings,
    store: &Arc<IndexStore>,
    contexte: &Contexte,
    etc: &Path,
    data: &Path,
) -> Result<EnMarche> {
    let arbre = ConfTree::load_etc(etc)?;
    let entrees = Entrees::lire(&arbre, etc, &settings.nom);
    let sortie = Arc::new(Locale {
        pipeline: pipeline(settings, store.clone()),
        store: store.clone(),
        tokio: tokio::runtime::Handle::current(),
    });
    let arret = Arret::default();
    let fils = entrees.demarrer(sortie.clone(), settings.analyse.clone(), data, &arret)?;
    let mut releveurs = Releveurs::new(
        data.to_path_buf(),
        settings.nom.clone(),
        contexte.bases.clone(),
        sortie.clone(),
    );
    releveurs.appliquer(&arbre.merged("db_inputs.conf"));
    Ok(EnMarche {
        releveurs: Arc::new(Mutex::new(releveurs)),
        arret,
        fils,
        sortie,
    })
}

impl EnMarche {
    /// Arrete les entrees, puis attend que tout ce qu'elles ont lu soit ecrit.
    async fn arreter(self) {
        self.arret.demander();
        let (fils, releveurs) = (self.fils, self.releveurs);
        let _ = tokio::task::spawn_blocking(move || {
            releveurs.lock().unwrap().arreter();
            for f in fils {
                let _ = f.join();
            }
        })
        .await;
        if let Some(l) = Arc::into_inner(self.sortie) {
            l.pipeline.drain().await;
        }
    }
}

/// Sert des routes sur une adresse, en TLS si un certificat est donne.
async fn servir(adresse: String, routes: Router, tls: Option<PathBuf>, quoi: &str) -> Result<()> {
    let service = routes.into_make_service_with_connect_info::<SocketAddr>();
    let Some(pem) = tls else {
        let ecoute = tokio::net::TcpListener::bind(&adresse)
            .await
            .with_context(|| format!("ecoute sur {adresse}"))?;
        tracing::info!("{quoi} sur http://{adresse}");
        return Ok(axum::serve(ecoute, service).await?);
    };
    // `serverCert` reunit le certificat, sa cle et ses intermediaires.
    let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&pem, &pem)
        .await
        .map_err(|e| anyhow!("serverCert illisible ({}) : {e}", pem.display()))?;
    let addr = tokio::net::lookup_host(&adresse)
        .await?
        .next()
        .ok_or_else(|| anyhow!("adresse d'ecoute invalide : {adresse}"))?;
    tracing::info!("{quoi} sur https://{adresse}");
    axum_server::bind_rustls(addr, config)
        .serve(service)
        .await
        .with_context(|| format!("ecoute sur {adresse}"))
}

async fn demarrer(settings: ServerSettings, etc: PathBuf, data: PathBuf) -> Result<()> {
    urbex_core::tls::installer_fournisseur();
    settings.preparer_certificat(&etc)?;
    Comptes::amorcer(&etc)?;
    alertes::proteger(&etc)?;
    let comptes = Comptes::charger(&etc)?;
    if comptes.comptes.is_empty() {
        tracing::warn!("aucun compte : creer etc/system/local/user-seed.conf puis relancer");
    }
    let Ouvert {
        store,
        contexte,
        noeud,
    } = ouvrir(&settings, &etc, &data)?;
    store.ensure_index(urbex_core::audit::INDEX)?;
    if settings.cluster.mode == Mode::Peer {
        // Seul un bucket ferme se copie : comme Splunk, le pair ferme les
        // siens a chaque demarrage.
        for nom in store.index_names() {
            if let Err(e) = store.roll(&nom) {
                tracing::warn!("fermeture du bucket de {nom} : {e:#}");
            }
        }
        let (store, noeud) = (store.clone(), noeud.clone());
        std::thread::spawn(move || noeud::suivre_manager(store, noeud));
    }
    let (hote, _) = settings
        .bind
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("web.conf : mgmtHostPort invalide : {}", settings.bind))?;
    let hote = hote.to_string();
    let entrees = demarrer_entrees(&settings, &store, &contexte, &etc, &data)?;
    let schema = if settings.tls { "https" } else { "http" };
    let app = api::AppState::new(
        store.clone(),
        contexte,
        noeud,
        comptes,
        api::Options {
            releveurs: entrees.releveurs.clone(),
            etc,
            data,
            adresse: format!("{schema}://{}", settings.bind),
            collecte: settings.hec.is_some(),
            session_secs: settings.session_timeout_secs,
        },
    );
    tokio::spawn(api::entretien(app.clone()));
    tokio::spawn(alertes::planificateur(app.clone()));

    let collecte = settings.hec.clone().map(|h| {
        let certificat = h.tls.then(|| settings.certificat.clone());
        let accuses = Arc::new(accuses::Accuses::new(store.clone(), h.oubli_canal));
        // Sans jeton a accuses, rien a suivre : l'index recoit directement.
        let sortie: Arc<dyn EventSink> = if h.jetons.iter().any(|j| j.accuses) {
            accuses.clone()
        } else {
            store.clone()
        };
        let c = Arc::new(hec::Collecte {
            store: store.clone(),
            pipeline: Arc::new(pipeline(&settings, sortie)),
            jetons: h.jetons,
            accuses,
        });
        servir(
            format!("{hote}:{}", h.port),
            hec::router(c),
            certificat,
            "collecte HTTP",
        )
    });
    let collecte = async {
        match collecte {
            Some(c) => c.await,
            None => std::future::pending().await,
        }
    };
    let gestion = servir(
        settings.bind.clone(),
        api::router(app),
        settings.tls.then(|| settings.certificat.clone()),
        "gestion",
    );
    tokio::select! {
        r = gestion => r?,
        r = collecte => r?,
        r = tokio::signal::ctrl_c() => {
            r?;
            tracing::info!("arret demande");
        }
    }
    entrees.arreter().await;
    store.commit_et_liberer()
}

fn afficher(r: &Resultat, max: usize, forme: &str) -> Result<()> {
    let max = if max == 0 { usize::MAX } else { max };
    let rendu = rendu::Rendu::tranche(r, 0, max);
    match forme {
        "csv" => print!("{}", rendu.csv()),
        "json" => {
            for l in r.lignes.iter().take(max) {
                println!("{}", r.objet(l));
            }
        }
        "rawdata" => print!("{}", rendu.brut()),
        "auto" if !r.transformante => print!("{}", rendu.brut()),
        "table" | "auto" => print!("{}", table(r, max)),
        autre => bail!("sortie inconnue : {autre} (rawdata, table, csv, json ou auto)"),
    }
    Ok(())
}

/// Colonnes alignees, sous un trait.
fn table(r: &Resultat, max: usize) -> String {
    let mut lignes: Vec<Vec<String>> = vec![r.champs.clone()];
    lignes.extend(r.lignes.iter().take(max).map(|l| {
        r.champs
            .iter()
            .map(|c| match r.json(l, c) {
                serde_json::Value::Null => String::new(),
                serde_json::Value::String(s) => s,
                v => v.to_string(),
            })
            .collect()
    }));
    let largeurs: Vec<usize> = (0..r.champs.len())
        .map(|i| {
            lignes
                .iter()
                .map(|l| l[i].chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for (n, l) in lignes.iter().enumerate() {
        let colonnes = l.iter().zip(&largeurs);
        let texte: Vec<String> = colonnes.map(|(v, n)| format!("{v:<n$}")).collect();
        out += texte.join(" ").trim_end();
        out.push('\n');
        if n == 0 {
            let traits: Vec<String> = largeurs.iter().map(|n| "-".repeat(*n)).collect();
            out += &traits.join(" ");
            out.push('\n');
        }
    }
    out
}

/// Droits de la ligne de commande : ceux du role admin.
fn administrateur(etc: &Path) -> Result<Option<Identity>> {
    let c = Comptes::charger(etc)?;
    Ok(c.roles
        .contains_key("admin")
        .then(|| c.identite_des_roles("admin", &["admin".to_string()])))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tiberius=off")),
        )
        .init();
    urbex_core::time::adopter_le_fuseau_du_systeme();
    let cli = Cli::parse_from(std::env::args().map(deux_tirets));
    let variable = |nom: &str| {
        std::env::var_os(nom)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let home = variable("SPLUNK_HOME");
    let etc = cli
        .etc
        .or(home.as_ref().map(|h| h.join("etc")))
        .unwrap_or_else(|| "./etc".into());
    let data = cli
        .data
        .or(variable("SPLUNK_DB"))
        .or(home.map(|h| h.join("var/lib/splunk")))
        .unwrap_or_else(|| "./data".into());

    match cli.command {
        // Ces commandes n'ouvrent pas les index.
        Command::HashPasswd { password } => {
            println!("{}", urbex_core::auth::hacher(&password)?);
            return Ok(());
        }
        Command::Btool { conf, stanza, .. } => {
            let nom = format!("{}.conf", conf.trim_end_matches(".conf"));
            let c = ConfTree::load_etc(&etc)?.merged(&nom);
            for s in c.stanzas.keys() {
                if stanza.as_ref().is_some_and(|x| x != s) {
                    continue;
                }
                println!("[{s}]");
                for (k, v) in c.cles(s) {
                    println!("{k} = {}", v.replace('\n', "\\\n"));
                }
            }
            return Ok(());
        }
        _ => {}
    }

    let settings = ServerSettings::load(&etc, &data)?;
    match cli.command {
        Command::Start { .. } => demarrer(settings, etc, data).await?,
        Command::Search {
            query,
            maxout,
            output,
            earliest_time,
            latest_time,
        } => {
            let o = ouvrir(&settings, &etc, &data)?;
            let grappe = Grappe::new(
                o.store,
                o.noeud,
                Arc::new(objets::Objets::new(etc.clone())),
                administrateur(&etc)?,
            );
            let requete = moteur::completer(&query);
            let periode = Periode::lire(&earliest_time, &latest_time);
            // Les indexeurs sont interroges par un client bloquant.
            let (r, avis) = tokio::task::spawn_blocking(move || {
                let r = moteur::executer(&grappe, &requete, periode, MAX_EVENEMENTS);
                (r, grappe.avis.into_inner().unwrap())
            })
            .await?;
            for a in avis {
                eprintln!("WARN: {a}");
            }
            afficher(&r.map_err(|e| anyhow!("{e}"))?, maxout, &output)?;
        }
        Command::Add {
            quoi:
                Ajout::Oneshot {
                    fichier,
                    index,
                    sourcetype,
                    host,
                    rename_source,
                },
        } => {
            let store = ouvrir(&settings, &etc, &data)?.store;
            if !store.index_names().contains(&index) {
                bail!("l'index {index} n'existe pas");
            }
            let octets = std::fs::read(&fichier)
                .with_context(|| format!("lecture de {}", fichier.display()))?;
            let meta = EventMeta {
                index: index.clone(),
                host: host.unwrap_or_else(|| settings.nom.clone()),
                source: rename_source.unwrap_or_else(|| fichier.to_string_lossy().into_owned()),
                sourcetype: sourcetype.unwrap_or_else(|| "unknown".into()),
            };
            let modifie = std::fs::metadata(&fichier)?.modified()?;
            let modifie = modifie.duration_since(std::time::UNIX_EPOCH)?;
            let texte = settings.analyse.pour(&meta).decoder(&octets, true);
            let p = pipeline(&settings, store.clone());
            p.submit(RawLine {
                modifie: Some(modifie.as_millis() as i64),
                ..RawLine::new(texte, meta)
            })
            .await?;
            p.drain().await;
            store.commit()?;
            println!("Oneshot '{}' added", fichier.display());
        }
        Command::List { quoi: Liste::Index } => {
            let store = ouvrir(&settings, &etc, &data)?.store;
            for nom in store.index_names() {
                let c = store.config_for(&nom);
                println!("{nom}");
                for dir in [c.home_path, c.cold_path, c.thawed_path] {
                    println!("\t{}", dir.display());
                }
            }
        }
        Command::Btool { .. } | Command::HashPasswd { .. } => unreachable!(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_options_de_splunk_sont_lues() {
        let args = "urbex add oneshot f.log -index web -rename-source x --etc e";
        let cli = Cli::try_parse_from(args.split(' ').map(|a| deux_tirets(a.into()))).unwrap();
        let Command::Add {
            quoi:
                Ajout::Oneshot {
                    index,
                    rename_source,
                    ..
                },
        } = cli.command
        else {
            panic!("commande mal lue");
        };
        assert_eq!(
            (index.as_str(), rename_source.as_deref()),
            ("web", Some("x"))
        );
        assert_eq!(cli.etc, Some("e".into()));
        for garde in ["-1", "-24h", "-x", "a-b", "--etc"] {
            assert_eq!(deux_tirets(garde.into()), garde);
        }
    }
}

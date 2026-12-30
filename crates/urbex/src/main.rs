//! urbex: indexer, search head or cluster manager, according to `server.conf`.
//!
//! The command line follows Splunk's: `start`, `search`, `add oneshot`,
//! `list index`, `btool`, `hash-passwd`. Options are written with one or two
//! dashes.

mod accuses;
mod administration;
mod alertes;
mod annuaires;
mod api;
mod apps;
mod bases;
mod conf;
mod deploiement;
mod depot;
mod entrees;
mod hec;
mod jobs;
mod menus;
mod modeles;
mod noeud;
mod objets;
mod paquets;
mod portable;
mod recherche;
mod rendu;
mod rest;
mod resumes;
mod saml;
mod statique;
mod vues;
mod web;

use anyhow::{anyhow, bail, Context, Result};
use axum::Router;
use clap::{Parser, Subcommand};
use noeud::{Grappe, Noeud};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_subscriber::EnvFilter;
use urbex_core::annuaire;
use urbex_core::auth::{Comptes, Identity};
use urbex_core::cluster::Mode;
use urbex_core::config::{ConfTree, ServerSettings};
use urbex_core::context::Contexte;
use urbex_core::entrees::releveurs::Releveurs;
use urbex_core::entrees::vives::Vives;
use urbex_core::entrees::{fichiers::Refus, Donnees, Sortie};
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
    /// Directory of the indexes; by default $SPLUNK_DB, otherwise ./data.
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    /// Configuration directory; by default $SPLUNK_HOME/etc, otherwise ./etc.
    #[arg(long, global = true)]
    etc: Option<PathBuf>,
    /// Without a command: `portable`.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Starts the server, in the foreground.
    Start {
        /// Accepted for Splunk's scripts: urbex always stays in the foreground.
        #[arg(long, hide = true)]
        nodaemon: bool,
        #[arg(long, hide = true)]
        accept_license: bool,
        #[arg(long, hide = true)]
        answer_yes: bool,
        #[arg(long, hide = true)]
        no_prompt: bool,
    },
    /// Starts urbex without installation and opens the browser; also what a
    /// double-click does.
    Portable {
        /// Folder of the data and settings; by default `urbex-data`, next to the program.
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        no_browser: bool,
    },
    /// Runs a UPL search.
    Search {
        query: String,
        /// Number of rows returned; 0 for all.
        #[arg(long, default_value_t = 100)]
        maxout: usize,
        /// rawdata, table, csv, json or auto.
        #[arg(long, default_value = "auto")]
        output: String,
        #[arg(long = "earliest_time", default_value = "")]
        earliest_time: String,
        #[arg(long = "latest_time", default_value = "")]
        latest_time: String,
    },
    /// Adds data: `add oneshot <file>`.
    Add {
        #[command(subcommand)]
        quoi: Ajout,
    },
    /// List of objects: `list index`.
    List {
        #[command(subcommand)]
        quoi: Liste,
    },
    /// Shows the effective configuration: `btool <file> list [stanza]`.
    Btool {
        conf: String,
        #[arg(value_parser = ["list"])]
        action: String,
        stanza: Option<String>,
    },
    /// Hashes a password for etc/passwd or user-seed.conf.
    HashPasswd { password: String },
}

#[derive(Subcommand)]
enum Ajout {
    /// Indexes a file only once.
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

/// Splunk writes its options with a single dash: `-index main`.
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

struct Ouvert {
    store: Arc<IndexStore>,
    contexte: Arc<Contexte>,
    noeud: Arc<Noeud>,
}

/// Opens the indexes and the knowledge objects of the search head.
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
    let noeud = Arc::new(Noeud::new(settings, urbex_core::config::guid(etc)?, data)?);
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

/// Output of the local inputs: the pipeline of this node.
struct Locale {
    pipeline: IngestPipeline,
    store: Arc<IndexStore>,
    tokio: tokio::runtime::Handle,
    /// Index absents deja signales.
    inconnus: Mutex<std::collections::BTreeSet<String>>,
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
        // A full queue makes the input wait, losing nothing.
        self.tokio.block_on(self.pipeline.submit(ligne))
    }

    /// An unknown index loses the event, as in Splunk: a forwarder sends its own logs
    /// without knowing what exists here.
    fn soumettre(&self, lignes: &mut Vec<RawLine>) -> Result<()> {
        let connus = self.store.index_names();
        lignes.retain(|l| {
            let index = &l.meta.index;
            let garde = index.is_empty() || connus.contains(index);
            if !garde && self.inconnus.lock().unwrap().insert(index.clone()) {
                tracing::warn!("evenements perdus : l'index {index} n'existe pas");
            }
            garde
        });
        self.tokio
            .block_on(self.pipeline.soumettre(std::mem::take(lignes)))
    }

    /// Each batch waits for the disk: the bigger it is, the less it costs.
    fn taille_lot(&self) -> usize {
        1 << 20
    }

    fn enregistrer(&self) -> Result<()> {
        self.tokio.block_on(self.pipeline.enregistrer())
    }
}

/// The running inputs of `inputs.conf` and `db_inputs.conf`.
struct EnMarche {
    releveurs: Arc<Mutex<Releveurs>>,
    vives: Arc<Mutex<Vives>>,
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
    let sortie = Arc::new(Locale {
        pipeline: pipeline(settings, store.clone()),
        store: store.clone(),
        tokio: tokio::runtime::Handle::current(),
        inconnus: Mutex::default(),
    });
    let mut vives = Vives::new(
        etc.to_path_buf(),
        data.to_path_buf(),
        settings.nom.clone(),
        settings.analyse.clone(),
        sortie.clone(),
    );
    vives.appliquer(&arbre);
    let mut releveurs = Releveurs::new(
        data.to_path_buf(),
        settings.nom.clone(),
        contexte.bases.clone(),
        sortie.clone(),
    );
    releveurs.appliquer(&arbre.merged("db_inputs.conf"));
    Ok(EnMarche {
        releveurs: Arc::new(Mutex::new(releveurs)),
        vives: Arc::new(Mutex::new(vives)),
        sortie,
    })
}

impl EnMarche {
    /// Stops the inputs, then waits for everything they read to be written.
    async fn arreter(self) {
        let (vives, releveurs) = (self.vives, self.releveurs);
        let _ = tokio::task::spawn_blocking(move || {
            vives.lock().unwrap().arreter();
            releveurs.lock().unwrap().arreter();
        })
        .await;
        if let Some(l) = Arc::into_inner(self.sortie) {
            l.pipeline.drain().await;
        }
    }
}

/// Serves routes on an address, in TLS if a certificate is given.
async fn servir(adresse: String, routes: Router, tls: Option<PathBuf>, quoi: &str) -> Result<()> {
    let service = routes.into_make_service_with_connect_info::<SocketAddr>();
    let Some(pem) = tls else {
        let ecoute = tokio::net::TcpListener::bind(&adresse)
            .await
            .with_context(|| format!("ecoute sur {adresse}"))?;
        tracing::info!("{quoi} sur http://{adresse}");
        return Ok(axum::serve(ecoute, service).await?);
    };
    // `serverCert` joins the certificate, its key and its intermediates.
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

/// Serves the front if `web.conf` asks for it; otherwise, never completes.
async fn servir_le_front(s: &ServerSettings, routes: Router) -> Result<()> {
    match &s.web {
        Some(_) if web::FRONT.is_empty() => {
            tracing::error!("startwebserver = 1, mais ce programme a ete construit sans le front");
        }
        Some(adresse) => {
            let tls = s.web_tls.then(|| s.certificat.clone());
            return servir(adresse.clone(), web::router(routes), tls, "front").await;
        }
        None => {}
    }
    std::future::pending().await
}

/// Ctrl+C, the closing of the window or session, or the shutdown of the system.
async fn arret_demande() -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use tokio::signal::windows as w;
        let (mut fenetre, mut session, mut machine) =
            (w::ctrl_close()?, w::ctrl_logoff()?, w::ctrl_shutdown()?);
        tokio::select! {
            r = tokio::signal::ctrl_c() => r,
            _ = fenetre.recv() => Ok(()),
            _ = session.recv() => Ok(()),
            _ = machine.recv() => Ok(()),
        }
    }
    #[cfg(not(windows))]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut fin = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r,
            _ = fin.recv() => Ok(()),
        }
    }
}

/// Serves until shutdown; true if a restart is asked.
async fn demarrer(
    settings: ServerSettings,
    etc: PathBuf,
    data: PathBuf,
    tickets: Option<portable::Tickets>,
) -> Result<bool> {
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
        // Only a closed bucket is copied: like Splunk, the peer closes its own at each
        // startup.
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
    // Acknowledgements follow the sendings up to the index.
    let oubli = settings.hec.as_ref().and_then(|h| h.oubli_canal);
    let accuses = Arc::new(accuses::Accuses::new(store.clone(), oubli));
    let collecte = hec::Collecte {
        store: store.clone(),
        pipeline: Arc::new(pipeline(&settings, accuses.clone())),
        jetons: Default::default(),
        accuses,
    };
    let hec = hec::Service::new(hote, etc.clone(), settings.clone(), collecte);
    let hec = Arc::new(hec);
    hec.appliquer().await?;
    let schema = if settings.tls { "https" } else { "http" };
    let arbre = ConfTree::load_etc(&etc)?;
    let app = api::AppState::new(
        store.clone(),
        contexte,
        noeud.clone(),
        comptes,
        api::Options {
            releveurs: entrees.releveurs.clone(),
            entrees: entrees.vives.clone(),
            hec: hec.clone(),
            strategies: annuaire::strategies(&arbre, &etc),
            fournisseur: urbex_core::saml::en_service(&arbre, &etc),
            etc,
            data,
            adresse: format!("{schema}://{}", settings.bind),
            session_secs: settings.session_timeout_secs,
            depot: {
                let s: Arc<dyn Sortie> = entrees.sortie.clone();
                Arc::downgrade(&s)
            },
            analyse: settings.analyse.clone(),
            tickets,
        },
    );
    {
        // Before opening the port: an incomplete list would make everything be removed.
        let app = app.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = app.deploiement.recharger(app.objets.etc()) {
                tracing::error!("aucune application n'est distribuee : {e:#}");
            }
        })
        .await?;
    }
    tokio::spawn(api::entretien(app.clone()));
    tokio::spawn(alertes::planificateur(app.clone()));
    tokio::spawn(annuaires::suivre(app.clone()));
    let resumes = resumes::Entretien::demarrer(store.clone(), noeud);

    let relance = app.relance.clone();
    let fin = app.clone();
    let mut relancer = false;
    let routes = api::router(app);
    let pages = servir_le_front(&settings, routes.clone());
    let gestion = servir(
        settings.bind.clone(),
        routes,
        settings.tls.then(|| settings.certificat.clone()),
        "gestion",
    );
    tokio::select! {
        r = gestion => r?,
        r = pages => r?,
        r = arret_demande() => {
            r?;
            tracing::info!("arret demande");
        }
        _ = relance.notified() => {
            tracing::info!("redemarrage demande");
            relancer = true;
        }
    }
    fin.deploiement.garder();
    drop(fin);
    hec.arreter().await;
    entrees.arreter().await;
    resumes.arreter();
    store.commit_et_liberer()?;
    Ok(relancer)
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

/// Aligned columns, under a line.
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

/// Rights of the command line: those of the admin role.
fn administrateur(etc: &Path) -> Result<Option<Identity>> {
    let c = Comptes::charger(etc)?;
    Ok(c.roles
        .contains_key("admin")
        .then(|| c.identite_des_roles("admin", &["admin".to_string()])))
}

async fn demarrer_portable(dir: Option<PathBuf>, navigateur: bool) -> Result<()> {
    if web::FRONT.is_empty() {
        bail!("this build has no web pages: build it with URBEX_FRONT, or run `urbex start`");
    }
    let Some(p) = portable::preparer(dir, navigateur)? else {
        return Ok(());
    };
    let mut settings = ServerSettings::load(&p.etc, &p.data)?;
    p.installer(&mut settings)?;
    let tickets = Some(p.tickets());
    if demarrer(settings, p.etc.clone(), p.data.clone(), tickets).await? {
        // Gives the folder back to whoever takes over.
        drop(p);
        urbex_core::relance::relancer()?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse_from(std::env::args().map(deux_tirets));
    let command = match cli.command {
        Some(c) => c,
        None if cli.etc.is_none() && cli.data.is_none() => Command::Portable {
            dir: None,
            no_browser: false,
        },
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            std::process::exit(2);
        }
    };
    let portable = matches!(command, Command::Portable { .. });
    let journal = match portable {
        true => "warn,tiberius=off",
        false => "info,tiberius=off",
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(journal)),
        )
        .init();
    urbex_core::time::adopter_le_fuseau_du_systeme();
    if let Command::Portable { dir, no_browser } = command {
        let r = demarrer_portable(dir, !no_browser).await;
        if let Err(e) = &r {
            portable::montrer_l_erreur(e);
            std::process::exit(1);
        }
        return r;
    }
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

    match command {
        // These commands do not open the indexes.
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
    match command {
        Command::Start { .. } => {
            if demarrer(settings, etc, data, None).await? {
                urbex_core::relance::relancer()?;
            }
        }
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
            // The indexers are queried by a blocking client.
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
        Command::Btool { .. } | Command::HashPasswd { .. } | Command::Portable { .. } => {
            unreachable!()
        }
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
        } = cli.command.unwrap()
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

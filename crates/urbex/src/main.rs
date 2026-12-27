//! urbex : serveur, outil d'ingestion et client de recherche.
//!
//! Sous-commandes :
//!   serve   demarre l'API REST et les points de collecte
//!   ingest  ingere un fichier dans un index
//!   query   execute une recherche SPL et affiche les resultats
//!   roll    force le roulement des buckets d'un index

mod api;
mod jobs;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;
use urbex_core::config::{IndexConfig, ServerSettings};
use urbex_core::index::{BucketConfig, IndexStore};
use urbex_core::ingest::{EventMeta, EventSink, IngestConfig, IngestPipeline};

#[derive(Parser)]
#[command(
    name = "urbex",
    version,
    about = "Urbex : moteur d'indexation et de recherche, clone Splunk en Rust"
)]
struct Cli {
    /// Repertoire de donnees (racine des index).
    #[arg(long, default_value = "./data")]
    data: PathBuf,
    /// Repertoire de configuration ($SPLUNK_HOME/etc).
    #[arg(long, default_value = "./etc")]
    etc: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Demarre le serveur HTTP.
    Serve {
        /// Adresse d'ecoute ; par defaut, celle de server.conf.
        #[arg(long)]
        bind: Option<String>,
    },
    /// Ingere un fichier ligne par ligne.
    Ingest {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "main")]
        index: String,
        #[arg(long)]
        sourcetype: Option<String>,
        #[arg(long)]
        host: Option<String>,
    },
    /// Execute une recherche SPL.
    Query {
        query: String,
        #[arg(long, default_value_t = 100)]
        max: usize,
        /// Format de sortie : json (defaut) ou csv.
        #[arg(long, default_value = "json")]
        output: String,
    },
    /// Verifie une requete SPL sans l executer.
    ///
    /// La commande analyse la requete et affiche le plan : c est l outil de
    /// mise au point du dialecte.
    Spl { query: String },
    /// Liste les ressources du serveur.
    List {
        /// Ce qu il faut lister : indexes, datamodels ou tags.
        #[arg(default_value = "indexes")]
        what: String,
    },
    /// Force le roulement du bucket hot d'un index.
    Roll {
        #[arg(long, default_value = "main")]
        index: String,
    },
    /// Affiche la configuration effective.
    Config,
    /// Hache un mot de passe pour users.conf.
    ///
    /// La commande affiche l'empreinte a recopier dans le fichier
    /// users.conf, stanza du compte concerne.
    HashPassword {
        /// Le mot de passe a hacher.
        password: String,
    },
}

/// Echappe une valeur CSV : les guillemets sont doubles, les separateurs
/// sont proteges par des guillemets.
fn csv_champ(valeur: &str) -> String {
    if valeur.contains(',') || valeur.contains('"') || valeur.contains('\n') {
        format!("\"{}\"", valeur.replace('"', "\"\""))
    } else {
        valeur.to_string()
    }
}

/// Configuration d'ingestion derivee des .conf.
fn ingest_config(settings: &ServerSettings) -> IngestConfig {
    IngestConfig {
        rules: settings.default_rules.clone(),
        rules_by_sourcetype: settings.rules_by_sourcetype.clone(),
        ..Default::default()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();

    // Configuration effective : les .conf de $SPLUNK_HOME/etc, avec la
    // precedence de Splunk.
    let settings = ServerSettings::load(&cli.etc, &cli.data)?;
    let per_index: HashMap<String, IndexConfig> = settings
        .indexes
        .iter()
        .map(|c| (c.name.clone(), c.clone()))
        .collect();
    // Contexte SPL : tables de correspondance, data models et tags.
    let kvstore = match urbex_core::kvstore::KvStore::open(cli.data.join("kvstore")) {
        Ok(store) => store,
        Err(e) => {
            tracing::warn!("magasin de correspondances indisponible : {e:#}");
            urbex_core::kvstore::KvStore::new()
        }
    };
    let spl_context = urbex_core::context::SplContext::new(
        settings.data_models.clone(),
        settings.tags.clone(),
        kvstore,
    );
    // Duree de validite des resumes tstats.
    spl_context
        .summaries
        .set_ttl(std::time::Duration::from_secs(settings.summary_ttl_secs));
    let mut store = IndexStore::open_clustered(
        &cli.data,
        BucketConfig::default(),
        per_index,
        Some(settings.cluster.clone()),
    )?;
    store.set_context(spl_context.clone());
    let store = Arc::new(store);
    // Les index declares doivent exister, meme vides.
    for cfg in &settings.indexes {
        store.ensure_index(&cfg.name)?;
    }

    match cli.command {
        Command::Serve { bind } => {
            let bind = bind.unwrap_or_else(|| settings.bind.clone());
            let pipeline = Arc::new(IngestPipeline::start(
                store.clone() as Arc<dyn EventSink>,
                ingest_config(&settings),
            ));
            let jobs = jobs::JobManager::new();
            // Recherches sauvegardees et alertes : un fichier JSON dans le
            // repertoire de donnees.
            let saved = match urbex_core::saved::SavedSearchStore::open(
                cli.data.join("saved-searches.json"),
            ) {
                Ok(store) => store,
                Err(e) => {
                    tracing::warn!("recherches sauvegardees indisponibles : {e:#}");
                    urbex_core::saved::SavedSearchStore::new()
                }
            };
            // Comptes et roles : lus dans etc/users.conf et
            // etc/authorization.conf. Sans compte declare, le serveur refuse
            // toute connexion plutot que de s'ouvrir a tout le monde.
            let auth = Arc::new(urbex_core::auth::AuthStore::load(&cli.etc)?);
            if auth.is_open() {
                tracing::warn!(
                    "aucun compte declare dans users.conf : l'authentification sera refusee"
                );
            }
            let audit = match urbex_core::audit::AuditLog::open(cli.data.join("audit.log")) {
                Ok(log) => Some(Arc::new(log)),
                Err(e) => {
                    tracing::warn!("journal d'audit indisponible : {e:#}");
                    None
                }
            };
            let hec_token = settings.hec_token.clone();
            let state = api::AppState::new(
                store.clone(),
                pipeline,
                jobs,
                Some(settings.cluster.clone()),
                auth,
                audit,
                hec_token,
                Some(spl_context.clone()),
                Some(Arc::new(std::sync::Mutex::new(
                    urbex_core::saved::Scheduler::new(saved),
                ))),
                settings.session_timeout_secs,
            );
            let bg = state.clone();
            tokio::spawn(async move { api::maintenance(bg).await });
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!("urbex a l'ecoute sur {bind}");
            axum::serve(listener, api::router(state)).await?;
        }
        Command::Ingest {
            file,
            index,
            sourcetype,
            host,
        } => {
            let pipeline = IngestPipeline::start(
                store.clone() as Arc<dyn EventSink>,
                ingest_config(&settings),
            );
            let content = std::fs::read_to_string(&file)?;
            let meta = EventMeta {
                index: index.clone(),
                host: host.unwrap_or_else(|| "localhost".into()),
                source: file
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default(),
                sourcetype: sourcetype.unwrap_or_else(|| "unknown".into()),
            };
            for line in content.lines() {
                if line.is_empty() {
                    continue;
                }
                pipeline
                    .submit(urbex_core::ingest::RawLine {
                        text: line.to_string(),
                        meta: meta.clone(),
                        fields: Default::default(),
                    })
                    .await?;
            }
            pipeline.drain().await;
            store.commit()?;
            let buckets = store.bucket_summary(&index);
            println!("index {index} : {} bucket(s)", buckets.len());
        }
        Command::Query { query, max, output } => {
            let pipeline = urbex_core::spl::parse(&query)?;
            let events = urbex_core::spl::execute(store.as_ref(), &pipeline, max)?;
            if output == "csv" {
                // Les colonnes sont l union des champs ports par les
                // resultats, apres les metadonnees.
                let mut colonnes: Vec<String> = vec![
                    "_time".into(),
                    "host".into(),
                    "sourcetype".into(),
                    "source".into(),
                    "index".into(),
                    "_raw".into(),
                ];
                for e in &events {
                    for k in e.fields.keys() {
                        if !colonnes.contains(k) {
                            colonnes.push(k.clone());
                        }
                    }
                }
                println!(
                    "{}",
                    colonnes
                        .iter()
                        .map(|c| csv_champ(c))
                        .collect::<Vec<String>>()
                        .join(",")
                );
                for e in events {
                    let valeurs: Vec<String> = colonnes
                        .iter()
                        .map(|c| match c.as_str() {
                            "_time" => e.time.to_string(),
                            "host" => e.host.clone(),
                            "sourcetype" => e.sourcetype.clone(),
                            "source" => e.source.clone(),
                            "index" => e.index.clone(),
                            "_raw" => e.raw.clone(),
                            autre => e.field_text(autre).unwrap_or_default(),
                        })
                        .map(|v| csv_champ(&v))
                        .collect();
                    println!("{}", valeurs.join(","));
                }
            } else {
                for e in events {
                    let mut line = serde_json::Map::new();
                    line.insert("_time".into(), serde_json::json!(e.time));
                    line.insert("host".into(), serde_json::json!(e.host));
                    line.insert("sourcetype".into(), serde_json::json!(e.sourcetype));
                    line.insert("_raw".into(), serde_json::json!(e.raw));
                    for (k, v) in &e.fields {
                        let value = match v {
                            urbex_core::event::FieldValue::Str(s) => serde_json::json!(s),
                            urbex_core::event::FieldValue::Num(n) => serde_json::json!(n),
                            urbex_core::event::FieldValue::Bool(b) => serde_json::json!(b),
                            urbex_core::event::FieldValue::Null => serde_json::Value::Null,
                        };
                        line.insert(k.clone(), value);
                    }
                    println!("{}", serde_json::Value::Object(line));
                }
            }
        }
        Command::Spl { query } => {
            // La requete est analysee et son plan affiche : aucune lecture
            // d index n a lieu.
            let pipeline = urbex_core::spl::parse(&query)?;
            let plan: Vec<&str> = pipeline.commands.iter().map(|c| c.name()).collect();
            println!("requete valide : {}", plan.join(" | "));
        }
        Command::List { what } => match what.as_str() {
            "indexes" => {
                for name in store.index_names() {
                    let buckets = store.bucket_summary(&name);
                    let documents: u64 = buckets.iter().map(|(_, _, _, _, d)| *d).sum();
                    println!(
                        "{name} : {} bucket(s), {documents} document(s)",
                        buckets.len()
                    );
                }
            }
            "datamodels" => {
                for name in settings.data_models.names() {
                    println!("{name}");
                }
            }
            "tags" => {
                for (tag, champs) in &settings.tags.eventtype {
                    println!("eventtype {tag} : {}", champs.join(","));
                }
                for (tag, types) in &settings.tags.sourcetype {
                    println!("sourcetype {tag} : {}", types.join(","));
                }
            }
            autre => {
                eprintln!("liste inconnue : {autre} (indexes, datamodels, tags)");
                std::process::exit(2);
            }
        },
        Command::Roll { index } => {
            store.roll(&index)?;
            store.commit()?;
            println!("bucket hot de l'index {index} roule");
        }
        Command::HashPassword { password } => {
            let hash = urbex_core::auth::hash_password(&password)?;
            println!("{hash}");
        }
        Command::Config => {
            println!("adresse d'ecoute : {}", settings.bind);
            println!("index :");
            for cfg in &settings.indexes {
                println!(
                    "  {} : homePath={} coldPath={} maxBucketSize={}Mo maxAge={}j",
                    cfg.name,
                    cfg.home_path.display(),
                    cfg.cold_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    cfg.max_bucket_bytes / (1024 * 1024),
                    cfg.max_age_secs / (24 * 3600)
                );
            }
            println!("regles d'extraction :");
            for (st, rules) in &settings.rules_by_sourcetype {
                println!(
                    "  {st} : kv={} extract={}",
                    rules.kv_delims.is_some(),
                    rules.extract.len()
                );
            }
        }
    }
    Ok(())
}

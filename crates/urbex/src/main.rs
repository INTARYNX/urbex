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
use urbex_core::index::{BucketConfig, IndexStore};
use urbex_core::ingest::{EventMeta, EventSink, IngestConfig, IngestPipeline};
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "urbex", version, about = "Urbex : moteur d'indexation et de recherche, clone Splunk en Rust")]
struct Cli {
    /// Repertoire de donnees (racine des index).
    #[arg(long, default_value = "./data")]
    data: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Demarre le serveur HTTP.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8089")]
        bind: String,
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
    },
    /// Force le roulement du bucket hot d'un index.
    Roll {
        #[arg(long, default_value = "main")]
        index: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    let cli = Cli::parse();
    let store = Arc::new(IndexStore::open(&cli.data, BucketConfig::default())?);

    match cli.command {
        Command::Serve { bind } => {
            let pipeline = Arc::new(IngestPipeline::start(
                store.clone() as Arc<dyn EventSink>,
                IngestConfig::default(),
            ));
            let jobs = jobs::JobManager::new();
            let state = api::AppState::new(store.clone(), pipeline, jobs);
            let bg = state.clone();
            tokio::spawn(async move { api::maintenance(bg).await });
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!("urbex a l'ecoute sur {bind}");
            axum::serve(listener, api::router(state)).await?;
        }
        Command::Ingest { file, index, sourcetype, host } => {
            let pipeline = IngestPipeline::start(store.clone() as Arc<dyn EventSink>, IngestConfig::default());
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
                    .submit(urbex_core::ingest::RawLine { text: line.to_string(), meta: meta.clone() })
                    .await?;
            }
            pipeline.drain().await;
            store.commit()?;
            let buckets = store.bucket_summary(&index);
            println!("index {index} : {} bucket(s)", buckets.len());
        }
        Command::Query { query, max } => {
            let pipeline = urbex_core::spl::parse(&query)?;
            let events = urbex_core::spl::execute(store.as_ref(), &pipeline, max)?;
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
        Command::Roll { index } => {
            store.roll(&index)?;
            store.commit()?;
            println!("bucket hot de l'index {index} roule");
        }
    }
    Ok(())
}

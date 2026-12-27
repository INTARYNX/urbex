//! urbex-forwarder : forwarder leger.
//!
//! Le forwarder ne fait ni indexation ni recherche : il collecte les
//! evenements, les conserve sur disque le temps de l'envoi, puis les transmet
//! a un indexeur par lots. C'est l'equivalent du forwarder de Splunk : peu de
//! ressources, aucune dependance a l'index.

mod config;
mod inputs;
mod sender;
mod spool;

use anyhow::Result;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use clap::Parser;
use config::ForwarderConfig;
use inputs::FileWatcher;
use sender::{HttpClient, Sender};
use serde_json::{json, Value};
use spool::Spool;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(
    name = "urbex-forwarder",
    version,
    about = "Urbex forwarder : collecte et transmet les evenements a un indexeur"
)]
struct Cli {
    /// Repertoire de configuration ($SPLUNK_HOME/etc).
    #[arg(long, default_value = "./etc")]
    etc: PathBuf,
    /// Indexeur destinataire (option repetable, surcharge forwarder.conf).
    #[arg(long)]
    indexer: Vec<String>,
    /// Cle de session utilisee pour l'authentification.
    #[arg(long)]
    token: Option<String>,
    /// Repertoire du spool (file d'attente sur disque).
    #[arg(long)]
    spool: Option<PathBuf>,
    /// Point d'ecoute de la collecte HTTP.
    #[arg(long)]
    listen: Option<String>,
    /// Fichier ou repertoire a surveiller (option repetable).
    #[arg(long)]
    monitor: Vec<PathBuf>,
    /// Nombre d'evenements par lot envoye.
    #[arg(long)]
    batch_size: Option<usize>,
    /// Fenetre de remplissage d'un lot, en millisecondes.
    #[arg(long)]
    flush_ms: Option<u64>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();

    let mut cfg = ForwarderConfig::load(&cli.etc)?;
    if !cli.indexer.is_empty() {
        let mut cibles = Vec::new();
        for url in &cli.indexer {
            cibles.push(sender::Target::parse(url, "/services/collector/batch")?);
        }
        cfg.targets = cibles;
    }
    if let Some(token) = &cli.token {
        cfg.token = Some(token.clone());
    }
    if let Some(dir) = &cli.spool {
        cfg.spool_dir = dir.clone();
    }
    if let Some(listen) = &cli.listen {
        cfg.listen = Some(listen.clone());
    }
    if let Some(n) = cli.batch_size {
        cfg.batch_size = n;
    }
    if let Some(ms) = cli.flush_ms {
        cfg.flush_ms = ms;
    }
    for path in &cli.monitor {
        cfg.monitors.push(config::MonitorSpec {
            path: path.clone(),
            index: "main".to_string(),
            sourcetype: "unknown".to_string(),
        });
    }
    for target in &mut cfg.targets {
        target.token = cfg.token.clone();
    }

    let spool = Arc::new(Spool::new(&cfg.spool_dir)?);
    let (tx, rx) = mpsc::channel::<Value>(cfg.queue_capacity);

    let clients: Vec<HttpClient> = cfg.targets.iter().cloned().map(HttpClient::new).collect();
    let sender = Sender::with_clients(clients, cfg.batch_size, cfg.max_retries);
    let flush_ms = cfg.flush_ms;
    let sender_task = tokio::spawn(sender_task(rx, sender, spool.clone(), flush_ms));

    if let Some(listen) = cfg.listen.clone() {
        let tx = tx.clone();
        let addr = listen.clone();
        tokio::spawn(async move {
            if let Err(e) = http_intake(addr, tx).await {
                tracing::error!("collecte HTTP arretee : {e}");
            }
        });
        tracing::info!("collecte HTTP sur {listen}");
    }

    if !cfg.monitors.is_empty() {
        let specs = cfg.monitors.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut watcher = FileWatcher::default();
            loop {
                if let Err(e) = watcher.poll(&specs, &tx).await {
                    tracing::warn!("surveillance des fichiers : {e}");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        tracing::info!("{} fichier(s) surveille(s)", cfg.monitors.len());
    }

    tracing::info!(
        "urbex-forwarder vers {} indexeur(s) (spool {})",
        cfg.targets.len(),
        cfg.spool_dir.display()
    );
    tokio::signal::ctrl_c().await?;
    tracing::info!("arret du forwarder");
    sender_task.abort();
    Ok(())
}

/// Tache d'envoi : regroupe les evenements par lots, les ecrit dans le spool
/// (pour ne rien perdre) puis les transmet a l'indexeur.
async fn sender_task(
    mut rx: mpsc::Receiver<Value>,
    mut sender: Sender,
    spool: Arc<Spool>,
    flush_ms: u64,
) {
    // Le spool est la source de verite : ce qui y figure n'a pas encore ete
    // livre a l'indexeur. Au demarrage, on le recharge en priorite.
    let mut queue: VecDeque<Value> = spool.pending().unwrap_or_default().into();
    if !queue.is_empty() {
        tracing::info!("rejeu de {} evenement(s) depuis le spool", queue.len());
    }

    loop {
        if queue.is_empty() {
            match rx.recv().await {
                Some(event) => {
                    // L'evenement est ecrit sur disque avant d'etre envoye : un
                    // echec d'envoi ne doit jamais le perdre.
                    if let Err(e) = spool.append(&event) {
                        tracing::error!("ecriture dans le spool impossible : {e}");
                    }
                    queue.push_back(event);
                }
                None => break,
            }
            // Fenetre de remplissage : on laisse les evenements s'accumuler
            // pendant un court instant avant de partir.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(flush_ms);
            while queue.len() < sender.batch_size() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Some(event)) => {
                        if let Err(e) = spool.append(&event) {
                            tracing::error!("ecriture dans le spool impossible : {e}");
                        }
                        queue.push_back(event);
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        }

        let batch: Vec<Value> = queue.iter().take(sender.batch_size()).cloned().collect();
        match sender.send(&batch).await {
            Ok(()) => {
                // L'indexeur a recu les evenements : on les retire du spool.
                let n = batch.len();
                if let Err(e) = spool.acknowledge(n) {
                    tracing::error!("mise a jour du spool impossible : {e}");
                }
                queue.drain(..n);
            }
            Err(e) => {
                tracing::error!("envoi impossible, les evenements restent dans le spool : {e}");
                // On retente le meme lot plus tard.
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

/// Point d'entree HTTP du forwarder (dialecte HEC).
async fn http_intake(addr: String, tx: mpsc::Sender<Value>) -> Result<()> {
    let app = Router::new()
        .route("/services/collector/event", post(hec_event))
        .route("/services/collector/raw", post(hec_raw))
        .with_state(tx);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn hec_event(
    State(tx): State<mpsc::Sender<Value>>,
    Json(body): Json<inputs::HecEvent>,
) -> Response {
    let payload = body.to_payload();
    match tx.send(payload).await {
        Ok(()) => (
            StatusCode::CREATED,
            Json(json!({ "text": "Success", "code": 0 })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "text": "file d'attente indisponible", "code": 1 })),
        )
            .into_response(),
    }
}

async fn hec_raw(State(tx): State<mpsc::Sender<Value>>, body: String) -> Response {
    for line in body.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if tx.send(json!({ "event": line })).await.is_err() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "text": "file d'attente indisponible", "code": 1 })),
            )
                .into_response();
        }
    }
    (
        StatusCode::CREATED,
        Json(json!({ "text": "Success", "code": 0 })),
    )
        .into_response()
}

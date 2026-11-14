use ai_firewall::api::{create_router, AppState};
use ai_firewall::config::Config;
use ai_firewall::db::Database;
use ai_firewall::engine::blacklist::BlacklistEngine;
use ai_firewall::engine::pipeline::InspectionPipeline;
use ai_firewall::engine::vector_store::VectorStore;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ai_firewall=info,tower_http=info".into()),
        )
        .init();

    let config = Config::from_env();
    tracing::info!("Loaded firewall configuration: host={}, port={}, SLA timeout={}ms", config.host, config.port, config.inspect_timeout_ms);

    // 1. Initialize SQLite Database (WAL mode)
    let db = Database::new(&config.database_path)
        .map_err(|e| format!("Database initialization failed at '{}': {}", config.database_path, e))?;
    tracing::info!("Database initialized successfully at '{}'", config.database_path);

    // 2. Initialize Vector Store & FastEmbed ONNX Model (Pre-warmed at boot)
    let cache_dir = if !config.fastembed_cache_dir.is_empty() {
        Some(PathBuf::from(&config.fastembed_cache_dir))
    } else {
        None
    };

    let vector_store = Arc::new(
        VectorStore::new(cache_dir)
            .map_err(|e| format!("VectorStore initialization failed: {}", e))?,
    );
    tracing::info!("VectorStore initialized with AllMiniLML6V2 ONNX model pre-warmed");

    // 3. Load Seed Attack Corpus from JSONL
    if Path::new(&config.corpus_path).is_file() {
        match vector_store.load_corpus_from_jsonl(&config.corpus_path) {
            Ok(count) => {
                tracing::info!("Loaded {} attack prototypes from '{}'", count, config.corpus_path);
            }
            Err(e) => {
                tracing::warn!("Failed loading attack corpus from '{}': {}", config.corpus_path, e);
            }
        }
    } else {
        tracing::warn!("Seed attack corpus not found at '{}'", config.corpus_path);
    }

    // 4. Load Dynamic Anchors and Vectors from SQLite DB
    match vector_store.load_dynamic_from_db(&db) {
        Ok(count) => {
            tracing::info!("Loaded {} dynamic vector anchors from database", count);
        }
        Err(e) => {
            tracing::warn!("Failed loading dynamic vectors from database: {}", e);
        }
    }

    // 5. Initialize Linear-Time RegexSet Blacklist Engine (88 rules)
    let blacklist = Arc::new(
        BlacklistEngine::new()
            .map_err(|e| format!("Blacklist engine initialization failed: {}", e))?,
    );
    tracing::info!("BlacklistEngine compiled with {} rules in RegexSet", blacklist.rules().len());

    // 6. Real-time SSE Broadcast Channel
    let (sse_tx, _) = tokio::sync::broadcast::channel(1000);

    // 7. Initialize Real-Time Inspection Pipeline
    let pipeline = Arc::new(InspectionPipeline::new(
        db.clone(),
        blacklist.clone(),
        vector_store.clone(),
        sse_tx.clone(),
        config.inspect_timeout_ms,
    ));

    // 8. Assemble Application State and Axum Router
    let state = AppState {
        db,
        vector_store,
        blacklist,
        pipeline,
        sse_tx,
        config: config.clone(),
    };

    let router = create_router(state);

    // 9. Bind TCP listener and serve
    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("AI Firewall listening on http://{}", addr);

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("AI Firewall shutdown cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install CTRL+C signal handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received, gracefully draining connections...");
}

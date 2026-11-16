use prompt_firewall::api::{create_router, AppState};
use prompt_firewall::config::Config;
use prompt_firewall::db::Database;
use prompt_firewall::engine::blacklist::BlacklistEngine;
use prompt_firewall::engine::classifier::{OnnxPromptClassifier, PromptClassifier};
use prompt_firewall::engine::pipeline::InspectionPipeline;
use prompt_firewall::engine::session::SessionTracker;
use prompt_firewall::engine::vector_store::VectorStore;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "prompt_firewall=info,tower_http=info".into()),
        )
        .init();

    let env_config = Config::from_env();
    tracing::info!(
        "Loaded boot environment configuration: host={}, port={}, SLA timeout={}ms",
        env_config.host,
        env_config.port,
        env_config.inspect_timeout_ms
    );

    // 1. Initialize SQLite Database (WAL mode)
    let db = Database::new(&env_config.database_path).map_err(|e| {
        format!(
            "Database initialization failed at '{}': {}",
            env_config.database_path, e
        )
    })?;
    tracing::info!(
        "Database initialized successfully at '{}'",
        env_config.database_path
    );

    let mut config = env_config.clone();
    match db.get_settings_map() {
        Ok(overrides) if !overrides.is_empty() => {
            config.apply_overrides(&overrides);
            tracing::info!(
                "Applied {} persisted runtime setting override(s) from database",
                overrides.len()
            );
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!("Failed reading runtime settings overrides from database: {}", e);
        }
    }

    // 2. Initialize Vector Store & FastEmbed ONNX Model (Pre-warmed at boot)
    let cache_dir = if !config.fastembed_cache_dir.is_empty() {
        Some(PathBuf::from(&config.fastembed_cache_dir))
    } else {
        None
    };

    let vector_store = Arc::new(
        VectorStore::new_with_pool(cache_dir, config.embedding_pool_size)
            .map_err(|e| format!("VectorStore initialization failed: {}", e))?,
    );
    tracing::info!(
        "VectorStore initialized with AllMiniLML6V2 ONNX pool_size={} pre-warmed",
        vector_store.pool_size()
    );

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

    // 7. Initialize Real-Time Inspection Pipeline (and optional Stage 3 sequence classifier + Session Tracker)
    let session_tracker = config
        .enable_session_tracking
        .then(|| Arc::new(SessionTracker::new(config.session_window_secs, 4096)));

    let mut pipeline = InspectionPipeline::new(
        db.clone(),
        blacklist.clone(),
        vector_store.clone(),
        sse_tx.clone(),
        config.inspect_timeout_ms,
    )
    .with_session_tracker(session_tracker);

    if config.enable_classifier {
        let clf_cache = (!config.classifier_cache_dir.is_empty())
            .then(|| PathBuf::from(&config.classifier_cache_dir));
        let clf_local = config.classifier_model_path.as_deref().map(Path::new);
        match OnnxPromptClassifier::from_hf_or_dir(
            &config.classifier_model_id,
            clf_local,
            clf_cache.as_deref(),
        ) {
            Ok(clf) => {
                let clf_arc: Arc<dyn PromptClassifier> = Arc::new(clf);
                tracing::info!(
                    "Stage 3 ONNX PromptClassifier '{}' initialized and pre-warmed (threshold={:.2}, uncertainty_min={:.2})",
                    config.classifier_model_id,
                    config.classifier_threshold,
                    config.classifier_uncertainty_min
                );
                pipeline = pipeline.with_classifier(
                    clf_arc,
                    config.classifier_threshold,
                    config.classifier_uncertainty_min,
                );
            }
            Err(e) => {
                tracing::warn!(
                    "Stage 3 ONNX PromptClassifier '{}' disabled due to initialization error: {}",
                    config.classifier_model_id,
                    e
                );
            }
        }
    }

    let pipeline = Arc::new(pipeline);
    pipeline.update_runtime_config(&config);

    // 8. Assemble Application State and Axum Router
    let state = AppState::new(db, vector_store, blacklist, pipeline, sse_tx, env_config)
        .with_effective_config(config.clone());

    let router = create_router(state);

    // 9. Bind TCP listener and serve
    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Prompt Firewall listening on http://{}", addr);

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("Prompt Firewall shutdown cleanly");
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

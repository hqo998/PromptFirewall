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

fn run_healthcheck() -> std::process::ExitCode {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return std::process::ExitCode::FAILURE;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    if stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return std::process::ExitCode::FAILURE;
    }
    let mut buf = [0u8; 64];
    let Ok(n) = stream.read(&mut buf) else {
        return std::process::ExitCode::FAILURE;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

fn main() -> std::process::ExitCode {
    if std::env::args().any(|a| a == "--healthcheck") {
        return run_healthcheck();
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime");
    match rt.block_on(async_main()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Fatal error: {}", e);
            std::process::ExitCode::FAILURE
        }
    }
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    let env_config = Config::from_env();
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "prompt_firewall=info,tower_http=info".into());
    if env_config.log_format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .json()
            .with_current_span(true)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .init();
    }

    if let Some(ref enc_key) = env_config.settings_encryption_key {
        prompt_firewall::crypto::SecretBox::from_env_str(enc_key)
            .map_err(|e| format!("Invalid SETTINGS_ENCRYPTION_KEY: {}", e))?;
    }
    tracing::info!(
        "Loaded boot environment configuration: host={}, port={}, SLA timeout={}ms",
        env_config.host,
        env_config.port,
        env_config.inspect_timeout_ms
    );

    // 1. Initialize SQLite Database (WAL mode + read-only connection pool)
    let db = Database::new_with_read_pool(&env_config.database_path, env_config.db_read_pool_size)
        .map_err(|e| {
            format!(
                "Database initialization failed at '{}': {}",
                env_config.database_path, e
            )
        })?;
    tracing::info!(
        "Database initialized successfully at '{}' (read_pool_size={})",
        env_config.database_path,
        env_config.db_read_pool_size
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

    // 3. Load Seed Attack Corpus from JSONL (using persistent SQLite embedding cache)
    if Path::new(&config.corpus_path).is_file() {
        match vector_store.load_corpus_from_jsonl_cached(&config.corpus_path, Some(&db)) {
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

    // 5. Initialize Linear-Time RegexSet Blacklist Engine (124 rules)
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

    // 7b. Seed built-in topic packs from JSONL (cached in seed_embedding_cache) and load custom topics
    let topic_seed_path = Path::new(&config.topic_packs_path);
    if topic_seed_path.is_file() {
        match pipeline
            .topic_index()
            .seed_from_jsonl_cached(topic_seed_path, &db, &vector_store)
        {
            Ok(count) => {
                tracing::info!(
                    "TopicIndex initialized with {} topic packs from '{}'",
                    count,
                    config.topic_packs_path
                );
            }
            Err(e) => {
                tracing::warn!(
                    "Failed seeding topic packs from '{}': {}; loading existing DB topics",
                    config.topic_packs_path,
                    e
                );
                if let Err(load_err) = pipeline.topic_index().load_from_db(&db, &vector_store) {
                    tracing::warn!("Failed loading topics from database: {}", load_err);
                }
            }
        }
    } else {
        match pipeline.topic_index().load_from_db(&db, &vector_store) {
            Ok(count) => {
                tracing::info!("TopicIndex loaded {} topics from database", count);
            }
            Err(e) => {
                tracing::warn!("Failed loading topics from database: {}", e);
            }
        }
    }

    let is_loopback_host = matches!(
        config.host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    );
    if !is_loopback_host
        && config.firewall_api_key.is_none()
        && config.firewall_admin_key.is_none()
    {
        if config.require_auth_on_non_loopback {
            return Err(format!(
                "Refusing to bind non-loopback host '{}' without FIREWALL_API_KEY or FIREWALL_ADMIN_KEY (REQUIRE_AUTH_ON_NON_LOOPBACK=true)",
                config.host
            )
            .into());
        }
        tracing::warn!(
            "SECURITY WARNING: Binding non-loopback address '{}' with no FIREWALL_API_KEY or FIREWALL_ADMIN_KEY configured! All inspection and admin endpoints are unauthenticated.",
            config.host
        );
    }
    if config.firewall_api_key.is_some() && config.firewall_admin_key.is_none() {
        tracing::warn!(
            "FIREWALL_API_KEY is configured without FIREWALL_ADMIN_KEY; /api/* admin endpoints and dashboard login will deny access (403) until FIREWALL_ADMIN_KEY is set."
        );
    }

    // 8. Assemble Application State and Axum Router
    let state = AppState::new(
        db.clone(),
        vector_store,
        blacklist,
        pipeline,
        sse_tx,
        env_config,
    )
    .with_effective_config(config.clone());

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let reaper_handle = if config.event_retention_days > 0 || config.event_max_rows > 0 {
        let reaper_db = db;
        let retention_days = config.event_retention_days;
        let max_rows = config.event_max_rows;
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(900));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let prune_db = reaper_db.clone();
                        match tokio::task::spawn_blocking(move || {
                            prune_db.prune_events(retention_days as u32, max_rows, 500)
                        })
                        .await
                        {
                            Ok(Ok(deleted)) if deleted > 0 => {
                                tracing::info!(
                                    deleted_rows = deleted,
                                    retention_days,
                                    max_rows,
                                    "Retention reaper pruned old security events"
                                );
                            }
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                tracing::warn!("Retention reaper failed to prune events: {}", e);
                            }
                            Err(e) => {
                                tracing::warn!("Retention reaper blocking task panicked: {}", e);
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            tracing::debug!("Retention reaper stopped cleanly");
        }))
    } else {
        None
    };

    let router = create_router(state);

    // 9. Bind TCP listener and serve
    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Prompt Firewall listening on http://{}", addr);

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(shutdown_tx))
    .await?;

    if let Some(handle) = reaper_handle {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
    }

    tracing::info!("Prompt Firewall shutdown cleanly");
    Ok(())
}

async fn shutdown_signal(shutdown_tx: tokio::sync::watch::Sender<bool>) {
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

    let _ = shutdown_tx.send(true);
    tracing::info!("Shutdown signal received, gracefully draining connections...");
}

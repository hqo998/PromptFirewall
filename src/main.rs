use prompt_firewall::api::{AppState, create_router};
use prompt_firewall::config::Config;
use prompt_firewall::engine::blacklist::BlacklistEngine;
use prompt_firewall::engine::classifier::{OnnxPromptClassifier, PromptClassifier};
use prompt_firewall::engine::pipeline::InspectionPipeline;
use prompt_firewall::engine::vector_store::VectorStore;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env();
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "prompt_firewall=info,tower_http=info".into());

    if config.log_format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .json()
            .with_current_span(true)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    tracing::info!(
        "Starting Prompt Firewall microservice on {}:{} (timeout={}ms, auth={})",
        config.host,
        config.port,
        config.inspect_timeout_ms,
        config.api_key.is_some()
    );

    let cache_dir = (!config.fastembed_cache_dir.is_empty())
        .then(|| PathBuf::from(&config.fastembed_cache_dir));

    let vector_store = Arc::new(
        VectorStore::new_with_pool(cache_dir, config.embedding_pool_size)
            .map_err(|e| format!("VectorStore initialization failed: {}", e))?,
    );
    tracing::info!(
        "VectorStore initialized (AllMiniLML6V2, pool_size={})",
        vector_store.pool_size()
    );

    if Path::new(&config.corpus_path).is_file() {
        match vector_store.load_corpus_from_jsonl(&config.corpus_path) {
            Ok(count) => tracing::info!(
                "Loaded {} attack/benign prototypes from '{}'",
                count,
                config.corpus_path
            ),
            Err(e) => tracing::warn!(
                "Failed loading corpus from '{}': {}",
                config.corpus_path,
                e
            ),
        }
    } else {
        tracing::warn!("Seed corpus not found at '{}'", config.corpus_path);
    }

    let blacklist = Arc::new(
        BlacklistEngine::new()
            .map_err(|e| format!("BlacklistEngine initialization failed: {}", e))?,
    );
    tracing::info!(
        "BlacklistEngine compiled with {} rules",
        blacklist.rules().len()
    );

    let mut pipeline =
        InspectionPipeline::new(blacklist, Arc::clone(&vector_store), config.inspect_timeout_ms);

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
                    "Stage 3 ONNX PromptClassifier '{}' loaded (threshold={:.2}, uncertainty_min={:.2})",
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
                    "Stage 3 ONNX PromptClassifier '{}' disabled due to error: {}",
                    config.classifier_model_id,
                    e
                );
            }
        }
    }

    let state = AppState {
        pipeline: Arc::new(pipeline),
        vector_store,
        config: Arc::new(config.clone()),
    };

    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Listening on http://{}", addr);

    axum::serve(listener, create_router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("Shutting down Prompt Firewall...");
        })
        .await?;

    Ok(())
}

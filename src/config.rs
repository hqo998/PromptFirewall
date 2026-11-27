use serde::{Deserialize, Serialize};
use std::env;

fn parse_bool_env(name: &str, default: bool) -> bool {
    env::var(name)
        .ok()
        .map(|v| match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        })
        .unwrap_or(default)
}

fn parse_opt_non_empty(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub api_key: Option<String>,
    pub corpus_path: String,
    pub inspect_timeout_ms: u64,
    pub max_request_body_bytes: usize,
    pub log_format: String,
    pub fastembed_cache_dir: String,
    pub embedding_pool_size: usize,
    pub enable_classifier: bool,
    pub classifier_model_id: String,
    pub classifier_model_path: Option<String>,
    pub classifier_cache_dir: String,
    pub classifier_threshold: f32,
    pub classifier_uncertainty_min: f32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 3000,
            api_key: None,
            corpus_path: "data/attack_corpus.jsonl".to_string(),
            inspect_timeout_ms: 500,
            max_request_body_bytes: 1_048_576,
            log_format: "pretty".to_string(),
            fastembed_cache_dir: ".fastembed_cache".to_string(),
            embedding_pool_size: 2,
            enable_classifier: false,
            classifier_model_id: "protectai/deberta-v3-base-prompt-injection-v2".to_string(),
            classifier_model_path: None,
            classifier_cache_dir: ".classifier_cache".to_string(),
            classifier_threshold: 0.70,
            classifier_uncertainty_min: 0.25,
        }
    }
}

impl Config {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();

        if let Some(host) = parse_opt_non_empty("HOST") {
            cfg.host = host;
        }
        if let Some(port) = env::var("PORT").ok().and_then(|v| v.parse::<u16>().ok()) {
            cfg.port = port;
        }
        cfg.api_key = parse_opt_non_empty("API_KEY")
            .or_else(|| parse_opt_non_empty("FIREWALL_API_KEY"));

        if let Some(corpus_path) = parse_opt_non_empty("CORPUS_PATH") {
            cfg.corpus_path = corpus_path;
        }
        if let Some(timeout) = env::var("INSPECT_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            cfg.inspect_timeout_ms = timeout.max(1);
        }
        if let Some(max_bytes) = env::var("MAX_REQUEST_BODY_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            cfg.max_request_body_bytes = max_bytes.max(1024);
        }
        if let Some(log_format) = parse_opt_non_empty("LOG_FORMAT") {
            cfg.log_format = log_format;
        }
        if let Ok(cache_dir) = env::var("FASTEMBED_CACHE_DIR") {
            cfg.fastembed_cache_dir = cache_dir.trim().to_string();
        }
        if let Some(pool_size) = env::var("EMBEDDING_POOL_SIZE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            cfg.embedding_pool_size = pool_size.max(1);
        }
        cfg.enable_classifier = parse_bool_env("ENABLE_CLASSIFIER", cfg.enable_classifier);
        if let Some(model_id) = parse_opt_non_empty("CLASSIFIER_MODEL_ID") {
            cfg.classifier_model_id = model_id;
        }
        cfg.classifier_model_path = parse_opt_non_empty("CLASSIFIER_MODEL_PATH");
        if let Ok(cache_dir) = env::var("CLASSIFIER_CACHE_DIR") {
            cfg.classifier_cache_dir = cache_dir.trim().to_string();
        }
        if let Some(threshold) = env::var("CLASSIFIER_THRESHOLD")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|v| v.is_finite())
        {
            cfg.classifier_threshold = threshold.clamp(0.05, 0.99);
        }
        if let Some(unc_min) = env::var("CLASSIFIER_UNCERTAINTY_MIN")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|v| v.is_finite())
        {
            cfg.classifier_uncertainty_min = unc_min.clamp(0.0, 0.95);
        }

        cfg
    }
}

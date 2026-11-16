use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub database_path: String,
    pub corpus_path: String,
    pub frontend_dist_dir: String,
    pub inspect_timeout_ms: u64,
    pub firewall_api_key: Option<String>,
    pub fastembed_cache_dir: String,
    pub enable_classifier: bool,
    pub classifier_model_id: String,
    pub classifier_model_path: Option<String>,
    pub classifier_cache_dir: String,
    pub classifier_threshold: f32,
    pub classifier_uncertainty_min: f32,
    pub embedding_pool_size: usize,
    pub enable_session_tracking: bool,
    pub session_window_secs: u64,
    pub upstream_llm_url: Option<String>,
    pub upstream_llm_api_key: Option<String>,
    pub upstream_timeout_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 3000,
            database_path: "prompt_firewall.db".to_string(),
            corpus_path: "data/attack_corpus.jsonl".to_string(),
            frontend_dist_dir: "frontend/dist".to_string(),
            inspect_timeout_ms: 500,
            firewall_api_key: None,
            fastembed_cache_dir: ".fastembed_cache".to_string(),
            enable_classifier: false,
            classifier_model_id: "protectai/deberta-v3-base-prompt-injection-v2".to_string(),
            classifier_model_path: None,
            classifier_cache_dir: ".classifier_cache".to_string(),
            classifier_threshold: 0.70,
            classifier_uncertainty_min: 0.30,
            embedding_pool_size: 2,
            enable_session_tracking: true,
            session_window_secs: 300,
            upstream_llm_url: None,
            upstream_llm_api_key: None,
            upstream_timeout_ms: 30000,
        }
    }
}

impl Config {
    pub fn from_env() -> Self {
        let default = Self::default();

        let host = env::var("HOST").unwrap_or(default.host);
        let port = env::var("PORT")
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default.port);
        let database_path = env::var("DATABASE_PATH").unwrap_or(default.database_path);
        let corpus_path = env::var("CORPUS_PATH").unwrap_or(default.corpus_path);
        let frontend_dist_dir = env::var("FRONTEND_DIST_DIR").unwrap_or(default.frontend_dist_dir);
        let inspect_timeout_ms = env::var("INSPECT_TIMEOUT_MS")
            .ok()
            .and_then(|t| t.parse::<u64>().ok())
            .unwrap_or(default.inspect_timeout_ms);
        let firewall_api_key = env::var("FIREWALL_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty());
        let fastembed_cache_dir =
            env::var("FASTEMBED_CACHE_DIR").unwrap_or(default.fastembed_cache_dir);
        let enable_classifier = env::var("ENABLE_CLASSIFIER")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(default.enable_classifier);
        let classifier_model_id =
            env::var("CLASSIFIER_MODEL_ID").unwrap_or(default.classifier_model_id);
        let classifier_model_path = env::var("CLASSIFIER_MODEL_PATH")
            .ok()
            .filter(|p| !p.trim().is_empty());
        let classifier_cache_dir =
            env::var("CLASSIFIER_CACHE_DIR").unwrap_or(default.classifier_cache_dir);
        let classifier_threshold = env::var("CLASSIFIER_THRESHOLD")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .map(|v| v.clamp(0.0, 1.0))
            .unwrap_or(default.classifier_threshold);
        let classifier_uncertainty_min = env::var("CLASSIFIER_UNCERTAINTY_MIN")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .map(|v| v.clamp(0.0, 1.0))
            .unwrap_or(default.classifier_uncertainty_min);
        let embedding_pool_size = env::var("EMBEDDING_POOL_SIZE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|v| v.clamp(1, 8))
            .unwrap_or(default.embedding_pool_size);
        let enable_session_tracking = env::var("ENABLE_SESSION_TRACKING")
            .ok()
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(default.enable_session_tracking);
        let session_window_secs = env::var("SESSION_WINDOW_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(default.session_window_secs);
        let upstream_llm_url = env::var("UPSTREAM_LLM_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let upstream_llm_api_key = env::var("UPSTREAM_LLM_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty());
        let upstream_timeout_ms = env::var("UPSTREAM_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(default.upstream_timeout_ms);

        Self {
            host,
            port,
            database_path,
            corpus_path,
            frontend_dist_dir,
            inspect_timeout_ms,
            firewall_api_key,
            fastembed_cache_dir,
            enable_classifier,
            classifier_model_id,
            classifier_model_path,
            classifier_cache_dir,
            classifier_threshold,
            classifier_uncertainty_min,
            embedding_pool_size,
            enable_session_tracking,
            session_window_secs,
            upstream_llm_url,
            upstream_llm_api_key,
            upstream_timeout_ms,
        }
    }

    /// Overlay persisted SQLite runtime settings overrides onto this `Config`.
    pub fn apply_overrides(&mut self, overrides: &std::collections::HashMap<String, String>) {
        if let Some(v) = overrides.get("inspect_timeout_ms")
            && let Ok(parsed) = v.parse::<u64>()
        {
            self.inspect_timeout_ms = parsed.clamp(10, 60_000);
        }
        if let Some(v) = overrides.get("enable_session_tracking") {
            self.enable_session_tracking =
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
        }
        if let Some(v) = overrides.get("enable_classifier") {
            self.enable_classifier =
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
        }
        if let Some(v) = overrides.get("session_window_secs")
            && let Ok(parsed) = v.parse::<u64>()
            && parsed > 0
        {
            self.session_window_secs = parsed.clamp(5, 86_400);
        }
        if let Some(v) = overrides.get("classifier_threshold")
            && let Ok(parsed) = v.parse::<f32>()
        {
            self.classifier_threshold = parsed.clamp(0.0, 1.0);
        }
        if let Some(v) = overrides.get("classifier_uncertainty_min")
            && let Ok(parsed) = v.parse::<f32>()
        {
            self.classifier_uncertainty_min = parsed.clamp(0.0, 1.0);
        }
        if let Some(v) = overrides.get("upstream_llm_url") {
            let trimmed = v.trim().trim_end_matches('/').to_string();
            self.upstream_llm_url = if trimmed.is_empty() { None } else { Some(trimmed) };
        }
        if let Some(v) = overrides.get("upstream_llm_api_key") {
            let trimmed = v.trim().to_string();
            self.upstream_llm_api_key = if trimmed.is_empty() { None } else { Some(trimmed) };
        }
        if let Some(v) = overrides.get("upstream_timeout_ms")
            && let Ok(parsed) = v.parse::<u64>()
            && parsed > 0
        {
            self.upstream_timeout_ms = parsed.clamp(500, 300_000);
        }
    }
}

pub fn mask_api_key(secret: &str) -> String {
    let chars: Vec<char> = secret.trim().chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}••••{}", head, tail)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeSettingsPatch {
    pub inspect_timeout_ms: Option<u64>,
    pub enable_session_tracking: Option<bool>,
    pub session_window_secs: Option<u64>,
    pub enable_classifier: Option<bool>,
    pub classifier_threshold: Option<f32>,
    pub classifier_uncertainty_min: Option<f32>,
    pub upstream_llm_url: Option<String>,
    pub upstream_llm_api_key: Option<String>,
    pub clear_upstream_api_key: Option<bool>,
    pub upstream_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadOnlySystemInfo {
    pub host: String,
    pub port: u16,
    pub database_path: String,
    pub corpus_path: String,
    pub classifier_model_id: String,
    pub embedding_pool_size: usize,
    pub firewall_auth_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSettingsView {
    pub inspect_timeout_ms: u64,
    pub enable_session_tracking: bool,
    pub session_window_secs: u64,
    pub classifier_enabled: bool,
    pub classifier_warmed: bool,
    pub classifier_threshold: f32,
    pub classifier_uncertainty_min: f32,
    pub upstream_llm_url: Option<String>,
    pub has_upstream_api_key: bool,
    pub upstream_llm_api_key_masked: Option<String>,
    pub upstream_timeout_ms: u64,
    pub has_overrides: bool,
    pub read_only: ReadOnlySystemInfo,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 3000);
        assert_eq!(config.database_path, "prompt_firewall.db");
        assert_eq!(config.corpus_path, "data/attack_corpus.jsonl");
        assert_eq!(config.frontend_dist_dir, "frontend/dist");
        assert_eq!(config.inspect_timeout_ms, 500);
        assert_eq!(config.firewall_api_key, None);
        assert_eq!(config.fastembed_cache_dir, ".fastembed_cache");
    }

    #[test]
    fn test_from_env_fallback() {
        let config = Config::from_env();
        assert_eq!(config.inspect_timeout_ms, 500);
    }
}

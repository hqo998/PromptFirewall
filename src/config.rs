use crate::crypto::SecretBox;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PromptStorageMode {
    Full,
    #[default]
    Redacted,
    HashOnly,
}

impl PromptStorageMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Redacted => "redacted",
            Self::HashOnly => "hash_only",
        }
    }

    pub fn from_mode_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Some(Self::Full),
            "redacted" => Some(Self::Redacted),
            "hash_only" | "hash" => Some(Self::HashOnly),
            _ => None,
        }
    }
}

fn parse_csv_env(name: &str) -> Vec<String> {
    env::var(name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub database_path: String,
    pub corpus_path: String,
    pub frontend_dist_dir: String,
    pub inspect_timeout_ms: u64,
    pub firewall_api_key: Option<String>,
    pub firewall_admin_key: Option<String>,
    pub allow_data_plane_profile_override: bool,
    pub require_auth_on_non_loopback: bool,
    pub session_secret: Option<String>,
    pub admin_session_ttl_secs: u64,
    pub cookie_secure: bool,
    pub settings_encryption_key: Option<String>,
    pub allow_plaintext_db_secrets: bool,
    pub upstream_allowed_hosts: Vec<String>,
    pub trusted_proxies: Vec<String>,
    pub cors_allowed_origins: Vec<String>,
    pub rate_limit_rps: u32,
    pub rate_limit_burst: u32,
    pub max_concurrent_requests: usize,
    pub max_request_body_bytes: usize,
    pub max_upstream_response_bytes: usize,
    pub event_retention_days: u64,
    pub event_max_rows: usize,
    pub prompt_storage_mode: PromptStorageMode,
    pub log_format: String,
    pub db_read_pool_size: usize,
    pub metrics_allow_unauthenticated: bool,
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
    pub topic_packs_path: String,
    pub topic_judge_url: Option<String>,
    pub topic_judge_api_key: Option<String>,
    pub topic_judge_model: String,
    pub topic_judge_timeout_ms: u64,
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
            firewall_admin_key: None,
            allow_data_plane_profile_override: false,
            require_auth_on_non_loopback: false,
            session_secret: None,
            admin_session_ttl_secs: 28_800,
            cookie_secure: false,
            settings_encryption_key: None,
            allow_plaintext_db_secrets: false,
            upstream_allowed_hosts: Vec::new(),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
            rate_limit_rps: 60,
            rate_limit_burst: 120,
            max_concurrent_requests: 256,
            max_request_body_bytes: 1_048_576,
            max_upstream_response_bytes: 10_485_760,
            event_retention_days: 30,
            event_max_rows: 100_000,
            prompt_storage_mode: PromptStorageMode::Redacted,
            log_format: "pretty".to_string(),
            db_read_pool_size: 4,
            metrics_allow_unauthenticated: false,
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
            topic_packs_path: "data/topic_packs.jsonl".to_string(),
            topic_judge_url: None,
            topic_judge_api_key: None,
            topic_judge_model: "gpt-4o-mini".to_string(),
            topic_judge_timeout_ms: 1500,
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
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let firewall_admin_key = env::var("FIREWALL_ADMIN_KEY")
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let allow_data_plane_profile_override = parse_bool_env(
            "ALLOW_DATA_PLANE_PROFILE_OVERRIDE",
            default.allow_data_plane_profile_override,
        );
        let require_auth_on_non_loopback =
            parse_bool_env("REQUIRE_AUTH_ON_NON_LOOPBACK", default.require_auth_on_non_loopback);
        let session_secret = env::var("SESSION_SECRET")
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let admin_session_ttl_secs = env::var("ADMIN_SESSION_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 60)
            .unwrap_or(default.admin_session_ttl_secs);
        let cookie_secure = parse_bool_env("COOKIE_SECURE", default.cookie_secure);
        let settings_encryption_key = env::var("SETTINGS_ENCRYPTION_KEY")
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let allow_plaintext_db_secrets =
            parse_bool_env("ALLOW_PLAINTEXT_DB_SECRETS", default.allow_plaintext_db_secrets);
        let upstream_allowed_hosts = parse_csv_env("UPSTREAM_ALLOWED_HOSTS");
        let trusted_proxies = parse_csv_env("TRUSTED_PROXIES");
        let cors_allowed_origins = parse_csv_env("CORS_ALLOWED_ORIGINS");
        let rate_limit_rps = env::var("RATE_LIMIT_RPS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(default.rate_limit_rps);
        let rate_limit_burst = env::var("RATE_LIMIT_BURST")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(default.rate_limit_burst);
        let max_concurrent_requests = env::var("MAX_CONCURRENT_REQUESTS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(default.max_concurrent_requests);
        let max_request_body_bytes = env::var("MAX_REQUEST_BODY_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v >= 1024)
            .unwrap_or(default.max_request_body_bytes);
        let max_upstream_response_bytes = env::var("MAX_UPSTREAM_RESPONSE_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v >= 4096)
            .unwrap_or(default.max_upstream_response_bytes);
        let event_retention_days = env::var("EVENT_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(default.event_retention_days);
        let event_max_rows = env::var("EVENT_MAX_ROWS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(default.event_max_rows);
        let prompt_storage_mode = env::var("PROMPT_STORAGE_MODE")
            .ok()
            .and_then(|v| PromptStorageMode::from_mode_str(&v))
            .unwrap_or(default.prompt_storage_mode);
        let log_format = env::var("LOG_FORMAT")
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| v == "json" || v == "pretty")
            .unwrap_or(default.log_format);
        let db_read_pool_size = env::var("DB_READ_POOL_SIZE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|v| v.clamp(1, 16))
            .unwrap_or(default.db_read_pool_size);
        let metrics_allow_unauthenticated = parse_bool_env(
            "METRICS_ALLOW_UNAUTHENTICATED",
            default.metrics_allow_unauthenticated,
        );
        let fastembed_cache_dir =
            env::var("FASTEMBED_CACHE_DIR").unwrap_or(default.fastembed_cache_dir);
        let enable_classifier = parse_bool_env("ENABLE_CLASSIFIER", default.enable_classifier);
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
        let enable_session_tracking =
            parse_bool_env("ENABLE_SESSION_TRACKING", default.enable_session_tracking);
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
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let upstream_timeout_ms = env::var("UPSTREAM_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(default.upstream_timeout_ms);
        let topic_packs_path = env::var("TOPIC_PACKS_PATH").unwrap_or(default.topic_packs_path);
        let topic_judge_url = env::var("TOPIC_JUDGE_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let topic_judge_api_key = env::var("TOPIC_JUDGE_API_KEY")
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let topic_judge_model = env::var("TOPIC_JUDGE_MODEL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(default.topic_judge_model);
        let topic_judge_timeout_ms = env::var("TOPIC_JUDGE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v.clamp(100, 30_000))
            .unwrap_or(default.topic_judge_timeout_ms);

        Self {
            host,
            port,
            database_path,
            corpus_path,
            frontend_dist_dir,
            inspect_timeout_ms,
            firewall_api_key,
            firewall_admin_key,
            allow_data_plane_profile_override,
            require_auth_on_non_loopback,
            session_secret,
            admin_session_ttl_secs,
            cookie_secure,
            settings_encryption_key,
            allow_plaintext_db_secrets,
            upstream_allowed_hosts,
            trusted_proxies,
            cors_allowed_origins,
            rate_limit_rps,
            rate_limit_burst,
            max_concurrent_requests,
            max_request_body_bytes,
            max_upstream_response_bytes,
            event_retention_days,
            event_max_rows,
            prompt_storage_mode,
            log_format,
            db_read_pool_size,
            metrics_allow_unauthenticated,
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
            topic_packs_path,
            topic_judge_url,
            topic_judge_api_key,
            topic_judge_model,
            topic_judge_timeout_ms,
        }
    }

    fn decrypt_setting_secret(&self, raw: &str, key_name: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.starts_with("enc:v1:") {
            match self
                .settings_encryption_key
                .as_deref()
                .ok_or_else(|| "SETTINGS_ENCRYPTION_KEY is not configured".to_string())
                .and_then(SecretBox::from_env_str)
                .and_then(|sb| sb.decrypt(trimmed))
            {
                Ok(plain) => Some(plain),
                Err(e) => {
                    tracing::error!("Failed decrypting persisted {}: {}", key_name, e);
                    None
                }
            }
        } else if !self.allow_plaintext_db_secrets && self.settings_encryption_key.is_some() {
            tracing::error!(
                "Refusing plaintext persisted {} while ALLOW_PLAINTEXT_DB_SECRETS=false and SETTINGS_ENCRYPTION_KEY is set",
                key_name
            );
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    /// Overlay persisted SQLite runtime settings overrides onto this `Config`.
    pub fn apply_overrides(&mut self, overrides: &std::collections::HashMap<String, String>) {
        let env_upstream_url = self.upstream_llm_url.clone();
        let env_judge_url = self.topic_judge_url.clone();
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
            self.upstream_llm_api_key = self.decrypt_setting_secret(v, "upstream_llm_api_key");
        } else if overrides.contains_key("upstream_llm_url") {
            let env_origin = env_upstream_url.as_deref().and_then(url_origin_key);
            let new_origin = self.upstream_llm_url.as_deref().and_then(url_origin_key);
            if new_origin.is_none() || new_origin != env_origin {
                self.upstream_llm_api_key = None;
            }
        }
        if let Some(v) = overrides.get("upstream_timeout_ms")
            && let Ok(parsed) = v.parse::<u64>()
            && parsed > 0
        {
            self.upstream_timeout_ms = parsed.clamp(500, 300_000);
        }
        if let Some(v) = overrides.get("topic_judge_url") {
            let trimmed = v.trim().trim_end_matches('/').to_string();
            self.topic_judge_url = if trimmed.is_empty() { None } else { Some(trimmed) };
        }
        if let Some(v) = overrides.get("topic_judge_api_key") {
            self.topic_judge_api_key = self.decrypt_setting_secret(v, "topic_judge_api_key");
        } else if overrides.contains_key("topic_judge_url") {
            let env_origin = env_judge_url.as_deref().and_then(url_origin_key);
            let new_origin = self.topic_judge_url.as_deref().and_then(url_origin_key);
            if new_origin.is_none() || new_origin != env_origin {
                self.topic_judge_api_key = None;
            }
        }
        if let Some(v) = overrides.get("topic_judge_model") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                self.topic_judge_model = trimmed.to_string();
            }
        }
        if let Some(v) = overrides.get("topic_judge_timeout_ms")
            && let Ok(parsed) = v.parse::<u64>()
            && parsed > 0
        {
            self.topic_judge_timeout_ms = parsed.clamp(100, 30_000);
        }
    }
}

pub fn url_origin_key(raw: &str) -> Option<(String, String, Option<u16>)> {
    let u = reqwest::Url::parse(raw.trim()).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some((
        u.scheme().to_ascii_lowercase(),
        host,
        u.port_or_known_default(),
    ))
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
    pub topic_judge_url: Option<String>,
    pub topic_judge_api_key: Option<String>,
    pub clear_topic_judge_api_key: Option<bool>,
    pub topic_judge_model: Option<String>,
    pub topic_judge_timeout_ms: Option<u64>,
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
    pub admin_auth_configured: bool,
    pub secret_encryption_configured: bool,
    pub event_retention_days: u64,
    pub prompt_storage_mode: String,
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
    pub topic_judge_url: Option<String>,
    pub has_topic_judge_api_key: bool,
    pub topic_judge_api_key_masked: Option<String>,
    pub topic_judge_model: String,
    pub topic_judge_timeout_ms: u64,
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

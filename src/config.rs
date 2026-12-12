use crate::crypto::SecretBox;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fmt;
use std::sync::{Arc, RwLock};

fn clamp_finite_f32(val: f32, min: f32, max: f32, fallback: f32) -> f32 {
    if val.is_finite() {
        val.clamp(min, max)
    } else {
        fallback
    }
}

fn redacted_opt(opt: &Option<String>) -> &'static str {
    if opt.is_some() {
        "Some([REDACTED])"
    } else {
        "None"
    }
}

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

#[derive(Clone, Serialize, Deserialize)]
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
            .map(|v| clamp_finite_f32(v, 0.0, 1.0, default.classifier_threshold))
            .unwrap_or(default.classifier_threshold);
        let classifier_uncertainty_min = env::var("CLASSIFIER_UNCERTAINTY_MIN")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .map(|v| clamp_finite_f32(v, 0.0, 1.0, default.classifier_uncertainty_min))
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

    fn decrypt_setting_secret_with_box(
        &self,
        raw: &str,
        key_name: &str,
        secret_box: Option<&SecretBox>,
    ) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.starts_with("enc:v1:") {
            match secret_box
                .ok_or_else(|| "SETTINGS_ENCRYPTION_KEY is not configured".to_string())
                .and_then(|sb| sb.decrypt(trimmed))
            {
                Ok(plain) => Some(plain),
                Err(e) => {
                    tracing::error!("Failed decrypting persisted {}: {}", key_name, e);
                    None
                }
            }
        } else if !self.allow_plaintext_db_secrets {
            tracing::error!(
                "Refusing plaintext persisted {} while ALLOW_PLAINTEXT_DB_SECRETS=false",
                key_name
            );
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    /// Overlay persisted SQLite runtime settings overrides onto this `Config`.
    pub fn apply_overrides(&mut self, overrides: &HashMap<String, String>) {
        let parsed_box = self
            .settings_encryption_key
            .as_deref()
            .and_then(|raw| match SecretBox::from_env_str(raw) {
                Ok(sb) => Some(sb),
                Err(e) => {
                    tracing::error!("Invalid SETTINGS_ENCRYPTION_KEY during override load: {}", e);
                    None
                }
            });
        self.apply_overrides_with_box(overrides, parsed_box.as_ref());
    }

    pub(crate) fn apply_overrides_with_box(
        &mut self,
        overrides: &HashMap<String, String>,
        secret_box: Option<&SecretBox>,
    ) {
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
            && parsed.is_finite()
        {
            self.classifier_threshold = parsed.clamp(0.0, 1.0);
        }
        if let Some(v) = overrides.get("classifier_uncertainty_min")
            && let Ok(parsed) = v.parse::<f32>()
            && parsed.is_finite()
        {
            self.classifier_uncertainty_min = parsed.clamp(0.0, 1.0);
        }
        if let Some(v) = overrides.get("upstream_llm_url") {
            let trimmed = v.trim().trim_end_matches('/').to_string();
            self.upstream_llm_url = if trimmed.is_empty() { None } else { Some(trimmed) };
        }
        if let Some(v) = overrides.get("upstream_llm_api_key") {
            self.upstream_llm_api_key =
                self.decrypt_setting_secret_with_box(v, "upstream_llm_api_key", secret_box);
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
            self.topic_judge_api_key =
                self.decrypt_setting_secret_with_box(v, "topic_judge_api_key", secret_box);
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

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database_path", &self.database_path)
            .field("corpus_path", &self.corpus_path)
            .field("frontend_dist_dir", &self.frontend_dist_dir)
            .field("inspect_timeout_ms", &self.inspect_timeout_ms)
            .field("firewall_api_key", &redacted_opt(&self.firewall_api_key))
            .field("firewall_admin_key", &redacted_opt(&self.firewall_admin_key))
            .field(
                "allow_data_plane_profile_override",
                &self.allow_data_plane_profile_override,
            )
            .field("require_auth_on_non_loopback", &self.require_auth_on_non_loopback)
            .field("session_secret", &redacted_opt(&self.session_secret))
            .field("admin_session_ttl_secs", &self.admin_session_ttl_secs)
            .field("cookie_secure", &self.cookie_secure)
            .field(
                "settings_encryption_key",
                &redacted_opt(&self.settings_encryption_key),
            )
            .field("allow_plaintext_db_secrets", &self.allow_plaintext_db_secrets)
            .field("upstream_allowed_hosts", &self.upstream_allowed_hosts)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("rate_limit_rps", &self.rate_limit_rps)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field("max_concurrent_requests", &self.max_concurrent_requests)
            .field("max_request_body_bytes", &self.max_request_body_bytes)
            .field("max_upstream_response_bytes", &self.max_upstream_response_bytes)
            .field("event_retention_days", &self.event_retention_days)
            .field("event_max_rows", &self.event_max_rows)
            .field("prompt_storage_mode", &self.prompt_storage_mode)
            .field("log_format", &self.log_format)
            .field("db_read_pool_size", &self.db_read_pool_size)
            .field(
                "metrics_allow_unauthenticated",
                &self.metrics_allow_unauthenticated,
            )
            .field("fastembed_cache_dir", &self.fastembed_cache_dir)
            .field("enable_classifier", &self.enable_classifier)
            .field("classifier_model_id", &self.classifier_model_id)
            .field("classifier_model_path", &self.classifier_model_path)
            .field("classifier_cache_dir", &self.classifier_cache_dir)
            .field("classifier_threshold", &self.classifier_threshold)
            .field("classifier_uncertainty_min", &self.classifier_uncertainty_min)
            .field("embedding_pool_size", &self.embedding_pool_size)
            .field("enable_session_tracking", &self.enable_session_tracking)
            .field("session_window_secs", &self.session_window_secs)
            .field("upstream_llm_url", &self.upstream_llm_url)
            .field("upstream_llm_api_key", &redacted_opt(&self.upstream_llm_api_key))
            .field("upstream_timeout_ms", &self.upstream_timeout_ms)
            .field("topic_packs_path", &self.topic_packs_path)
            .field("topic_judge_url", &self.topic_judge_url)
            .field("topic_judge_api_key", &redacted_opt(&self.topic_judge_api_key))
            .field("topic_judge_model", &self.topic_judge_model)
            .field("topic_judge_timeout_ms", &self.topic_judge_timeout_ms)
            .finish()
    }
}

struct EndpointPatchSpec<'a> {
    url_setting_key: &'static str,
    key_setting_key: &'static str,
    prev_url: Option<&'a str>,
    new_url: Option<&'a str>,
    new_api_key: Option<&'a str>,
    clear_api_key: Option<bool>,
}

#[derive(Debug, Clone)]
pub enum SettingsError {
    Validation(String),
    Internal(String),
}

pub struct RuntimeConfigStore {
    boot_defaults: Config,
    secret_box: Option<Arc<SecretBox>>,
    live: RwLock<Config>,
    write_lock: tokio::sync::Mutex<()>,
}

impl RuntimeConfigStore {
    pub fn try_from_config(boot_defaults: Config) -> Result<Self, String> {
        let secret_box = match boot_defaults.settings_encryption_key.as_deref() {
            Some(raw) => Some(Arc::new(
                SecretBox::from_env_str(raw)
                    .map_err(|e| format!("Invalid SETTINGS_ENCRYPTION_KEY: {}", e))?,
            )),
            None => None,
        };
        let live = RwLock::new(boot_defaults.clone());
        Ok(Self {
            boot_defaults,
            secret_box,
            live,
            write_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn try_load_from_db(boot_defaults: Config, db: &crate::db::Database) -> Result<Self, String> {
        let store = Self::try_from_config(boot_defaults)?;
        let overrides = db
            .get_settings_map()
            .map_err(|e| format!("Failed reading persisted runtime settings: {}", e))?;
        if !overrides.is_empty() {
            let mut effective = store.boot_defaults.clone();
            effective.apply_overrides_with_box(&overrides, store.secret_box.as_deref());
            store.set_live_config(effective);
            tracing::info!(
                "Applied {} persisted runtime setting override(s) from database",
                overrides.len()
            );
        }
        Ok(store)
    }

    pub fn from_config_infallible(boot_defaults: Config) -> Self {
        Self::try_from_config(boot_defaults).expect("Invalid SETTINGS_ENCRYPTION_KEY")
    }

    pub fn snapshot(&self) -> Config {
        self.live.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn boot_defaults(&self) -> &Config {
        &self.boot_defaults
    }

    pub fn secret_encryption_configured(&self) -> bool {
        self.secret_box.is_some()
    }

    pub fn set_live_config(&self, effective: Config) {
        let mut guard = self.live.write().unwrap_or_else(|e| e.into_inner());
        *guard = effective;
    }

    pub fn enable_classifier_override(&self, threshold: f32, uncertainty_min: f32) {
        let mut guard = self.live.write().unwrap_or_else(|e| e.into_inner());
        guard.enable_classifier = true;
        guard.classifier_threshold = clamp_finite_f32(threshold, 0.0, 1.0, 0.70);
        guard.classifier_uncertainty_min = clamp_finite_f32(uncertainty_min, 0.0, 1.0, 0.30);
    }

    async fn prepare_endpoint_and_key_updates(
        &self,
        spec: EndpointPatchSpec<'_>,
        updates: &mut Vec<(&'static str, String)>,
    ) -> Result<(), SettingsError> {
        let mut origin_changed_or_cleared = false;

        if let Some(raw_url) = spec.new_url {
            let trimmed = raw_url.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                origin_changed_or_cleared = true;
            } else {
                crate::ssrf::validate_upstream_url(
                    trimmed,
                    &self.boot_defaults.upstream_allowed_hosts,
                )
                .await
                .map_err(SettingsError::Validation)?;

                if spec.prev_url.and_then(url_origin_key) != url_origin_key(trimmed) {
                    origin_changed_or_cleared = true;
                }
            }
            updates.push((spec.url_setting_key, trimmed.to_string()));
        }

        let new_key_trimmed = spec.new_api_key.map(str::trim).filter(|s| !s.is_empty());

        if spec.clear_api_key == Some(true)
            || (origin_changed_or_cleared && new_key_trimmed.is_none())
        {
            updates.push((spec.key_setting_key, String::new()));
        } else if let Some(trimmed) = new_key_trimmed {
            if let Some(ref sb) = self.secret_box {
                let encrypted = sb.encrypt(trimmed).map_err(|e| {
                    tracing::error!(
                        "Failed encrypting {} setting: {}",
                        spec.key_setting_key,
                        e
                    );
                    SettingsError::Internal("Failed to encrypt API key".to_string())
                })?;
                updates.push((spec.key_setting_key, encrypted));
            } else if self.boot_defaults.allow_plaintext_db_secrets {
                tracing::warn!(
                    "Persisting {} in SQLite without SETTINGS_ENCRYPTION_KEY (ALLOW_PLAINTEXT_DB_SECRETS=true)",
                    spec.key_setting_key
                );
                updates.push((spec.key_setting_key, trimmed.to_string()));
            } else {
                return Err(SettingsError::Validation(format!(
                    "SETTINGS_ENCRYPTION_KEY must be configured to persist {} in SQLite (or set ALLOW_PLAINTEXT_DB_SECRETS=true)",
                    spec.key_setting_key
                )));
            }
        }

        Ok(())
    }

    pub async fn apply_patch(
        &self,
        db: &crate::db::Database,
        patch: RuntimeSettingsPatch,
    ) -> Result<(Config, bool), SettingsError> {
        let _write_guard = self.write_lock.lock().await;
        let mut updates: Vec<(&'static str, String)> = Vec::new();

        if let Some(ms) = patch.inspect_timeout_ms {
            if !(10..=60_000).contains(&ms) {
                return Err(SettingsError::Validation(
                    "inspect_timeout_ms must be between 10 and 60000 ms".to_string(),
                ));
            }
            updates.push(("inspect_timeout_ms", ms.to_string()));
        }

        if let Some(enabled) = patch.enable_session_tracking {
            updates.push((
                "enable_session_tracking",
                if enabled { "true" } else { "false" }.to_string(),
            ));
        }

        if let Some(secs) = patch.session_window_secs {
            if !(5..=86_400).contains(&secs) {
                return Err(SettingsError::Validation(
                    "session_window_secs must be between 5 and 86400 seconds".to_string(),
                ));
            }
            updates.push(("session_window_secs", secs.to_string()));
        }

        if let Some(enabled) = patch.enable_classifier {
            updates.push((
                "enable_classifier",
                if enabled { "true" } else { "false" }.to_string(),
            ));
        }

        for (key, val_opt) in [
            ("classifier_threshold", patch.classifier_threshold),
            (
                "classifier_uncertainty_min",
                patch.classifier_uncertainty_min,
            ),
        ] {
            if let Some(v) = val_opt {
                if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                    return Err(SettingsError::Validation(format!(
                        "{} must be between 0.0 and 1.0",
                        key
                    )));
                }
                updates.push((key, format!("{:.4}", v)));
            }
        }

        let prev_cfg = self.snapshot();
        self.prepare_endpoint_and_key_updates(
            EndpointPatchSpec {
                url_setting_key: "upstream_llm_url",
                key_setting_key: "upstream_llm_api_key",
                prev_url: prev_cfg.upstream_llm_url.as_deref(),
                new_url: patch.upstream_llm_url.as_deref(),
                new_api_key: patch.upstream_llm_api_key.as_deref(),
                clear_api_key: patch.clear_upstream_api_key,
            },
            &mut updates,
        )
        .await?;

        if let Some(ms) = patch.upstream_timeout_ms {
            if !(500..=300_000).contains(&ms) {
                return Err(SettingsError::Validation(
                    "upstream_timeout_ms must be between 500 and 300000 ms".to_string(),
                ));
            }
            updates.push(("upstream_timeout_ms", ms.to_string()));
        }

        self.prepare_endpoint_and_key_updates(
            EndpointPatchSpec {
                url_setting_key: "topic_judge_url",
                key_setting_key: "topic_judge_api_key",
                prev_url: prev_cfg.topic_judge_url.as_deref(),
                new_url: patch.topic_judge_url.as_deref(),
                new_api_key: patch.topic_judge_api_key.as_deref(),
                clear_api_key: patch.clear_topic_judge_api_key,
            },
            &mut updates,
        )
        .await?;

        if let Some(ref model) = patch.topic_judge_model {
            let trimmed = model.trim();
            if trimmed.is_empty() {
                return Err(SettingsError::Validation(
                    "topic_judge_model cannot be empty".to_string(),
                ));
            }
            updates.push(("topic_judge_model", trimmed.to_string()));
        }

        if let Some(ms) = patch.topic_judge_timeout_ms {
            if !(100..=30_000).contains(&ms) {
                return Err(SettingsError::Validation(
                    "topic_judge_timeout_ms must be between 100 and 30000 ms".to_string(),
                ));
            }
            updates.push(("topic_judge_timeout_ms", ms.to_string()));
        }

        let db_clone = db.clone();
        let overrides = tokio::task::spawn_blocking(move || -> crate::db::Result<_> {
            db_clone.upsert_settings_batch(&updates)?;
            db_clone.get_settings_map()
        })
        .await
        .map_err(|e| {
            tracing::error!("Settings persistence task failed: {}", e);
            SettingsError::Internal("Internal server error".to_string())
        })?
        .map_err(|e| {
            tracing::error!("Database error updating settings: {}", e);
            SettingsError::Internal("Internal database error".to_string())
        })?;

        let mut effective = self.boot_defaults.clone();
        effective.apply_overrides_with_box(&overrides, self.secret_box.as_deref());
        self.set_live_config(effective.clone());
        Ok((effective, !overrides.is_empty()))
    }

    pub async fn reset(&self, db: &crate::db::Database) -> Result<Config, SettingsError> {
        let _write_guard = self.write_lock.lock().await;
        let db_clone = db.clone();
        tokio::task::spawn_blocking(move || db_clone.clear_all_settings())
            .await
            .map_err(|e| {
                tracing::error!("Settings reset task failed: {}", e);
                SettingsError::Internal("Internal server error".to_string())
            })?
            .map_err(|e| {
                tracing::error!("Database error resetting settings: {}", e);
                SettingsError::Internal("Internal database error".to_string())
            })?;

        let effective = self.boot_defaults.clone();
        self.set_live_config(effective.clone());
        Ok(effective)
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

    #[test]
    fn test_config_debug_redacts_all_secrets() {
        let cfg = Config {
            firewall_api_key: Some("secret-api-1".to_string()),
            firewall_admin_key: Some("secret-admin-2".to_string()),
            session_secret: Some("secret-sess-3".to_string()),
            settings_encryption_key: Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string()),
            upstream_llm_api_key: Some("sk-upstream-5".to_string()),
            topic_judge_api_key: Some("sk-judge-6".to_string()),
            ..Config::default()
        };
        let rendered = format!("{:?}", cfg);
        assert!(rendered.contains("Some([REDACTED])"));
        for secret in [
            "secret-api-1",
            "secret-admin-2",
            "secret-sess-3",
            "0123456789abcdef0123456789abcdef",
            "sk-upstream-5",
            "sk-judge-6",
        ] {
            assert!(!rendered.contains(secret), "leaked secret: {}", secret);
        }
    }

    #[test]
    fn test_apply_overrides_rejects_nan_and_plaintext_db_secrets_by_default() {
        let mut cfg = Config::default();
        let mut overrides = HashMap::new();
        overrides.insert("classifier_threshold".to_string(), "NaN".to_string());
        overrides.insert("classifier_uncertainty_min".to_string(), "inf".to_string());
        overrides.insert("upstream_llm_api_key".to_string(), "sk-plaintext".to_string());
        overrides.insert("topic_judge_api_key".to_string(), "sk-judge-plaintext".to_string());
        cfg.apply_overrides(&overrides);

        assert_eq!(cfg.classifier_threshold, 0.70);
        assert_eq!(cfg.classifier_uncertainty_min, 0.30);
        assert!(cfg.classifier_threshold.is_finite());
        assert!(cfg.classifier_uncertainty_min.is_finite());
        assert_eq!(cfg.upstream_llm_api_key, None);
        assert_eq!(cfg.topic_judge_api_key, None);
    }

    #[test]
    fn test_runtime_config_store_fails_closed_on_invalid_encryption_key() {
        let cfg = Config {
            settings_encryption_key: Some("not-a-valid-32-byte-key".to_string()),
            ..Config::default()
        };
        let err = RuntimeConfigStore::try_from_config(cfg)
            .err()
            .expect("invalid SETTINGS_ENCRYPTION_KEY must fail closed");
        assert!(err.contains("SETTINGS_ENCRYPTION_KEY"));
    }
}

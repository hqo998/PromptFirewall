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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 3000,
            database_path: "ai_firewall.db".to_string(),
            corpus_path: "data/attack_corpus.jsonl".to_string(),
            frontend_dist_dir: "frontend/dist".to_string(),
            inspect_timeout_ms: 500,
            firewall_api_key: None,
            fastembed_cache_dir: ".fastembed_cache".to_string(),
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

        Self {
            host,
            port,
            database_path,
            corpus_path,
            frontend_dist_dir,
            inspect_timeout_ms,
            firewall_api_key,
            fastembed_cache_dir,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 3000);
        assert_eq!(config.database_path, "ai_firewall.db");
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

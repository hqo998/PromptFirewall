use crate::config::{Config, url_origin_key};
use crate::ssrf::{build_ssrf_safe_client, validate_egress_url};
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

const MAX_DYNAMIC_CLIENT_CACHE: usize = 16;

pub type ByteStream =
    Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, OutboundError>> + Send>>;

#[derive(Debug, Clone)]
pub enum OutboundError {
    SsrfBlocked { admin_detail: String },
    Timeout,
    ResponseTooLarge,
    Transport { admin_detail: String },
}

impl OutboundError {
    /// Sanitized message safe for untrusted data-plane callers (never leaks internal hosts/IPs).
    pub fn public_message(&self) -> &'static str {
        match self {
            Self::SsrfBlocked { .. } => "Upstream request blocked by egress policy",
            Self::Timeout => "Upstream request timed out",
            Self::ResponseTooLarge => "Upstream response exceeded configured byte limit",
            Self::Transport { .. } => "Upstream request failed",
        }
    }

    /// Detailed diagnostic message for admin-only test endpoints and server logs.
    pub fn admin_message(&self) -> String {
        match self {
            Self::SsrfBlocked { admin_detail } => admin_detail.clone(),
            Self::Timeout => "Upstream request timed out".to_string(),
            Self::ResponseTooLarge => "Upstream response exceeded configured byte limit".to_string(),
            Self::Transport { admin_detail } => admin_detail.clone(),
        }
    }
}

pub struct OutboundResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

pub struct OutboundStreamResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub stream: ByteStream,
}

pub struct OutboundJsonRequest<'a> {
    pub base_url: &'a str,
    pub endpoint_suffix: &'a str,
    pub url_label: &'a str,
    pub allowed_hosts: &'a [String],
    pub auth_header: Option<String>,
    pub body: &'a serde_json::Value,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

pub struct OutboundGetRequest<'a> {
    pub base_url: &'a str,
    pub endpoint_suffix: &'a str,
    pub url_label: &'a str,
    pub allowed_hosts: &'a [String],
    pub auth_header: Option<String>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

/// Outbound LLM HTTP transport seam (`ports & adapters`).
pub trait LlmTransport: Send + Sync {
    fn post_json<'a>(
        &'a self,
        req: OutboundJsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundResponse, OutboundError>> + Send + 'a>>;

    fn post_stream<'a>(
        &'a self,
        req: OutboundJsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundStreamResponse, OutboundError>> + Send + 'a>>;

    fn get_bytes<'a>(
        &'a self,
        req: OutboundGetRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundResponse, OutboundError>> + Send + 'a>>;
}

pub fn build_endpoint(base: &str, suffix: &str) -> String {
    let without_qf = base.trim().split(['?', '#']).next().unwrap_or("");
    let trimmed = without_qf
        .trim_end_matches('/')
        .trim_end_matches("/chat/completions")
        .trim_end_matches("/v1");
    format!("{}/v1/{}", trimmed, suffix.trim_start_matches('/'))
}

pub fn format_bearer(token: &str) -> String {
    let trimmed = token.trim();
    if trimmed.to_ascii_lowercase().starts_with("bearer ") {
        trimmed.to_string()
    } else {
        format!("Bearer {}", trimmed)
    }
}

pub fn resolve_upstream_auth(headers: &HeaderMap, config: &Config) -> Option<String> {
    if let Some(explicit) = headers
        .get("x-upstream-authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_string());
    }
    let incoming = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let configured = config
        .upstream_llm_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(format_bearer);

    if config.firewall_api_key.is_some() || config.firewall_admin_key.is_some() {
        configured
    } else {
        incoming.or(configured)
    }
}

pub fn resolve_judge_auth(config: &Config, target_raw_url: &str) -> Option<String> {
    if let Some(judge_key) = config
        .topic_judge_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(format_bearer(judge_key));
    }

    let upstream_key = config
        .upstream_llm_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    if config
        .topic_judge_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Some(format_bearer(upstream_key));
    }

    let upstream_origin = config.upstream_llm_url.as_deref().and_then(url_origin_key);
    let target_origin = url_origin_key(target_raw_url);
    if upstream_origin.is_some() && upstream_origin == target_origin {
        Some(format_bearer(upstream_key))
    } else {
        None
    }
}

/// Read an HTTP response body up to `max_bytes`, aborting cleanly on oversized payloads.
pub async fn read_bounded_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, OutboundError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(OutboundError::ResponseTooLarge);
    }
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| OutboundError::Transport {
            admin_detail: format!("Response stream read failed: {}", e),
        })?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(OutboundError::ResponseTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

enum ClientPoolMode {
    Pinned {
        allowed_hosts: Vec<String>,
        client: reqwest::Client,
    },
    Dynamic(Mutex<HashMap<Vec<String>, reqwest::Client>>),
}

/// Production SSRF-safe outbound HTTP transport.
/// Unconditionally validates every target URL before sending and pins DNS resolution.
pub struct SsrfSafeHttpTransport {
    mode: ClientPoolMode,
}

impl SsrfSafeHttpTransport {
    /// Construct a boot-pinned transport with a single shared `reqwest::Client`.
    pub fn new(allowed_hosts: Vec<String>) -> Self {
        let client = build_ssrf_safe_client(&allowed_hosts, Duration::from_secs(5), 16);
        Self {
            mode: ClientPoolMode::Pinned {
                allowed_hosts,
                client,
            },
        }
    }

    /// Construct a dynamic transport for standalone callers (e.g. `TopicJudge::new()`).
    pub fn dynamic() -> Self {
        Self {
            mode: ClientPoolMode::Dynamic(Mutex::new(HashMap::new())),
        }
    }

    fn client_for(&self, requested_allowed_hosts: &[String]) -> (reqwest::Client, Vec<String>) {
        match &self.mode {
            ClientPoolMode::Pinned {
                allowed_hosts,
                client,
            } => (client.clone(), allowed_hosts.clone()),
            ClientPoolMode::Dynamic(cache) => {
                let mut key = requested_allowed_hosts.to_vec();
                key.sort();
                let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(client) = guard.get(&key) {
                    return (client.clone(), key);
                }
                let client = build_ssrf_safe_client(&key, Duration::from_secs(3), 8);
                if guard.len() >= MAX_DYNAMIC_CLIENT_CACHE {
                    guard.clear();
                }
                guard.insert(key.clone(), client.clone());
                (client, key)
            }
        }
    }

    async fn validate_and_client(
        &self,
        base_url: &str,
        url_label: &str,
        requested_allowed_hosts: &[String],
    ) -> Result<reqwest::Client, OutboundError> {
        let (client, effective_allowed) = self.client_for(requested_allowed_hosts);
        validate_egress_url(base_url, &effective_allowed, url_label)
            .await
            .map_err(|admin_detail| OutboundError::SsrfBlocked { admin_detail })?;
        Ok(client)
    }

    async fn send_with_timeout(
        req: reqwest::RequestBuilder,
        timeout: Duration,
    ) -> Result<reqwest::Response, OutboundError> {
        match tokio::time::timeout(timeout, req.send()).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) => Err(OutboundError::Transport {
                admin_detail: format!("HTTP request failed: {}", e),
            }),
            Err(_) => Err(OutboundError::Timeout),
        }
    }
}

impl LlmTransport for SsrfSafeHttpTransport {
    fn post_json<'a>(
        &'a self,
        req: OutboundJsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundResponse, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let client = self
                .validate_and_client(req.base_url, req.url_label, req.allowed_hosts)
                .await?;
            let endpoint = build_endpoint(req.base_url, req.endpoint_suffix);
            let mut builder = client.post(&endpoint).timeout(req.timeout).json(req.body);
            if let Some(auth) = req.auth_header {
                builder = builder.header(reqwest::header::AUTHORIZATION, auth);
            }
            let resp = Self::send_with_timeout(builder, req.timeout).await?;
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = read_bounded_bytes(resp, req.max_response_bytes).await?;
            Ok(OutboundResponse {
                status,
                content_type,
                body,
            })
        })
    }

    fn post_stream<'a>(
        &'a self,
        req: OutboundJsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundStreamResponse, OutboundError>> + Send + 'a>>
    {
        Box::pin(async move {
            let client = self
                .validate_and_client(req.base_url, req.url_label, req.allowed_hosts)
                .await?;
            let endpoint = build_endpoint(req.base_url, req.endpoint_suffix);
            let mut builder = client.post(&endpoint).timeout(req.timeout).json(req.body);
            if let Some(auth) = req.auth_header {
                builder = builder.header(reqwest::header::AUTHORIZATION, auth);
            }
            let resp = Self::send_with_timeout(builder, req.timeout).await?;
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let stream: ByteStream = Box::pin(resp.bytes_stream().map(|res| {
                res.map_err(|e| OutboundError::Transport {
                    admin_detail: format!("Upstream stream error: {}", e),
                })
            }));
            Ok(OutboundStreamResponse {
                status,
                content_type,
                stream,
            })
        })
    }

    fn get_bytes<'a>(
        &'a self,
        req: OutboundGetRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundResponse, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let client = self
                .validate_and_client(req.base_url, req.url_label, req.allowed_hosts)
                .await?;
            let endpoint = build_endpoint(req.base_url, req.endpoint_suffix);
            let mut builder = client.get(&endpoint).timeout(req.timeout);
            if let Some(auth) = req.auth_header {
                builder = builder.header(reqwest::header::AUTHORIZATION, auth);
            }
            let resp = Self::send_with_timeout(builder, req.timeout).await?;
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = read_bounded_bytes(resp, req.max_response_bytes).await?;
            Ok(OutboundResponse {
                status,
                content_type,
                body,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[tokio::test]
    async fn test_ssrf_safe_transport_blocks_ip_literal_and_sanitizes_public_message() {
        let transport = SsrfSafeHttpTransport::new(vec![]);
        let body = serde_json::json!({"model": "gpt", "messages": []});
        let err = transport
            .post_json(OutboundJsonRequest {
                base_url: "http://169.254.169.254/latest/meta-data",
                endpoint_suffix: "chat/completions",
                url_label: "upstream_llm_url",
                allowed_hosts: &[],
                auth_header: None,
                body: &body,
                timeout: Duration::from_secs(2),
                max_response_bytes: 4096,
            })
            .await
            .err()
            .expect("metadata IP must be blocked");

        assert!(matches!(err, OutboundError::SsrfBlocked { .. }));
        assert!(!err.public_message().contains("169.254.169.254"));
        assert_eq!(err.public_message(), "Upstream request blocked by egress policy");
    }

    #[test]
    fn test_resolve_upstream_and_judge_auth_isolation() {
        let cfg = Config {
            firewall_api_key: Some("fw-secret".to_string()),
            upstream_llm_url: Some("https://api.openai.com".to_string()),
            upstream_llm_api_key: Some("sk-upstream".to_string()),
            topic_judge_url: Some("https://judge.internal.local".to_string()),
            topic_judge_api_key: None,
            ..Config::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fw-secret"),
        );
        // Never forwards FIREWALL_API_KEY; uses configured upstream key
        assert_eq!(
            resolve_upstream_auth(&headers, &cfg),
            Some("Bearer sk-upstream".to_string())
        );
        // Never leaks upstream key to a different judge origin
        assert_eq!(
            resolve_judge_auth(&cfg, "https://judge.internal.local"),
            None
        );
        // Shares upstream key only when judge origin matches upstream origin
        assert_eq!(
            resolve_judge_auth(&cfg, "https://api.openai.com"),
            Some("Bearer sk-upstream".to_string())
        );
    }
}

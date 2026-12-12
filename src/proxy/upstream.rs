use crate::config::Config;
use crate::ingress::IngressTrust;
use crate::models::RiskProfile;
use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::net::IpAddr;

pub(super) const MAX_UPSTREAM_ERROR_BYTES: usize = 64 * 1024;

pub(super) fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Merge OpenAI-style `user` field, `x-session-id`, and trusted-proxy-resolved client IP into
/// `payload.metadata` when missing so `SessionTracker` can track proxy chats safely.
pub(super) fn build_proxy_metadata(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    ingress: &IngressTrust,
    payload: &serde_json::Value,
) -> Option<serde_json::Value> {
    let mut map = payload
        .get("metadata")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    if !map.contains_key("session_id")
        && let Some(sid) = ["session_id", "chat_id", "conversation_id"]
            .iter()
            .find_map(|k| {
                payload
                    .get(*k)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| header_str(headers, "x-session-id"))
            .or_else(|| header_str(headers, "x-chat-id"))
    {
        map.insert("session_id".to_string(), serde_json::Value::String(sid));
    }

    if !map.contains_key("user_id")
        && let Some(user) = payload
            .get("user")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        map.insert(
            "user_id".to_string(),
            serde_json::Value::String(user.to_string()),
        );
    }

    if let Some(ip) = ingress.resolve_client_ip(peer_ip, headers) {
        map.insert("source_ip".to_string(), serde_json::Value::String(ip.to_string()));
    }

    if map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(map))
    }
}

/// Returns the trimmed upstream base URL or a 503 OpenAI-style error response if unset.
pub(super) fn require_upstream_base_url(cfg: &Config) -> Result<&str, Box<Response>> {
    cfg.upstream_llm_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Box::new(
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": {
                            "message": "UPSTREAM_LLM_URL is not configured on this Prompt Firewall instance",
                            "type": "service_unavailable",
                            "code": "upstream_not_configured"
                        }
                    })),
                )
                    .into_response(),
            )
        })
}

pub(super) fn upstream_unreachable_response(err: impl std::fmt::Display) -> Response {
    tracing::warn!("Upstream LLM request failed: {}", err);
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "error": {
                "message": "Upstream LLM service unavailable",
                "type": "upstream_error",
                "code": "upstream_unreachable"
            }
        })),
    )
        .into_response()
}

pub(super) fn bad_gateway_response(message: &str, code: &str) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "error": {
                "message": message,
                "type": "upstream_error",
                "code": code
            }
        })),
    )
        .into_response()
}

pub(super) async fn resolve_request_profile(
    db: &crate::db::Database,
    profile_header: &Option<String>,
) -> RiskProfile {
    let db_for_prof = db.clone();
    let req_prof_name = profile_header.clone();
    tokio::task::spawn_blocking(move || {
        db_for_prof.resolve_profile_or_default(req_prof_name.as_deref())
    })
    .await
    .unwrap_or_else(|_| RiskProfile::default_preset())
}

pub(super) fn relay_upstream_error_bytes(status: StatusCode, body_bytes: &[u8]) -> Response {
    let status = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
        return (status, Json(parsed)).into_response();
    }
    let body_text = String::from_utf8_lossy(body_bytes).into_owned();
    (status, body_text).into_response()
}

pub(super) async fn relay_upstream_error_stream(
    status: StatusCode,
    mut stream: crate::outbound::ByteStream,
) -> Response {
    let mut buf = Vec::new();
    while let Some(chunk_res) = futures_util::StreamExt::next(&mut stream).await {
        let Ok(chunk) = chunk_res else {
            return bad_gateway_response(
                "Upstream response stream read failed",
                "upstream_error_read_failed",
            );
        };
        if buf.len().saturating_add(chunk.len()) > MAX_UPSTREAM_ERROR_BYTES {
            return bad_gateway_response(
                "Upstream response exceeded configured byte limit",
                "upstream_error_too_large",
            );
        }
        buf.extend_from_slice(&chunk);
    }
    relay_upstream_error_bytes(status, &buf)
}

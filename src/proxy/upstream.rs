use super::sse::build_sse_choice_frame;
use crate::config::Config;
use crate::engine::dlp;
use crate::engine::pipeline::InspectionPipeline;
use crate::models::{
    ChatMessage, DlpMode, InspectResponse, OutputInspectRequest, OutputInspectResponse,
    RefusalStyle, RiskProfile, ThreatCategory, TopicPolicy, Verdict,
};
use crate::rate_limit::resolve_client_ip;
use axum::{
    Json,
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde_json::json;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const MAX_UPSTREAM_ERROR_BYTES: usize = 64 * 1024;

static PROXY_HTTP_CLIENTS: OnceLock<Mutex<HashMap<Vec<String>, reqwest::Client>>> = OnceLock::new();

pub(super) fn proxy_http_client(allowed_hosts: &[String]) -> reqwest::Client {
    let mut key: Vec<String> = allowed_hosts
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    key.sort();
    key.dedup();

    let cache = PROXY_HTTP_CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(client) = guard.get(&key) {
        return client.clone();
    }
    if guard.len() >= 16 {
        guard.clear();
    }
    let client = crate::ssrf::build_ssrf_safe_client(&key, Duration::from_secs(5), 16);
    guard.insert(key, client.clone());
    client
}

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
    trusted_proxies: &[String],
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

    if !map.contains_key("source_ip")
        && let Some(ip) = resolve_client_ip(peer_ip, headers, trusted_proxies)
    {
        map.insert("source_ip".to_string(), serde_json::Value::String(ip.to_string()));
    }

    if map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(map))
    }
}

pub(super) fn build_upstream_endpoint(base: &str, suffix: &str) -> String {
    let without_qf = base.trim().split(['?', '#']).next().unwrap_or("");
    let trimmed = without_qf
        .trim_end_matches('/')
        .trim_end_matches("/chat/completions")
        .trim_end_matches("/v1");
    format!("{}/v1/{}", trimmed, suffix.trim_start_matches('/'))
}

pub(super) fn resolve_upstream_auth(headers: &HeaderMap, config: &Config) -> Option<String> {
    if let Some(explicit) = header_str(headers, "x-upstream-authorization") {
        return Some(explicit);
    }
    let incoming = header_str(headers, "authorization");
    let configured = config
        .upstream_llm_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|k| {
            if k.to_ascii_lowercase().starts_with("bearer ") {
                k.to_string()
            } else {
                format!("Bearer {}", k)
            }
        });

    if config.firewall_api_key.is_some() || config.firewall_admin_key.is_some() {
        configured
    } else {
        incoming.or(configured)
    }
}

pub(super) fn extract_openai_text_content(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| {
                item.get("text")
                    .and_then(|t| t.as_str())
                    .or_else(|| item.as_str())
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

pub(super) fn rewrite_openai_messages_redactions(
    payload: &mut serde_json::Value,
    redacted_msgs: &[ChatMessage],
    profile: &RiskProfile,
) {
    let Some(arr) = payload.get_mut("messages").and_then(|v| v.as_array_mut()) else {
        return;
    };
    for (msg_val, scrubbed) in arr.iter_mut().zip(redacted_msgs.iter()) {
        let Some(obj) = msg_val.as_object_mut() else {
            continue;
        };
        let Some(orig_val) = obj.get_mut("content") else {
            continue;
        };
        match orig_val {
            serde_json::Value::String(orig_str) => {
                if *orig_str != scrubbed.content {
                    *orig_str = scrubbed.content.clone();
                }
            }
            serde_json::Value::Array(items) => {
                // Preserve multimodal structure (such as `image_url` parts) while redacting text parts in place.
                for item in items.iter_mut() {
                    if let Some(s) = item.as_str() {
                        let dlp_res = dlp::scan_dlp(s, profile);
                        if dlp_res.changed {
                            *item = serde_json::Value::String(dlp_res.redacted_text);
                        }
                    } else if let Some(part_obj) = item.as_object_mut()
                        && let Some(text_str) = part_obj.get("text").and_then(|t| t.as_str())
                    {
                        let dlp_res = dlp::scan_dlp(text_str, profile);
                        if dlp_res.changed {
                            part_obj.insert(
                                "text".to_string(),
                                serde_json::Value::String(dlp_res.redacted_text),
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Read an upstream HTTP response body up to `max_bytes`, aborting cleanly on oversized payloads.
pub(super) async fn read_bounded_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    if let Some(len) = resp.content_length()
        && (len as usize) > max_bytes
    {
        return Err("Upstream response exceeded configured byte limit");
    }
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|_| "Upstream response stream read failed")?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err("Upstream response exceeded configured byte limit");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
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
        req_prof_name
            .as_deref()
            .and_then(|p| db_for_prof.get_profile(p).ok().flatten())
            .unwrap_or_else(|| {
                db_for_prof
                    .get_active_profile()
                    .unwrap_or_else(|_| RiskProfile::default_preset())
            })
    })
    .await
    .unwrap_or_else(|_| RiskProfile::default_preset())
}

fn topic_refusal_text(
    policy: &TopicPolicy,
    primary_category: ThreatCategory,
    custom_refusal: Option<&str>,
) -> String {
    if let Some(msg) = custom_refusal
        && !msg.trim().is_empty()
    {
        return msg.to_string();
    }
    if primary_category == ThreatCategory::OffTopic {
        policy.off_topic_message.clone()
    } else {
        policy.restricted_message.clone()
    }
}

pub(super) fn build_synthetic_refusal_response(
    inbound: &InspectResponse,
    policy: &TopicPolicy,
    model: &str,
    is_stream: bool,
) -> Response {
    let refusal = topic_refusal_text(
        policy,
        inbound.primary_category,
        inbound.refusal_message.as_deref(),
    );
    let short_id: String = inbound.event_id.chars().take(12).collect();
    let id = format!("chatcmpl-fw-{}", short_id);
    let created = chrono::Utc::now().timestamp();
    let cat_str = inbound.primary_category.as_str();

    if is_stream {
        let template = json!({
            "id": id,
            "created": created,
            "model": model
        });
        let chunk_content = build_sse_choice_frame(
            Some(&template),
            json!({ "role": "assistant", "content": refusal }),
            serde_json::Value::Null,
        );
        let chunk_stop = build_sse_choice_frame(Some(&template), json!({}), json!("stop"));
        let mut body = Vec::new();
        body.extend_from_slice(&chunk_content);
        body.extend_from_slice(&chunk_stop);
        body.extend_from_slice(b"data: [DONE]\n\n");
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-firewall-verdict", "BLOCKED")
            .header("x-firewall-category", cat_str)
            .header("x-firewall-event-id", &inbound.event_id)
            .header("x-firewall-action", "topic_refusal")
            .body(Body::from(body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": refusal
                },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0
            },
            "firewall": {
                "action": "topic_refusal",
                "event_id": inbound.event_id,
                "primary_category": inbound.primary_category,
                "topic_matches": inbound.topic_matches
            }
        })),
    )
        .into_response();
    let hdrs = resp.headers_mut();
    if let Ok(v) = header::HeaderValue::from_str("BLOCKED") {
        hdrs.insert("x-firewall-verdict", v);
    }
    if let Ok(v) = header::HeaderValue::from_str(cat_str) {
        hdrs.insert("x-firewall-category", v);
    }
    if let Ok(v) = header::HeaderValue::from_str(&inbound.event_id) {
        hdrs.insert("x-firewall-event-id", v);
    }
    hdrs.insert(
        "x-firewall-action",
        header::HeaderValue::from_static("topic_refusal"),
    );
    resp
}

fn output_blocked_response(out_res: &OutputInspectResponse) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": {
                "message": "Assistant output blocked by Prompt Firewall",
                "type": "firewall_blocked",
                "code": "output_blocked",
                "event_id": out_res.event_id,
                "primary_category": out_res.primary_category,
                "matched_signals": out_res.matched_signals,
                "topic_matches": out_res.topic_matches,
                "refusal_message": out_res.refusal_message
            }
        })),
    )
        .into_response()
}

/// Inspect a mutable JSON text field via `pipeline.inspect_output`, returning `Err(Response)`
/// on block (or substituting an assistant refusal message for `RefusalStyle::AssistantMessage`)
/// or writing the redacted replacement back into `slot` when `Verdict::Redacted`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn inspect_and_redact_text_slot(
    pipeline: &InspectionPipeline,
    text: String,
    profile_header: &Option<String>,
    resolved_profile: &RiskProfile,
    allow_assistant_refusal: bool,
    dlp_mode_override: Option<DlpMode>,
    system_prompt: &Option<String>,
    canary_tokens: &Option<Vec<String>>,
    obj: &mut serde_json::Map<String, serde_json::Value>,
    field_key: &str,
) -> Result<Option<serde_json::Value>, Box<Response>> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    let out_res = pipeline
        .inspect_output(OutputInspectRequest {
            text,
            profile: profile_header.clone(),
            dlp_mode: dlp_mode_override,
            system_prompt: system_prompt.clone(),
            canary_tokens: canary_tokens.clone(),
            metadata: None,
            skip_judge: false,
        })
        .await;

    if out_res.verdict == Verdict::Blocked {
        if allow_assistant_refusal
            && matches!(
                out_res.primary_category,
                ThreatCategory::RestrictedTopic | ThreatCategory::OffTopic
            )
            && resolved_profile.topic_policy.refusal_style == RefusalStyle::AssistantMessage
        {
            let refusal = topic_refusal_text(
                &resolved_profile.topic_policy,
                out_res.primary_category,
                out_res.refusal_message.as_deref(),
            );
            obj.insert(field_key.to_string(), serde_json::Value::String(refusal));
            return Ok(Some(json!({
                "action": "topic_refusal",
                "event_id": out_res.event_id,
                "primary_category": out_res.primary_category,
                "topic_matches": out_res.topic_matches
            })));
        }
        return Err(Box::new(output_blocked_response(&out_res)));
    }
    if out_res.verdict == Verdict::Redacted
        && let Some(redacted) = out_res.redacted_text
    {
        obj.insert(
            field_key.to_string(),
            serde_json::Value::String(redacted),
        );
    }
    Ok(None)
}

pub(super) async fn relay_upstream_error(upstream_resp: reqwest::Response) -> Response {
    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body_bytes = match read_bounded_bytes(upstream_resp, MAX_UPSTREAM_ERROR_BYTES).await {
        Ok(b) => b,
        Err(msg) => return bad_gateway_response(msg, "upstream_error_too_large"),
    };
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
        return (status, Json(parsed)).into_response();
    }
    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();
    (status, body_text).into_response()
}

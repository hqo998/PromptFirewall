use crate::auth::{AuthState, CallerAuth, enforce_data_plane_overrides};
use crate::config::{Config, RuntimeConfigStore};
use crate::db::Database;
use crate::engine::pipeline::InspectionPipeline;
use crate::ingress::{IngressTrust, PeerIp};
use crate::outbound::{
    LlmTransport, OutboundError, OutboundGetRequest, OutboundJsonRequest, build_endpoint,
    resolve_upstream_auth,
};
use crate::models::{
    ChatMessage, DlpMode, InspectRequest, RefusalStyle, ThreatCategory, ToolCallPayload,
    ToolFunctionCall, Verdict,
};
use crate::telemetry::Telemetry;
use axum::{
    Extension, Json,
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct ProxyState {
    pub ingress: Arc<IngressTrust>,
    pub runtime_config: Arc<RuntimeConfigStore>,
    pub auth: AuthState,
    pub db: Database,
    pub pipeline: Arc<InspectionPipeline>,
    pub transport: Arc<dyn LlmTransport>,
    pub telemetry: Arc<Telemetry>,
}

impl ProxyState {
    pub fn current_config(&self) -> Config {
        self.runtime_config.snapshot()
    }
}

mod openai_payload;
mod sse;
mod upstream;

use openai_payload::{
    OutputGuardParams, build_synthetic_refusal_response, extract_openai_aux_texts,
    extract_openai_text_content, extract_system_prompt, inspect_and_redact_nonstreaming_response,
    rewrite_openai_inbound_redactions,
};
use sse::{SseGuardContext, guard_sse_stream};
use upstream::{
    bad_gateway_response, build_proxy_metadata, header_str, relay_upstream_error_bytes,
    relay_upstream_error_stream, require_upstream_base_url, resolve_request_profile,
    upstream_unreachable_response,
};

pub async fn chat_completions_proxy_handler(
    State(state): State<ProxyState>,
    peer_ip: Option<Extension<PeerIp>>,
    caller: Option<Extension<CallerAuth>>,
    headers: HeaderMap,
    Json(mut payload): Json<serde_json::Value>,
) -> Response {
    let live_cfg = state.current_config();
    let raw_base_url = match require_upstream_base_url(&live_cfg) {
        Ok(url) => url,
        Err(resp) => return *resp,
    };

    let profile_header = header_str(&headers, "x-firewall-profile");
    let dlp_mode_override = match header_str(&headers, "x-firewall-dlp") {
        Some(raw) => match DlpMode::from_mode_str(&raw) {
            Some(mode) => Some(mode),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": {
                            "message": format!("Invalid X-Firewall-Dlp header value '{}'", raw),
                            "type": "invalid_request_error",
                            "code": "invalid_dlp_mode"
                        }
                    })),
                )
                    .into_response();
            }
        },
        None => None,
    };

    let canary_tokens = header_str(&headers, "x-firewall-canary").map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>()
    });

    let caller_auth = caller.map(|c| c.0).unwrap_or_default();
    let dlp_mode_override = match enforce_data_plane_overrides(
        &state.auth,
        caller_auth,
        profile_header.as_deref(),
        dlp_mode_override,
        false,
    )
    .await
    {
        Ok(mode) => mode,
        Err((status, body)) => return (status, body).into_response(),
    };

    let is_stream = payload
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if is_stream
        && payload
            .get("n")
            .and_then(|v| v.as_i64())
            .is_some_and(|n| n > 1)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": {
                    "message": "Streaming with n > 1 is not supported",
                    "type": "invalid_request_error",
                    "code": "unsupported_stream_n"
                }
            })),
        )
            .into_response();
    }

    let all_messages: Option<Vec<ChatMessage>> = payload
        .get("messages")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|m| ChatMessage {
                    role: m
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("user")
                        .to_string(),
                    content: m
                        .get("content")
                        .map(extract_openai_text_content)
                        .unwrap_or_default(),
                })
                .collect()
        });

    let system_prompt = all_messages.as_deref().and_then(extract_system_prompt);

    let mut all_tool_calls: Vec<ToolCallPayload> = payload
        .get("tool_calls")
        .and_then(|v| serde_json::from_value::<Vec<ToolCallPayload>>(v.clone()).ok())
        .unwrap_or_default();

    if let Some(arr) = payload.get("messages").and_then(|v| v.as_array()) {
        for m in arr {
            if let Some(tcs) = m
                .get("tool_calls")
                .and_then(|v| serde_json::from_value::<Vec<ToolCallPayload>>(v.clone()).ok())
            {
                all_tool_calls.extend(tcs);
            }
            if let Some(fc) = m
                .get("function_call")
                .and_then(|v| serde_json::from_value::<ToolFunctionCall>(v.clone()).ok())
            {
                all_tool_calls.push(ToolCallPayload {
                    id: None,
                    call_type: Some("function".to_string()),
                    name: None,
                    arguments: None,
                    function: Some(fc),
                });
            }
        }
    }
    let tool_calls = (!all_tool_calls.is_empty()).then_some(all_tool_calls);

    let metadata = build_proxy_metadata(
        peer_ip.and_then(|e| e.0.0),
        &headers,
        &state.ingress,
        &payload,
    );

    let inspect_req = InspectRequest {
        prompt: payload
            .get("prompt")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        messages: all_messages,
        profile: profile_header.clone(),
        metadata,
        tool_calls,
        mcp_request: payload.get("mcp_request").cloned(),
        dlp_mode: dlp_mode_override,
        skip_judge: false,
    };

    let model_str = payload
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("ai-firewall-proxy")
        .to_string();

    let inbound = state.pipeline.inspect(inspect_req).await;
    if inbound.verdict == Verdict::Blocked {
        if matches!(
            inbound.primary_category,
            ThreatCategory::RestrictedTopic | ThreatCategory::OffTopic
        ) {
            let blocked_profile = resolve_request_profile(&state.db, &profile_header).await;
            if blocked_profile.topic_policy.refusal_style == RefusalStyle::AssistantMessage {
                return build_synthetic_refusal_response(
                    &inbound,
                    &blocked_profile.topic_policy,
                    &model_str,
                    is_stream,
                );
            }
        }
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "message": "Inbound request blocked by Prompt Firewall",
                    "type": "firewall_blocked",
                    "code": "prompt_blocked",
                    "event_id": inbound.event_id,
                    "primary_category": inbound.primary_category,
                    "matched_signals": inbound.matched_signals,
                    "topic_matches": inbound.topic_matches,
                    "refusal_message": inbound.refusal_message
                }
            })),
        )
            .into_response();
    }

    let resolved_profile = resolve_request_profile(&state.db, &profile_header).await;

    let aux_texts = extract_openai_aux_texts(&payload);
    let aux_dlp_mode = dlp_mode_override.unwrap_or(resolved_profile.dlp_mode);
    if let Some(aux_blocked) = state
        .pipeline
        .inspect_auxiliary_fields(&aux_texts, &resolved_profile, aux_dlp_mode)
        .await
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "message": "Inbound request blocked by Prompt Firewall",
                    "type": "firewall_blocked",
                    "code": "prompt_blocked",
                    "event_id": aux_blocked.event_id,
                    "primary_category": aux_blocked.primary_category,
                    "matched_signals": aux_blocked.matched_signals,
                    "topic_matches": aux_blocked.topic_matches,
                    "refusal_message": aux_blocked.refusal_message
                }
            })),
        )
            .into_response();
    }

    if inbound.verdict == Verdict::Redacted {
        rewrite_openai_inbound_redactions(
            &mut payload,
            inbound.redacted_messages.as_deref(),
            inbound.redacted_prompt.as_deref(),
            &resolved_profile,
        );
    }

    let effective_dlp_mode = dlp_mode_override.unwrap_or(resolved_profile.dlp_mode);
    let timeout = Duration::from_millis(live_cfg.upstream_timeout_ms);
    let auth_header = resolve_upstream_auth(&headers, &live_cfg);

    if !is_stream {
        let max_bytes = live_cfg.max_upstream_response_bytes.max(1024);
        let resp = match state
            .transport
            .post_json(OutboundJsonRequest {
                base_url: raw_base_url,
                endpoint_suffix: "chat/completions",
                url_label: "upstream_llm_url",
                allowed_hosts: &live_cfg.upstream_allowed_hosts,
                auth_header,
                body: &payload,
                timeout,
                max_response_bytes: max_bytes,
            })
            .await
        {
            Ok(r) => r,
            Err(OutboundError::SsrfBlocked { admin_detail }) => {
                tracing::warn!("Proxy SSRF check blocked upstream URL: {}", admin_detail);
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": {
                            "message": OutboundError::SsrfBlocked { admin_detail }.public_message(),
                            "type": "invalid_request_error",
                            "code": "upstream_forbidden"
                        }
                    })),
                )
                    .into_response();
            }
            Err(OutboundError::ResponseTooLarge) => {
                state.telemetry.inc_upstream_error();
                return bad_gateway_response(
                    OutboundError::ResponseTooLarge.public_message(),
                    "upstream_response_too_large",
                );
            }
            Err(err) => {
                state.telemetry.inc_upstream_error();
                return upstream_unreachable_response(err.admin_message());
            }
        };

        if !resp.status.is_success() {
            state.telemetry.inc_upstream_error();
            return relay_upstream_error_bytes(resp.status, &resp.body);
        }

        let mut upstream_json = match serde_json::from_slice::<serde_json::Value>(&resp.body) {
            Ok(v) => v,
            Err(err) => {
                state.telemetry.inc_upstream_error();
                tracing::warn!("Invalid upstream JSON response: {}", err);
                return bad_gateway_response(
                    "Invalid JSON response from upstream LLM",
                    "invalid_upstream_json",
                );
            }
        };

        let guard_params = OutputGuardParams {
            pipeline: &state.pipeline,
            profile_header: &profile_header,
            resolved_profile: &resolved_profile,
            dlp_mode_override,
            system_prompt: &system_prompt,
            canary_tokens: &canary_tokens,
        };
        if let Err(resp) =
            inspect_and_redact_nonstreaming_response(&guard_params, &mut upstream_json).await
        {
            return *resp;
        }

        return (StatusCode::OK, Json(upstream_json)).into_response();
    }

    let stream_resp = match state
        .transport
        .post_stream(OutboundJsonRequest {
            base_url: raw_base_url,
            endpoint_suffix: "chat/completions",
            url_label: "upstream_llm_url",
            allowed_hosts: &live_cfg.upstream_allowed_hosts,
            auth_header,
            body: &payload,
            timeout,
            max_response_bytes: live_cfg.max_upstream_response_bytes.max(1024),
        })
        .await
    {
        Ok(r) => r,
        Err(OutboundError::SsrfBlocked { admin_detail }) => {
            tracing::warn!("Proxy SSE SSRF check blocked upstream URL: {}", admin_detail);
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": {
                        "message": OutboundError::SsrfBlocked { admin_detail }.public_message(),
                        "type": "invalid_request_error",
                        "code": "upstream_forbidden"
                    }
                })),
            )
                .into_response();
        }
        Err(err) => {
            state.telemetry.inc_upstream_error();
            return upstream_unreachable_response(err.admin_message());
        }
    };

    if !stream_resp.status.is_success() {
        state.telemetry.inc_upstream_error();
        return relay_upstream_error_stream(stream_resp.status, stream_resp.stream).await;
    }

    let guarded_stream = guard_sse_stream(
        stream_resp.stream,
        SseGuardContext {
            telemetry: state.telemetry.clone(),
            pipeline: state.pipeline.clone(),
            profile: resolved_profile,
            effective_dlp_mode,
            system_prompt,
            canary_tokens,
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(guarded_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn test_upstream_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let live_cfg = state.current_config();
    let Some(raw_base) = live_cfg
        .upstream_llm_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Json(json!({
            "ok": false,
            "message": "Upstream LLM URL is not configured",
        }));
    };

    let probe_url = build_endpoint(raw_base, "models");
    let start = std::time::Instant::now();
    match state
        .transport
        .get_bytes(OutboundGetRequest {
            base_url: raw_base,
            endpoint_suffix: "models",
            url_label: "upstream_llm_url",
            allowed_hosts: &live_cfg.upstream_allowed_hosts,
            auth_header: resolve_upstream_auth(&headers, &live_cfg),
            timeout: Duration::from_millis(live_cfg.upstream_timeout_ms.min(8000)),
            max_response_bytes: live_cfg.max_upstream_response_bytes.max(1024),
        })
        .await
    {
        Ok(resp) => {
            if !resp.status.is_success() {
                state.telemetry.inc_upstream_error();
            }
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            let status = resp.status.as_u16();
            Json(json!({
                "ok": resp.status.is_success(),
                "status_code": status,
                "target_url": probe_url,
                "latency_ms": latency_ms,
                "message": if resp.status.is_success() {
                    format!("Upstream reachable (HTTP {})", status)
                } else {
                    format!("Upstream responded with HTTP {}", status)
                },
            }))
        }
        Err(OutboundError::SsrfBlocked { admin_detail }) => Json(json!({
            "ok": false,
            "message": admin_detail,
        })),
        Err(err) => {
            state.telemetry.inc_upstream_error();
            tracing::warn!("Upstream LLM connection test failed: {}", err.admin_message());
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            Json(json!({
                "ok": false,
                "target_url": probe_url,
                "latency_ms": latency_ms,
                "message": "Connection to upstream LLM failed",
            }))
        }
    }
}

/// Proxies `GET /v1/models` (and `/models`) to the configured upstream LLM provider so OpenAI-compatible UIs can discover models.
pub async fn models_proxy_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
) -> Response {
    let live_cfg = state.current_config();
    let raw_base_url = match require_upstream_base_url(&live_cfg) {
        Ok(url) => url,
        Err(resp) => return *resp,
    };

    let max_bytes = live_cfg.max_upstream_response_bytes.max(1024);
    let resp = match state
        .transport
        .get_bytes(OutboundGetRequest {
            base_url: raw_base_url,
            endpoint_suffix: "models",
            url_label: "upstream_llm_url",
            allowed_hosts: &live_cfg.upstream_allowed_hosts,
            auth_header: resolve_upstream_auth(&headers, &live_cfg),
            timeout: Duration::from_millis(live_cfg.upstream_timeout_ms),
            max_response_bytes: max_bytes,
        })
        .await
    {
        Ok(r) => r,
        Err(OutboundError::SsrfBlocked { admin_detail }) => {
            tracing::warn!("Proxy /v1/models SSRF check blocked URL: {}", admin_detail);
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": {
                        "message": OutboundError::SsrfBlocked { admin_detail }.public_message(),
                        "type": "invalid_request_error",
                        "code": "upstream_forbidden"
                    }
                })),
            )
                .into_response();
        }
        Err(OutboundError::ResponseTooLarge) => {
            state.telemetry.inc_upstream_error();
            return bad_gateway_response(
                OutboundError::ResponseTooLarge.public_message(),
                "upstream_response_too_large",
            );
        }
        Err(err) => {
            state.telemetry.inc_upstream_error();
            return upstream_unreachable_response(err.admin_message());
        }
    };

    if !resp.status.is_success() {
        state.telemetry.inc_upstream_error();
        return relay_upstream_error_bytes(resp.status, &resp.body);
    }

    match serde_json::from_slice::<serde_json::Value>(&resp.body) {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => {
            state.telemetry.inc_upstream_error();
            tracing::warn!("Invalid JSON response from upstream /v1/models: {}", err);
            bad_gateway_response(
                "Invalid JSON response from upstream LLM",
                "invalid_upstream_response",
            )
        }
    }
}

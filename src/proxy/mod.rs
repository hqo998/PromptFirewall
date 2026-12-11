use crate::api::AppState;
use crate::auth::{CallerAuth, enforce_data_plane_overrides};
use crate::models::{
    ChatMessage, DlpMode, InspectRequest, RefusalStyle, ThreatCategory, ToolCallPayload,
    ToolFunctionCall, Verdict,
};
use crate::rate_limit::PeerIp;
use axum::{
    Extension, Json,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde_json::json;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

mod sse;
mod upstream;

use sse::{MAX_SSE_LINE_BYTES, SseProxyState, maybe_run_sse_topic_scan};
use upstream::{
    bad_gateway_response, build_proxy_metadata, build_synthetic_refusal_response,
    build_upstream_endpoint, extract_openai_text_content, header_str, inspect_and_redact_text_slot,
    proxy_http_client, read_bounded_bytes, relay_upstream_error, require_upstream_base_url,
    resolve_request_profile, resolve_upstream_auth, rewrite_openai_messages_redactions,
    upstream_unreachable_response,
};

fn extract_openai_aux_texts(payload: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = payload.get("messages").and_then(|v| v.as_array()) {
        for m in arr.iter().take(64) {
            if let Some(name) = m
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push(format!("message_name: {}", name));
            }
        }
    }

    fn collect_schema_strings(val: &serde_json::Value, buf: &mut Vec<String>, depth: usize) {
        if depth > 6 || buf.len() >= 128 {
            return;
        }
        match val {
            serde_json::Value::String(s) => {
                let t = s.trim();
                if !t.is_empty() {
                    buf.push(t.to_string());
                }
            }
            serde_json::Value::Array(items) => {
                for item in items.iter().take(32) {
                    collect_schema_strings(item, buf, depth + 1);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    if matches!(k.as_str(), "name" | "description" | "title" | "default")
                        || matches!(v, serde_json::Value::Object(_) | serde_json::Value::Array(_))
                    {
                        collect_schema_strings(v, buf, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    for key in ["tools", "functions"] {
        if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
            for item in arr.iter().take(64) {
                let mut parts = Vec::new();
                collect_schema_strings(item, &mut parts, 0);
                if !parts.is_empty() {
                    out.push(parts.join(" "));
                }
            }
        }
    }
    out
}

pub async fn chat_completions_proxy_handler(
    State(state): State<AppState>,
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
        &state,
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

    let system_prompt = all_messages.as_ref().and_then(|msgs| {
        let combined = msgs
            .iter()
            .filter(|m| m.role.eq_ignore_ascii_case("system") && !m.content.trim().is_empty())
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        (!combined.is_empty()).then_some(combined)
    });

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
        &live_cfg.trusted_proxies,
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

    if inbound.verdict == Verdict::Redacted
        && let Some(ref scrubbed_msgs) = inbound.redacted_messages
    {
        rewrite_openai_messages_redactions(&mut payload, scrubbed_msgs, &resolved_profile);
    }

    if let Err(ssrf_msg) =
        crate::ssrf::validate_upstream_url(raw_base_url, &live_cfg.upstream_allowed_hosts).await
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "message": ssrf_msg,
                    "type": "invalid_request_error",
                    "code": "upstream_forbidden"
                }
            })),
        )
            .into_response();
    }

    let upstream_url = build_upstream_endpoint(raw_base_url, "chat/completions");
    let mut req_builder = proxy_http_client(&live_cfg.upstream_allowed_hosts)
        .post(&upstream_url)
        .timeout(Duration::from_millis(live_cfg.upstream_timeout_ms))
        .json(&payload);

    if let Some(auth_val) = resolve_upstream_auth(&headers, &live_cfg) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth_val);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            state.telemetry.inc_upstream_error();
            return upstream_unreachable_response(err);
        }
    };

    let upstream_status = upstream_resp.status();
    if !upstream_status.is_success() {
        state.telemetry.inc_upstream_error();
        return relay_upstream_error(upstream_resp).await;
    }

    let effective_dlp_mode = dlp_mode_override.unwrap_or(resolved_profile.dlp_mode);

    if !is_stream {
        let max_bytes = live_cfg.max_upstream_response_bytes.max(1024);
        let body_bytes = match read_bounded_bytes(upstream_resp, max_bytes).await {
            Ok(b) => b,
            Err(msg) => {
                state.telemetry.inc_upstream_error();
                return bad_gateway_response(msg, "upstream_response_too_large");
            }
        };
        let mut upstream_json = match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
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

        let mut topic_refusal_meta: Option<serde_json::Value> = None;

        if let Some(choices) = upstream_json
            .get_mut("choices")
            .and_then(|c| c.as_array_mut())
        {
            for choice in choices {
                if let Some(msg_obj) = choice.get_mut("message").and_then(|m| m.as_object_mut()) {
                    if let Some(text) = msg_obj
                        .get("content")
                        .and_then(|c| c.as_str())
                        .map(str::to_string)
                    {
                        match inspect_and_redact_text_slot(
                            &state.pipeline,
                            text,
                            &profile_header,
                            &resolved_profile,
                            true,
                            dlp_mode_override,
                            &system_prompt,
                            &canary_tokens,
                            msg_obj,
                            "content",
                        )
                        .await
                        {
                            Ok(Some(meta)) => {
                                if topic_refusal_meta.is_none() {
                                    topic_refusal_meta = Some(meta);
                                }
                            }
                            Ok(None) => {}
                            Err(resp) => return *resp,
                        }
                    }

                    for extra_key in ["reasoning_content", "refusal"] {
                        if let Some(extra_text) = msg_obj
                            .get(extra_key)
                            .and_then(|c| c.as_str())
                            .map(str::to_string)
                            && let Err(resp) = inspect_and_redact_text_slot(
                                &state.pipeline,
                                extra_text,
                                &profile_header,
                                &resolved_profile,
                                false,
                                dlp_mode_override,
                                &system_prompt,
                                &canary_tokens,
                                msg_obj,
                                extra_key,
                            )
                            .await
                        {
                            return *resp;
                        }
                    }

                    if let Some(tool_calls) = msg_obj
                        .get_mut("tool_calls")
                        .and_then(|t| t.as_array_mut())
                    {
                        for tc in tool_calls.iter_mut() {
                            if let Some(fn_obj) =
                                tc.get_mut("function").and_then(|f| f.as_object_mut())
                            {
                                if let Some(fn_name) = fn_obj
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                                    && let Err(resp) = inspect_and_redact_text_slot(
                                        &state.pipeline,
                                        fn_name,
                                        &profile_header,
                                        &resolved_profile,
                                        false,
                                        dlp_mode_override,
                                        &system_prompt,
                                        &canary_tokens,
                                        fn_obj,
                                        "name",
                                    )
                                    .await
                                {
                                    return *resp;
                                }
                                if let Some(fn_args) = fn_obj
                                    .get("arguments")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                                    && let Err(resp) = inspect_and_redact_text_slot(
                                        &state.pipeline,
                                        fn_args,
                                        &profile_header,
                                        &resolved_profile,
                                        false,
                                        dlp_mode_override,
                                        &system_prompt,
                                        &canary_tokens,
                                        fn_obj,
                                        "arguments",
                                    )
                                    .await
                                {
                                    return *resp;
                                }
                            }
                        }
                    }

                    if let Some(fn_obj) = msg_obj
                        .get_mut("function_call")
                        .and_then(|f| f.as_object_mut())
                    {
                        if let Some(fn_name) = fn_obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                            && let Err(resp) = inspect_and_redact_text_slot(
                                &state.pipeline,
                                fn_name,
                                &profile_header,
                                &resolved_profile,
                                false,
                                dlp_mode_override,
                                &system_prompt,
                                &canary_tokens,
                                fn_obj,
                                "name",
                            )
                            .await
                        {
                            return *resp;
                        }
                        if let Some(fn_args) = fn_obj
                            .get("arguments")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                            && let Err(resp) = inspect_and_redact_text_slot(
                                &state.pipeline,
                                fn_args,
                                &profile_header,
                                &resolved_profile,
                                false,
                                dlp_mode_override,
                                &system_prompt,
                                &canary_tokens,
                                fn_obj,
                                "arguments",
                            )
                            .await
                        {
                            return *resp;
                        }
                    }
                } else if let Some(choice_obj) = choice.as_object_mut()
                    && let Some(text) = choice_obj
                        .get("text")
                        .and_then(|t| t.as_str())
                        .map(str::to_string)
                {
                    match inspect_and_redact_text_slot(
                        &state.pipeline,
                        text,
                        &profile_header,
                        &resolved_profile,
                        true,
                        dlp_mode_override,
                        &system_prompt,
                        &canary_tokens,
                        choice_obj,
                        "text",
                    )
                    .await
                    {
                        Ok(Some(meta)) => {
                            if topic_refusal_meta.is_none() {
                                topic_refusal_meta = Some(meta);
                            }
                        }
                        Ok(None) => {}
                        Err(resp) => return *resp,
                    }
                }
            }
        }

        if let Some(meta) = topic_refusal_meta
            && let Some(obj) = upstream_json.as_object_mut()
        {
            obj.insert("firewall".to_string(), meta);
        }

        return (StatusCode::OK, Json(upstream_json)).into_response();
    }

    let sse_state = SseProxyState {
        upstream: Box::pin(upstream_resp.bytes_stream()),
        raw_line_buf: Vec::new(),
        pending_delta: String::new(),
        pending_tool_args: std::collections::HashMap::new(),
        history_tail: String::new(),
        tool_call_tail: String::new(),
        last_template: None,
        queued_frames: VecDeque::new(),
        done: false,
        stream_redacted: false,
        redacted_audit_tail: String::new(),
        redacted_signals: Vec::new(),
        stream_started: Instant::now(),
        telemetry: state.telemetry.clone(),
        pipeline: state.pipeline.clone(),
        profile: resolved_profile,
        effective_dlp_mode,
        system_prompt,
        canary_tokens,
        chars_since_last_topic_scan: 0,
        pending_topic_semantic_scan: false,
        emitted_any_text: false,
        borderline_topic_hit: None,
    };

    let guarded_stream = futures_util::stream::unfold(sse_state, |mut st| async move {
        loop {
            if let Some(frame) = st.queued_frames.pop_front() {
                return Some((Ok::<Bytes, std::io::Error>(frame), st));
            }
            if st.done {
                return None;
            }
            match st.upstream.next().await {
                Some(Ok(chunk)) => {
                    st.raw_line_buf.extend_from_slice(&chunk);
                    while let Some(nl_pos) = st.raw_line_buf.iter().position(|&b| b == b'\n') {
                        if nl_pos > MAX_SSE_LINE_BYTES {
                            st.raw_line_buf.clear();
                            tracing::warn!(
                                "SSE line exceeded {} bytes limit; terminating stream",
                                MAX_SSE_LINE_BYTES
                            );
                            st.queue_termination_and_audit(
                                "[oversized SSE line terminated]".to_string(),
                                None,
                            );
                            break;
                        }
                        let line_bytes: Vec<u8> = st.raw_line_buf.drain(..=nl_pos).collect();
                        let line = String::from_utf8_lossy(&line_bytes[..line_bytes.len() - 1]);
                        st.process_sse_line(&line);
                        if maybe_run_sse_topic_scan(&mut st).await || st.done {
                            break;
                        }
                    }
                    if !st.done && st.raw_line_buf.len() > MAX_SSE_LINE_BYTES {
                        st.raw_line_buf.clear();
                        tracing::warn!(
                            "SSE partial line buffer exceeded {} bytes limit; terminating stream",
                            MAX_SSE_LINE_BYTES
                        );
                        st.queue_termination_and_audit(
                            "[oversized SSE buffer terminated]".to_string(),
                            None,
                        );
                    }
                }
                Some(Err(_)) | None => {
                    if !st.done && !st.raw_line_buf.is_empty() {
                        let rem = std::mem::take(&mut st.raw_line_buf);
                        let line = String::from_utf8_lossy(&rem);
                        st.process_sse_line(&line);
                    }
                    let _ = maybe_run_sse_topic_scan(&mut st).await;
                    if !st.done && st.flush_pending() {
                        st.spawn_redaction_audit_if_needed();
                        st.spawn_borderline_topic_audit_if_needed();
                    }
                    st.done = true;
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(guarded_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn test_upstream_handler(
    State(state): State<AppState>,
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

    if let Err(ssrf_msg) =
        crate::ssrf::validate_upstream_url(raw_base, &live_cfg.upstream_allowed_hosts).await
    {
        return Json(json!({
            "ok": false,
            "message": ssrf_msg,
        }));
    }

    let probe_url = build_upstream_endpoint(raw_base, "models");
    let start = std::time::Instant::now();
    let mut req = proxy_http_client(&live_cfg.upstream_allowed_hosts)
        .get(&probe_url)
        .timeout(Duration::from_millis(live_cfg.upstream_timeout_ms.min(8000)));
    if let Some(auth_val) = resolve_upstream_auth(&headers, &live_cfg) {
        req = req.header(header::AUTHORIZATION, auth_val);
    }

    match req.send().await {
        Ok(resp) => {
            if !resp.status().is_success() {
                state.telemetry.inc_upstream_error();
            }
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            let status = resp.status().as_u16();
            Json(json!({
                "ok": resp.status().is_success(),
                "status_code": status,
                "target_url": probe_url,
                "latency_ms": latency_ms,
                "message": if resp.status().is_success() {
                    format!("Upstream reachable (HTTP {})", status)
                } else {
                    format!("Upstream responded with HTTP {}", status)
                },
            }))
        }
        Err(err) => {
            state.telemetry.inc_upstream_error();
            tracing::warn!("Upstream LLM connection test failed: {}", err);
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
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let live_cfg = state.current_config();
    let raw_base_url = match require_upstream_base_url(&live_cfg) {
        Ok(url) => url,
        Err(resp) => return *resp,
    };

    if let Err(ssrf_msg) =
        crate::ssrf::validate_upstream_url(raw_base_url, &live_cfg.upstream_allowed_hosts).await
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "message": ssrf_msg,
                    "type": "invalid_request_error",
                    "code": "upstream_forbidden"
                }
            })),
        )
            .into_response();
    }

    let upstream_url = build_upstream_endpoint(raw_base_url, "models");
    let mut req_builder = proxy_http_client(&live_cfg.upstream_allowed_hosts)
        .get(&upstream_url)
        .timeout(Duration::from_millis(live_cfg.upstream_timeout_ms));

    if let Some(auth_val) = resolve_upstream_auth(&headers, &live_cfg) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth_val);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            state.telemetry.inc_upstream_error();
            return upstream_unreachable_response(err);
        }
    };

    if !upstream_resp.status().is_success() {
        state.telemetry.inc_upstream_error();
        return relay_upstream_error(upstream_resp).await;
    }

    let max_bytes = live_cfg.max_upstream_response_bytes.max(1024);
    let body_bytes = match read_bounded_bytes(upstream_resp, max_bytes).await {
        Ok(b) => b,
        Err(msg) => {
            state.telemetry.inc_upstream_error();
            return bad_gateway_response(msg, "upstream_response_too_large");
        }
    };

    match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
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

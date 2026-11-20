use crate::api::AppState;
use crate::config::Config;
use crate::engine::dlp::{self, DlpScanResult};
use crate::engine::pipeline::InspectionPipeline;
use crate::models::{
    ChatMessage, DlpMode, InspectRequest, OutputInspectRequest, RiskProfile, ToolCallPayload,
    Verdict,
};
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::{Stream, StreamExt};
use serde_json::json;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

static PROXY_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn proxy_http_client() -> &'static reqwest::Client {
    PROXY_HTTP_CLIENT.get_or_init(reqwest::Client::new)
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Merge OpenAI-style `user` field and proxy headers (`x-session-id`, `x-forwarded-for`,
/// `x-real-ip`) into `payload.metadata` when missing so `SessionTracker` can track proxy chats.
fn build_proxy_metadata(headers: &HeaderMap, payload: &serde_json::Value) -> Option<serde_json::Value> {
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
        && let Some(ip) = header_str(headers, "x-forwarded-for")
            .and_then(|raw| raw.split(',').next().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
            .or_else(|| header_str(headers, "x-real-ip"))
    {
        map.insert("source_ip".to_string(), serde_json::Value::String(ip));
    }

    if map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(map))
    }
}

fn build_upstream_endpoint(base: &str, suffix: &str) -> String {
    let trimmed = base
        .trim()
        .trim_end_matches('/')
        .trim_end_matches("/chat/completions")
        .trim_end_matches("/v1");
    format!("{}/v1/{}", trimmed, suffix.trim_start_matches('/'))
}

fn resolve_upstream_auth(headers: &HeaderMap, config: &Config) -> Option<String> {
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

    if config.firewall_api_key.is_some() {
        configured
    } else {
        incoming.or(configured)
    }
}

fn extract_openai_text_content(val: &serde_json::Value) -> String {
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

fn rewrite_openai_messages_redactions(
    payload: &mut serde_json::Value,
    redacted_msgs: &[ChatMessage],
) {
    let Some(arr) = payload.get_mut("messages").and_then(|v| v.as_array_mut()) else {
        return;
    };
    for (msg_val, scrubbed) in arr.iter_mut().zip(redacted_msgs.iter()) {
        let Some(obj) = msg_val.as_object_mut() else {
            continue;
        };
        if let Some(orig_val) = obj.get("content")
            && matches!(
                orig_val,
                serde_json::Value::String(_) | serde_json::Value::Array(_)
            )
            && extract_openai_text_content(orig_val) != scrubbed.content
        {
            obj.insert(
                "content".to_string(),
                serde_json::Value::String(scrubbed.content.clone()),
            );
        }
    }
}

fn append_bounded_tail(buf: &mut String, addition: &str, max_bytes: usize) {
    buf.push_str(addition);
    if buf.len() > max_bytes {
        let mut start = buf.len() - max_bytes;
        while start < buf.len() && !buf.is_char_boundary(start) {
            start += 1;
        }
        buf.drain(..start);
    }
}

fn build_sse_choice_frame(
    template: Option<&serde_json::Value>,
    delta: serde_json::Value,
    finish_reason: serde_json::Value,
) -> Bytes {
    let id = template
        .and_then(|t| t.get("id").cloned())
        .unwrap_or_else(|| json!("chatcmpl-ai-firewall"));
    let created = template
        .and_then(|t| t.get("created").cloned())
        .unwrap_or_else(|| json!(chrono::Utc::now().timestamp()));
    let model = template
        .and_then(|t| t.get("model").cloned())
        .unwrap_or_else(|| json!("ai-firewall-proxy"));
    let frame = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": delta,
            "finish_reason": finish_reason
        }]
    });
    Bytes::from(format!("data: {}\n\n", frame))
}

fn build_sse_chunk_frame(template: Option<&serde_json::Value>, content: &str) -> Bytes {
    build_sse_choice_frame(
        template,
        json!({ "content": content }),
        serde_json::Value::Null,
    )
}

fn build_sse_filter_termination(template: Option<&serde_json::Value>) -> [Bytes; 2] {
    [
        build_sse_choice_frame(template, json!({}), json!("content_filter")),
        Bytes::from_static(b"data: [DONE]\n\n"),
    ]
}

fn find_safe_redacted_cut(text: &str, hold_bytes: usize) -> usize {
    if text.len() <= hold_bytes {
        return 0;
    }
    let mut cut = text.len() - hold_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    // Never bisect a `[REDACTED:...]` tag across chunks.
    if let Some(tag_start) = text[..cut].rfind("[REDACTED:")
        && !text[tag_start..cut].contains(']')
    {
        cut = tag_start;
    }
    cut
}

struct SseProxyState {
    upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    raw_line_buf: Vec<u8>,
    pending_delta: String,
    history_tail: String,
    last_template: Option<serde_json::Value>,
    queued_frames: VecDeque<Bytes>,
    done: bool,
    pipeline: Arc<InspectionPipeline>,
    profile: RiskProfile,
    effective_dlp_mode: DlpMode,
    system_prompt: Option<String>,
    canary_tokens: Option<Vec<String>>,
}

impl SseProxyState {
    fn scan_unmuted_guards(&self, text: &str) -> (DlpScanResult, bool, bool) {
        let guards_off = self.profile.is_guards_off();
        let run_dlp = self.effective_dlp_mode != DlpMode::Off;
        let (dlp_res, mut guard_signals) = dlp::scan_output_guards(
            text,
            &self.profile,
            run_dlp,
            self.system_prompt.as_deref(),
            self.canary_tokens.as_deref(),
        );
        guard_signals.retain(|s| !self.profile.muted_rule_ids.contains(&s.rule_id));
        let dlp_hit = dlp_res.changed
            && dlp_res
                .signals
                .iter()
                .any(|s| !self.profile.muted_rule_ids.contains(&s.rule_id));
        let should_block = !guards_off
            && (!guard_signals.is_empty()
                || (self.effective_dlp_mode == DlpMode::Block && dlp_hit));
        (dlp_res, dlp_hit, should_block)
    }

    fn flush_pending(&mut self) -> bool {
        if self.pending_delta.is_empty() {
            return true;
        }
        let guards_off = self.profile.is_guards_off();
        let (dlp_res, dlp_hit, should_block) = self.scan_unmuted_guards(&self.pending_delta);

        if should_block {
            let blocked_text = std::mem::take(&mut self.pending_delta);
            self.queue_termination_and_audit(blocked_text);
            return false;
        }

        let to_emit = if !guards_off && self.effective_dlp_mode == DlpMode::Redact && dlp_hit {
            dlp_res.redacted_text
        } else {
            std::mem::take(&mut self.pending_delta)
        };
        self.pending_delta.clear();
        if !to_emit.is_empty() {
            let frame = build_sse_chunk_frame(self.last_template.as_ref(), &to_emit);
            self.queued_frames.push_back(frame);
        }
        true
    }

    fn queue_termination_and_audit(&mut self, tail_snapshot: String) {
        for frame in build_sse_filter_termination(self.last_template.as_ref()) {
            self.queued_frames.push_back(frame);
        }
        self.done = true;

        // Record blocked streaming output event asynchronously for audit trail visibility.
        let pipeline = self.pipeline.clone();
        let profile_name = Some(self.profile.name.clone());
        let dlp_mode = Some(self.effective_dlp_mode);
        let system_prompt = self.system_prompt.clone();
        let canary_tokens = self.canary_tokens.clone();
        tokio::spawn(async move {
            let _ = pipeline
                .inspect_output(OutputInspectRequest {
                    text: tail_snapshot,
                    profile: profile_name,
                    dlp_mode,
                    system_prompt,
                    canary_tokens,
                    metadata: None,
                })
                .await;
        });
    }

    fn process_sse_line(&mut self, line: &str) {
        if self.done {
            return;
        }
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            return;
        }
        let Some(rest) = line.strip_prefix("data:") else {
            self.queued_frames
                .push_back(Bytes::from(format!("{}\n", line)));
            return;
        };
        let data = rest.trim();
        if data == "[DONE]" {
            if self.flush_pending() {
                self.queued_frames
                    .push_back(Bytes::from_static(b"data: [DONE]\n\n"));
                self.done = true;
            }
            return;
        }

        let Ok(chunk_json) = serde_json::from_str::<serde_json::Value>(data) else {
            self.queued_frames
                .push_back(Bytes::from(format!("data: {}\n\n", data)));
            return;
        };

        self.last_template = Some(chunk_json.clone());
        let first_choice = chunk_json
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first());

        let finish_reason_present = first_choice
            .and_then(|c| c.get("finish_reason"))
            .is_some_and(|v| !v.is_null());

        let delta_text = first_choice
            .and_then(|c| c.get("delta"))
            .and_then(|d| d.get("content"))
            .and_then(|s| s.as_str());

        if let Some(text) = delta_text {
            append_bounded_tail(&mut self.history_tail, text, 2048);
            self.pending_delta.push_str(text);

            let (_, _, should_block) = self.scan_unmuted_guards(&self.history_tail);
            if should_block {
                self.pending_delta.clear();
                let snapshot = self.history_tail.clone();
                self.queue_termination_and_audit(snapshot);
                return;
            }

            if self.profile.is_guards_off() {
                let raw_out = std::mem::take(&mut self.pending_delta);
                if !raw_out.is_empty() {
                    self.queued_frames
                        .push_back(build_sse_chunk_frame(Some(&chunk_json), &raw_out));
                }
            } else {
                if self.effective_dlp_mode == DlpMode::Redact {
                    let dlp_res = dlp::scan_dlp(&self.pending_delta, &self.profile);
                    let unmuted_hit = dlp_res.changed
                        && dlp_res
                            .signals
                            .iter()
                            .any(|s| !self.profile.muted_rule_ids.contains(&s.rule_id));
                    if unmuted_hit {
                        self.pending_delta = dlp_res.redacted_text;
                    }
                }

                let lower_pending = self.pending_delta.to_ascii_lowercase();
                let hold_bytes = if self.pending_delta.contains("-----BEGIN ")
                    && !self.pending_delta.contains("-----END ")
                {
                    4096
                } else if (lower_pending.contains("<script") && !lower_pending.contains("</script>"))
                    || (lower_pending.contains("<iframe") && !lower_pending.contains("</iframe>"))
                    || (self.pending_delta.contains("![") && !self.pending_delta.contains(')'))
                {
                    512
                } else {
                    160
                };
                let cut = find_safe_redacted_cut(&self.pending_delta, hold_bytes);
                if cut > 0 {
                    let emit_prefix: String = self.pending_delta.drain(..cut).collect();
                    self.queued_frames
                        .push_back(build_sse_chunk_frame(Some(&chunk_json), &emit_prefix));
                }
            }

            if finish_reason_present && self.flush_pending() {
                let mut finish_frame = chunk_json.clone();
                if let Some(choices) = finish_frame
                    .get_mut("choices")
                    .and_then(|c| c.as_array_mut())
                {
                    for choice in choices {
                        if let Some(obj) = choice.as_object_mut() {
                            obj.insert("delta".to_string(), json!({}));
                        }
                    }
                }
                self.queued_frames
                    .push_back(Bytes::from(format!("data: {}\n\n", finish_frame)));
            }
            return;
        }

        if finish_reason_present && !self.flush_pending() {
            return;
        }
        self.queued_frames
            .push_back(Bytes::from(format!("data: {}\n\n", chunk_json)));
    }
}

/// Returns the trimmed upstream base URL or a 503 OpenAI-style error response if unset.
fn require_upstream_base_url(cfg: &Config) -> Result<&str, Response> {
    cfg.upstream_llm_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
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
                .into_response()
        })
}

fn upstream_unreachable_response(err: impl std::fmt::Display) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "error": {
                "message": format!("Upstream LLM request failed: {}", err),
                "type": "upstream_error",
                "code": "upstream_unreachable"
            }
        })),
    )
        .into_response()
}

async fn relay_upstream_error(upstream_resp: reqwest::Response) -> Response {
    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body_text = upstream_resp.text().await.unwrap_or_default();
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body_text) {
        return (status, Json(parsed)).into_response();
    }
    (status, body_text).into_response()
}

pub async fn chat_completions_proxy_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut payload): Json<serde_json::Value>,
) -> Response {
    let live_cfg = state.current_config();
    let raw_base_url = match require_upstream_base_url(&live_cfg) {
        Ok(url) => url,
        Err(resp) => return resp,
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

    let tool_calls = payload
        .get("tool_calls")
        .and_then(|v| serde_json::from_value::<Vec<ToolCallPayload>>(v.clone()).ok());

    let metadata = build_proxy_metadata(&headers, &payload);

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
    };

    let inbound = state.pipeline.inspect(inspect_req).await;
    if inbound.verdict == Verdict::Blocked {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "message": "Inbound request blocked by Prompt Firewall",
                    "type": "firewall_blocked",
                    "code": "prompt_blocked",
                    "event_id": inbound.event_id,
                    "primary_category": inbound.primary_category,
                    "matched_signals": inbound.matched_signals
                }
            })),
        )
            .into_response();
    }

    if inbound.verdict == Verdict::Redacted
        && let Some(ref scrubbed_msgs) = inbound.redacted_messages
    {
        rewrite_openai_messages_redactions(&mut payload, scrubbed_msgs);
    }

    let upstream_url = build_upstream_endpoint(raw_base_url, "chat/completions");
    let mut req_builder = proxy_http_client()
        .post(&upstream_url)
        .timeout(Duration::from_millis(live_cfg.upstream_timeout_ms))
        .json(&payload);

    if let Some(auth_val) = resolve_upstream_auth(&headers, &live_cfg) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth_val);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => return upstream_unreachable_response(err),
    };

    let upstream_status = upstream_resp.status();
    if !upstream_status.is_success() {
        return relay_upstream_error(upstream_resp).await;
    }

    let resolved_profile = profile_header
        .as_deref()
        .and_then(|p| state.db.get_profile(p).ok().flatten())
        .unwrap_or_else(|| {
            state
                .db
                .get_active_profile()
                .unwrap_or_else(|_| RiskProfile::default_preset())
        });
    let effective_dlp_mode = dlp_mode_override.unwrap_or(resolved_profile.dlp_mode);

    if !is_stream {
        let mut upstream_json = match upstream_resp.json::<serde_json::Value>().await {
            Ok(v) => v,
            Err(err) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "error": {
                            "message": format!("Invalid upstream JSON response: {}", err),
                            "type": "upstream_error",
                            "code": "invalid_upstream_json"
                        }
                    })),
                )
                    .into_response();
            }
        };

        if let Some(choices) = upstream_json
            .get_mut("choices")
            .and_then(|c| c.as_array_mut())
        {
            for choice in choices {
                let maybe_content = choice
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(|c| c.as_str())
                    .map(str::to_string)
                    .or_else(|| choice.get("text").and_then(|t| t.as_str()).map(str::to_string));

                let Some(text) = maybe_content else {
                    continue;
                };
                if text.trim().is_empty() {
                    continue;
                }

                let out_res = state
                    .pipeline
                    .inspect_output(OutputInspectRequest {
                        text,
                        profile: profile_header.clone(),
                        dlp_mode: dlp_mode_override,
                        system_prompt: system_prompt.clone(),
                        canary_tokens: canary_tokens.clone(),
                        metadata: None,
                    })
                    .await;

                if out_res.verdict == Verdict::Blocked {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "error": {
                                "message": "Assistant output blocked by Prompt Firewall",
                                "type": "firewall_blocked",
                                "code": "output_blocked",
                                "event_id": out_res.event_id,
                                "primary_category": out_res.primary_category,
                                "matched_signals": out_res.matched_signals
                            }
                        })),
                    )
                        .into_response();
                }

                if out_res.verdict == Verdict::Redacted
                    && let Some(redacted) = out_res.redacted_text
                {
                    if let Some(msg_obj) = choice.get_mut("message").and_then(|m| m.as_object_mut())
                    {
                        msg_obj.insert(
                            "content".to_string(),
                            serde_json::Value::String(redacted),
                        );
                    } else if let Some(choice_obj) = choice.as_object_mut() {
                        choice_obj.insert("text".to_string(), serde_json::Value::String(redacted));
                    }
                }
            }
        }

        return (StatusCode::OK, Json(upstream_json)).into_response();
    }

    let sse_state = SseProxyState {
        upstream: Box::pin(upstream_resp.bytes_stream()),
        raw_line_buf: Vec::new(),
        pending_delta: String::new(),
        history_tail: String::new(),
        last_template: None,
        queued_frames: VecDeque::new(),
        done: false,
        pipeline: state.pipeline.clone(),
        profile: resolved_profile,
        effective_dlp_mode,
        system_prompt,
        canary_tokens,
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
                        let line_bytes: Vec<u8> = st.raw_line_buf.drain(..=nl_pos).collect();
                        let line = String::from_utf8_lossy(&line_bytes[..line_bytes.len() - 1]);
                        st.process_sse_line(&line);
                    }
                }
                Some(Err(_)) | None => {
                    if !st.raw_line_buf.is_empty() {
                        let rem = std::mem::take(&mut st.raw_line_buf);
                        let line = String::from_utf8_lossy(&rem);
                        st.process_sse_line(&line);
                    }
                    let _ = st.flush_pending();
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

    let probe_url = build_upstream_endpoint(raw_base, "models");
    let start = std::time::Instant::now();
    let mut req = proxy_http_client()
        .get(&probe_url)
        .timeout(Duration::from_millis(live_cfg.upstream_timeout_ms.min(8000)));
    if let Some(auth_val) = resolve_upstream_auth(&headers, &live_cfg) {
        req = req.header(header::AUTHORIZATION, auth_val);
    }

    match req.send().await {
        Ok(resp) => {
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
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            Json(json!({
                "ok": false,
                "target_url": probe_url,
                "latency_ms": latency_ms,
                "message": format!("Connection failed: {}", err),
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
        Err(resp) => return resp,
    };

    let upstream_url = build_upstream_endpoint(raw_base_url, "models");
    let mut req_builder = proxy_http_client()
        .get(&upstream_url)
        .timeout(Duration::from_millis(live_cfg.upstream_timeout_ms));

    if let Some(auth_val) = resolve_upstream_auth(&headers, &live_cfg) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth_val);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => return upstream_unreachable_response(err),
    };

    if !upstream_resp.status().is_success() {
        return relay_upstream_error(upstream_resp).await;
    }

    match upstream_resp.json::<serde_json::Value>().await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "error": {
                    "message": format!("Invalid JSON response from upstream LLM: {}", err),
                    "type": "upstream_error",
                    "code": "invalid_upstream_response"
                }
            })),
        )
            .into_response(),
    }
}

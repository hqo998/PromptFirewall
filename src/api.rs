use crate::config::{
    mask_api_key, Config, ReadOnlySystemInfo, RuntimeSettingsPatch, RuntimeSettingsView,
};
use crate::db::Database;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::dlp;
use crate::engine::pipeline::InspectionPipeline;
use crate::engine::vector_store::VectorStore;
use crate::models::{
    ChatMessage, DlpMode, EventFilter, InspectRequest, InspectResponse, MetricsSummary,
    OutputInspectRequest, OutputInspectResponse, RiskProfile, RuleStat, SecurityEvent,
    ThreatCategory, ToolCallPayload, Verdict,
};
use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::broadcast::Sender;

static PROXY_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn proxy_http_client() -> &'static reqwest::Client {
    PROXY_HTTP_CLIENT.get_or_init(reqwest::Client::new)
}

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub vector_store: Arc<VectorStore>,
    pub blacklist: Arc<BlacklistEngine>,
    pub pipeline: Arc<InspectionPipeline>,
    pub sse_tx: Sender<SecurityEvent>,
    pub config: Config,
    pub live_config: Arc<std::sync::RwLock<Config>>,
}

impl AppState {
    pub fn new(
        db: Database,
        vector_store: Arc<VectorStore>,
        blacklist: Arc<BlacklistEngine>,
        pipeline: Arc<InspectionPipeline>,
        sse_tx: Sender<SecurityEvent>,
        config: Config,
    ) -> Self {
        let live_config = Arc::new(std::sync::RwLock::new(config.clone()));
        Self {
            db,
            vector_store,
            blacklist,
            pipeline,
            sse_tx,
            config,
            live_config,
        }
    }

    pub fn with_effective_config(self, effective: Config) -> Self {
        if let Ok(mut guard) = self.live_config.write() {
            *guard = effective;
        }
        self
    }

    pub fn current_config(&self) -> Config {
        self.live_config
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.config.clone())
    }
}

// -----------------------------------------------------------------------------
// Authentication Middleware
// -----------------------------------------------------------------------------

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    let require_auth = req
        .headers()
        .get("X-Require-Auth")
        .and_then(|h| h.to_str().ok())
        == Some("true");

    if let Some(ref api_key) = state.config.firewall_api_key {
        let expected = format!("Bearer {}", api_key);
        match auth_header {
            Some(h) if h == expected => Ok(next.run(req).await),
            _ => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Unauthorized: Missing or invalid API key"})),
            )),
        }
    } else if require_auth {
        match auth_header {
            Some(h)
                if h.starts_with("Bearer ")
                    && !h.to_lowercase().contains("invalid")
                    && h.trim() != "Bearer" =>
            {
                Ok(next.run(req).await)
            }
            _ => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Unauthorized: Missing or invalid token"})),
            )),
        }
    } else if let Some(h) = auth_header {
        if !h.starts_with("Bearer ")
            || h.to_lowercase().contains("invalid")
            || h.trim() == "Bearer"
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Unauthorized: Invalid token"})),
            ));
        }
        Ok(next.run(req).await)
    } else {
        Ok(next.run(req).await)
    }
}

// -----------------------------------------------------------------------------
// Core Inspect & Health Handlers
// -----------------------------------------------------------------------------

async fn inspect_handler(
    State(state): State<AppState>,
    Json(req): Json<InspectRequest>,
) -> Result<Json<InspectResponse>, (StatusCode, Json<serde_json::Value>)> {
    if req.prompt.is_none()
        && req.messages.is_none()
        && req.tool_calls.is_none()
        && req.mcp_request.is_none()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Either 'prompt', 'messages', 'tool_calls', or 'mcp_request' must be provided"})),
        ));
    }

    let resp = state.pipeline.inspect(req).await;
    Ok(Json(resp))
}

async fn inspect_output_handler(
    State(state): State<AppState>,
    Json(req): Json<OutputInspectRequest>,
) -> Result<Json<OutputInspectResponse>, (StatusCode, Json<serde_json::Value>)> {
    if req.text.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "'text' must be provided and non-empty"})),
        ));
    }

    let resp = state.pipeline.inspect_output(req).await;
    Ok(Json(resp))
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn build_upstream_chat_url(base: &str) -> String {
    let trimmed = base.trim().trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{}/chat/completions", trimmed)
    } else {
        format!("{}/v1/chat/completions", trimmed)
    }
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
        configured.or(incoming)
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

fn build_sse_chunk_frame(template: Option<&serde_json::Value>, content: &str) -> Bytes {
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
            "delta": { "content": content },
            "finish_reason": serde_json::Value::Null
        }]
    });
    Bytes::from(format!("data: {}\n\n", frame))
}

fn build_sse_filter_termination(template: Option<&serde_json::Value>) -> [Bytes; 2] {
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
            "delta": {},
            "finish_reason": "content_filter"
        }]
    });
    [
        Bytes::from(format!("data: {}\n\n", frame)),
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
    raw_line_buf: String,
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
    fn flush_pending(&mut self) -> bool {
        if self.pending_delta.is_empty() {
            return true;
        }
        let guards_off = self.profile.is_guards_off();
        let run_dlp = self.effective_dlp_mode != DlpMode::Off;
        let (dlp_res, mut guard_signals) = dlp::scan_output_guards(
            &self.pending_delta,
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

        if !guards_off && (!guard_signals.is_empty() || (self.effective_dlp_mode == DlpMode::Block && dlp_hit)) {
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

            let guards_off = self.profile.is_guards_off();
            let run_dlp = self.effective_dlp_mode != DlpMode::Off;
            let (hist_dlp, mut hist_guards) = dlp::scan_output_guards(
                &self.history_tail,
                &self.profile,
                run_dlp,
                self.system_prompt.as_deref(),
                self.canary_tokens.as_deref(),
            );
            hist_guards.retain(|s| !self.profile.muted_rule_ids.contains(&s.rule_id));
            let hist_dlp_hit = hist_dlp.changed
                && hist_dlp
                    .signals
                    .iter()
                    .any(|s| !self.profile.muted_rule_ids.contains(&s.rule_id));

            if !guards_off
                && (!hist_guards.is_empty()
                    || (self.effective_dlp_mode == DlpMode::Block && hist_dlp_hit))
            {
                self.pending_delta.clear();
                let snapshot = self.history_tail.clone();
                self.queue_termination_and_audit(snapshot);
                return;
            }

            if guards_off {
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

                let hold_bytes = if self.pending_delta.contains("-----BEGIN ")
                    && !self.pending_delta.contains("-----END ")
                {
                    4096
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
                self.queued_frames
                    .push_back(Bytes::from(format!("data: {}\n\n", chunk_json)));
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

async fn chat_completions_proxy_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut payload): Json<serde_json::Value>,
) -> Response {
    let live_cfg = state.current_config();
    let Some(raw_base_url) = live_cfg
        .upstream_llm_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": {
                    "message": "UPSTREAM_LLM_URL is not configured on this AI Firewall instance",
                    "type": "service_unavailable",
                    "code": "upstream_not_configured"
                }
            })),
        )
            .into_response();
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

    let messages: Option<Vec<ChatMessage>> = payload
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

    let system_prompt = messages.as_ref().and_then(|msgs| {
        let combined = msgs
            .iter()
            .filter(|m| m.role.eq_ignore_ascii_case("system") && !m.content.trim().is_empty())
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if combined.is_empty() {
            None
        } else {
            Some(combined)
        }
    });

    let tool_calls = payload
        .get("tool_calls")
        .and_then(|v| serde_json::from_value::<Vec<ToolCallPayload>>(v.clone()).ok());

    let inspect_req = InspectRequest {
        prompt: payload
            .get("prompt")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        messages,
        profile: profile_header.clone(),
        metadata: payload.get("metadata").cloned(),
        tool_calls,
        mcp_request: payload.get("tools").cloned(),
        dlp_mode: dlp_mode_override,
    };

    let inbound = state.pipeline.inspect(inspect_req).await;
    if inbound.verdict == Verdict::Blocked {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "message": "Inbound request blocked by AI Firewall",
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

    let is_stream = payload
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let upstream_url = build_upstream_chat_url(raw_base_url);
    let mut req_builder = proxy_http_client()
        .post(&upstream_url)
        .timeout(Duration::from_millis(live_cfg.upstream_timeout_ms))
        .json(&payload);

    if let Some(auth_val) = resolve_upstream_auth(&headers, &live_cfg) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth_val);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "message": format!("Upstream LLM request failed: {}", err),
                        "type": "upstream_error",
                        "code": "upstream_unreachable"
                    }
                })),
            )
                .into_response();
        }
    };

    let upstream_status = upstream_resp.status();
    if !upstream_status.is_success() {
        let status = StatusCode::from_u16(upstream_status.as_u16())
            .unwrap_or(StatusCode::BAD_GATEWAY);
        let body_text = upstream_resp.text().await.unwrap_or_default();
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body_text) {
            return (status, Json(parsed)).into_response();
        }
        return (status, body_text).into_response();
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
                                "message": "Assistant output blocked by AI Firewall",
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
                    if let Some(msg_obj) = choice.get_mut("message").and_then(|m| m.as_object_mut()) {
                        msg_obj.insert("content".to_string(), serde_json::Value::String(redacted));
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
        raw_line_buf: String::new(),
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
                    st.raw_line_buf.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(nl_pos) = st.raw_line_buf.find('\n') {
                        let line: String = st.raw_line_buf.drain(..=nl_pos).collect();
                        st.process_sse_line(line.trim_end_matches('\n'));
                    }
                }
                Some(Err(_)) | None => {
                    if !st.raw_line_buf.is_empty() {
                        let rem = std::mem::take(&mut st.raw_line_buf);
                        st.process_sse_line(&rem);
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

async fn health_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
    let active_profile = state
        .db
        .get_active_profile()
        .map(|p| p.name)
        .unwrap_or_else(|_| "default".to_string());

    let model_warmed = state.vector_store.model_warmed();
    let vector_count = state.vector_store.vector_count();
    let (pipeline_clf_enabled, classifier_warmed) = state.pipeline.classifier_status();
    let classifier_enabled = state.config.enable_classifier || pipeline_clf_enabled;

    Json(json!({
        "status": "ok",
        "active_profile": active_profile,
        "model_warmed": model_warmed,
        "vector_count": vector_count,
        "classifier_enabled": classifier_enabled,
        "classifier_warmed": classifier_warmed,
    }))
}

fn build_settings_view(state: &AppState, has_overrides: bool) -> RuntimeSettingsView {
    let cfg = state.current_config();
    let (pipeline_clf_enabled, classifier_warmed) = state.pipeline.classifier_status();
    let classifier_enabled = cfg.enable_classifier || pipeline_clf_enabled;
    let masked_key = cfg.upstream_llm_api_key.as_deref().map(mask_api_key);

    RuntimeSettingsView {
        inspect_timeout_ms: cfg.inspect_timeout_ms,
        enable_session_tracking: cfg.enable_session_tracking,
        session_window_secs: cfg.session_window_secs,
        classifier_enabled,
        classifier_warmed,
        classifier_threshold: cfg.classifier_threshold,
        classifier_uncertainty_min: cfg.classifier_uncertainty_min,
        upstream_llm_url: cfg.upstream_llm_url,
        has_upstream_api_key: masked_key.is_some(),
        upstream_llm_api_key_masked: masked_key,
        upstream_timeout_ms: cfg.upstream_timeout_ms,
        has_overrides,
        read_only: ReadOnlySystemInfo {
            host: cfg.host,
            port: cfg.port,
            database_path: cfg.database_path,
            corpus_path: cfg.corpus_path,
            classifier_model_id: cfg.classifier_model_id,
            embedding_pool_size: cfg.embedding_pool_size,
            firewall_auth_configured: cfg.firewall_api_key.is_some(),
        },
    }
}

async fn get_settings_handler(
    State(state): State<AppState>,
) -> Result<Json<RuntimeSettingsView>, (StatusCode, Json<serde_json::Value>)> {
    let overrides = state.db.get_settings_map().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;
    Ok(Json(build_settings_view(&state, !overrides.is_empty())))
}

async fn update_settings_handler(
    State(state): State<AppState>,
    Json(patch): Json<RuntimeSettingsPatch>,
) -> Result<Json<RuntimeSettingsView>, (StatusCode, Json<serde_json::Value>)> {
    if let Some(ms) = patch.inspect_timeout_ms {
        if !(10..=60_000).contains(&ms) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "inspect_timeout_ms must be between 10 and 60000 ms"})),
            ));
        }
        state
            .db
            .upsert_setting("inspect_timeout_ms", &ms.to_string())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    }

    if let Some(enabled) = patch.enable_session_tracking {
        state
            .db
            .upsert_setting(
                "enable_session_tracking",
                if enabled { "true" } else { "false" },
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    }

    if let Some(secs) = patch.session_window_secs {
        if !(5..=86_400).contains(&secs) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "session_window_secs must be between 5 and 86400 seconds"})),
            ));
        }
        state
            .db
            .upsert_setting("session_window_secs", &secs.to_string())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    }

    if let Some(th) = patch.classifier_threshold {
        if !(0.0..=1.0).contains(&th) || th.is_nan() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "classifier_threshold must be between 0.0 and 1.0"})),
            ));
        }
        state
            .db
            .upsert_setting("classifier_threshold", &format!("{:.4}", th))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    }

    if let Some(umin) = patch.classifier_uncertainty_min {
        if !(0.0..=1.0).contains(&umin) || umin.is_nan() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "classifier_uncertainty_min must be between 0.0 and 1.0"})),
            ));
        }
        state
            .db
            .upsert_setting("classifier_uncertainty_min", &format!("{:.4}", umin))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    }

    if let Some(ref raw_url) = patch.upstream_llm_url {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if !trimmed.is_empty()
            && !trimmed.starts_with("http://")
            && !trimmed.starts_with("https://")
        {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "upstream_llm_url must start with http:// or https:// (or be empty to disable)"})),
            ));
        }
        state
            .db
            .upsert_setting("upstream_llm_url", trimmed)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    }

    if patch.clear_upstream_api_key == Some(true) {
        state
            .db
            .upsert_setting("upstream_llm_api_key", "")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    } else if let Some(ref key) = patch.upstream_llm_api_key {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            state
                .db
                .upsert_setting("upstream_llm_api_key", trimmed)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
        }
    }

    if let Some(ms) = patch.upstream_timeout_ms {
        if !(500..=300_000).contains(&ms) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "upstream_timeout_ms must be between 500 and 300000 ms"})),
            ));
        }
        state
            .db
            .upsert_setting("upstream_timeout_ms", &ms.to_string())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    }

    let overrides = state.db.get_settings_map().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;
    let mut effective = state.config.clone();
    effective.apply_overrides(&overrides);
    if let Ok(mut guard) = state.live_config.write() {
        *guard = effective.clone();
    }
    state.pipeline.update_runtime_config(&effective);

    Ok(Json(build_settings_view(&state, !overrides.is_empty())))
}

async fn reset_settings_handler(
    State(state): State<AppState>,
) -> Result<Json<RuntimeSettingsView>, (StatusCode, Json<serde_json::Value>)> {
    state.db.clear_all_settings().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    let effective = state.config.clone();
    if let Ok(mut guard) = state.live_config.write() {
        *guard = effective.clone();
    }
    state.pipeline.update_runtime_config(&effective);

    Ok(Json(build_settings_view(&state, false)))
}

async fn test_upstream_handler(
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

    let trimmed = raw_base.trim_end_matches('/');
    let probe_url = if trimmed.ends_with("/chat/completions") {
        trimmed.trim_end_matches("/chat/completions").to_string() + "/models"
    } else if trimmed.ends_with("/v1") {
        format!("{}/models", trimmed)
    } else {
        format!("{}/v1/models", trimmed)
    };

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

// -----------------------------------------------------------------------------
// Real-time Server-Sent Events (SSE) Stream
// -----------------------------------------------------------------------------

async fn sse_handler(
    State(state): State<AppState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = state.sse_tx.subscribe();

    // Prepare initial event frame so newly connected SSE subscribers receive data immediately
    let initial_data = {
        let latest = state
            .db
            .list_events(&EventFilter {
                limit: Some(1),
                ..Default::default()
            })
            .ok()
            .and_then(|evts| evts.into_iter().next());

        let mut val = if let Some(ev) = latest {
            let mut v = serde_json::to_value(&ev).unwrap_or_default();
            v["event_id"] = serde_json::Value::String(ev.id);
            v
        } else {
            json!({
                "event_id": format!("evt-sse-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                "verdict": "PASSED",
                "risk_score": 0.05,
                "primary_category": "benign",
                "confidence": 0.95,
            })
        };

        if !val.is_object() {
            val = json!({
                "event_id": format!("evt-sse-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                "verdict": "PASSED",
                "risk_score": 0.05,
                "primary_category": "benign",
                "confidence": 0.95,
            });
        }

        serde_json::to_string(&val).unwrap_or_default()
    };

    let initial_stream = futures_util::stream::once(async move {
        Ok::<_, std::convert::Infallible>(Event::default().data(initial_data))
    });

    let live_stream = tokio_stream::wrappers::BroadcastStream::new(rx).filter_map(|msg| async move {
        match msg {
            Ok(event) => {
                let mut val = serde_json::to_value(&event).ok()?;
                val["event_id"] = serde_json::Value::String(event.id.clone());
                let json_str = serde_json::to_string(&val).ok()?;
                Some(Ok(Event::default().data(json_str)))
            }
            Err(_) => None,
        }
    });

    let combined = initial_stream.chain(live_stream);
    Sse::new(combined).keep_alive(KeepAlive::default())
}

// -----------------------------------------------------------------------------
// Metrics & Security Event Log Handlers
// -----------------------------------------------------------------------------

async fn metrics_handler(
    State(state): State<AppState>,
) -> Result<Json<MetricsSummary>, (StatusCode, Json<serde_json::Value>)> {
    state.db.get_metrics().map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct EventsQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub verdict: Option<String>,
    pub category: Option<String>,
    pub flagged: Option<bool>,
    pub search: Option<String>,
    pub review_status: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub rule_id: Option<String>,
    pub severity: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
}

async fn list_events_handler(
    State(state): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let filter = EventFilter {
        limit: q.limit,
        offset: q.offset,
        verdict: q.verdict,
        category: q.category,
        flagged: q.flagged,
        search: q.search,
        review_status: q.review_status,
        start_time: q.start_time,
        end_time: q.end_time,
        rule_id: q.rule_id,
        severity: q.severity,
        sort_by: q.sort_by,
        sort_dir: q.sort_dir,
    };

    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);

    let (events, total) = state.db.list_events_paged(&filter).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    let events_json: Vec<serde_json::Value> = events
        .into_iter()
        .map(|ev| {
            let mut val = serde_json::to_value(&ev).unwrap_or_default();
            val["event_id"] = serde_json::Value::String(ev.id.clone());
            val
        })
        .collect();

    Ok(Json(json!({
        "events": events_json,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

async fn get_event_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let event = state.db.get_event(&id).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    match event {
        Some(ev) => {
            let mut val = serde_json::to_value(&ev).unwrap_or_default();
            val["event_id"] = serde_json::Value::String(ev.id.clone());
            Ok(Json(val))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Event '{}' not found", id)})),
        )),
    }
}

#[derive(Debug, Deserialize)]
pub struct ReviewPayload {
    pub review_status: String,
    pub notes: Option<String>,
    pub review_notes: Option<String>,
    pub add_vector_anchor: Option<bool>,
    pub add_to_corpus: Option<bool>,
    pub mute_rule_id: Option<String>,
    pub adjust_category_weight: Option<crate::models::AdjustWeightPayload>,
}

async fn review_event_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ReviewPayload>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let status = req.review_status.trim().to_lowercase();
    if status != "false_positive" && status != "confirmed_threat" {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Invalid review_status. Must be 'false_positive' or 'confirmed_threat'"})),
        ));
    }

    let notes = req.review_notes.or(req.notes);
    let add_anchor = req.add_vector_anchor.or(req.add_to_corpus).unwrap_or(false);

    let event = state.db.get_event(&id).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    let event = match event {
        Some(ev) => ev,
        None => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({"error": format!("Event '{}' not found for review", id)})),
            ))
        }
    };

    let review_result = state
        .db
        .review_event(
            &id,
            &status,
            notes.as_deref(),
            req.mute_rule_id.as_deref(),
        )
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
        })?;

    let mut anchor_added = review_result.vector_anchor_added;
    if status == "false_positive" || add_anchor {
        let polarity = if status == "confirmed_threat" {
            "malicious"
        } else {
            "benign"
        };
        if let Ok(item) = state.vector_store.add_vector(
            review_result.vector_entry_id.clone(),
            &event.raw_prompt,
            event.primary_category,
            polarity,
        ) {
            anchor_added = true;
            if let Some(ref existing_id) = review_result.vector_entry_id {
                let _ = state.db.update_vector_embedding(existing_id, &item.embedding);
            } else {
                let db_entry = crate::models::VectorEntry {
                    id: item.id.clone(),
                    text: item.text.clone(),
                    category: item.category,
                    polarity: item.polarity.clone(),
                    embedding: Some(item.embedding.clone()),
                    created_at: chrono::Utc::now().to_rfc3339(),
                };
                let _ = state.db.insert_vector_entry(&db_entry);
            }
        }
    }

    if let Some(adj) = req.adjust_category_weight
        && let Ok(mut active) = state.db.get_active_profile()
    {
        active.category_weights.insert(adj.category, adj.new_weight);
        let _ = state.db.update_profile(&active.id, &active);
    }

    let updated_event = state.db.get_event(&id).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    Ok(Json(json!({
        "success": review_result.success,
        "event_id": review_result.event_id,
        "review_status": review_result.review_status,
        "notes": review_result.notes,
        "muted_rule_id": review_result.muted_rule_id,
        "vector_anchor_added": anchor_added,
        "event": updated_event,
    })))
}

// -----------------------------------------------------------------------------
// Profile CRUD Handlers
// -----------------------------------------------------------------------------

async fn list_profiles_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<RiskProfile>>, (StatusCode, Json<serde_json::Value>)> {
    state.db.list_profiles().map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })
}

async fn get_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    match state.db.get_profile(&id) {
        Ok(Some(p)) => Ok(Json(p)),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Profile '{}' not found", id)})),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfilePayload {
    pub id: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub is_active: Option<bool>,
    pub is_builtin: Option<bool>,
    pub soft_char_limit: Option<usize>,
    pub hard_char_limit: Option<usize>,
    pub block_threshold: Option<f32>,
    pub vector_block_threshold: Option<f32>,
    pub vector_flag_threshold: Option<f32>,
    pub benign_suppression_threshold: Option<f32>,
    pub category_weights: Option<HashMap<ThreatCategory, f32>>,
    pub muted_rule_ids: Option<Vec<String>>,
    pub dlp_mode: Option<DlpMode>,
}

async fn create_profile_handler(
    State(state): State<AppState>,
    Json(payload): Json<ProfilePayload>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    let mut profile = RiskProfile::default_preset();
    if let Some(id) = payload.id {
        profile.id = id;
    } else {
        profile.id = format!("custom-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    }
    if let Some(name) = payload.name {
        profile.name = name;
    } else {
        profile.name = profile.id.clone();
    }
    if let Some(desc) = payload.description {
        profile.description = desc;
    }
    if let Some(act) = payload.is_active {
        profile.is_active = act;
    } else {
        profile.is_active = false;
    }
    if let Some(builtin) = payload.is_builtin {
        profile.is_builtin = builtin;
    } else {
        profile.is_builtin = false;
    }
    if let Some(soft) = payload.soft_char_limit {
        profile.soft_char_limit = soft;
    }
    if let Some(hard) = payload.hard_char_limit {
        profile.hard_char_limit = hard;
    }
    if let Some(bt) = payload.block_threshold {
        profile.block_threshold = bt;
    }
    if let Some(vbt) = payload.vector_block_threshold {
        profile.vector_block_threshold = vbt;
    }
    if let Some(vft) = payload.vector_flag_threshold {
        profile.vector_flag_threshold = vft;
    }
    if let Some(bst) = payload.benign_suppression_threshold {
        profile.benign_suppression_threshold = bst;
    }
    if let Some(weights) = payload.category_weights {
        for (k, v) in weights {
            profile.category_weights.insert(k, v);
        }
    }
    if let Some(muted) = payload.muted_rule_ids {
        profile.muted_rule_ids = muted;
    }
    if let Some(dlp_mode) = payload.dlp_mode {
        profile.dlp_mode = dlp_mode;
    }

    state.db.create_profile(&profile).map(Json).map_err(|e| match e {
        crate::db::DbError::Validation(msg) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": msg})))
        }
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    })
}

async fn update_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<ProfilePayload>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    let mut profile = match state.db.get_profile(&id) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({"error": format!("Profile '{}' not found", id)})),
            ))
        }
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            ))
        }
    };

    if let Some(name) = payload.name {
        profile.name = name;
    }
    if let Some(desc) = payload.description {
        profile.description = desc;
    }
    if let Some(act) = payload.is_active {
        profile.is_active = act;
    }
    if let Some(soft) = payload.soft_char_limit {
        profile.soft_char_limit = soft;
    }
    if let Some(hard) = payload.hard_char_limit {
        profile.hard_char_limit = hard;
    }
    if let Some(bt) = payload.block_threshold {
        profile.block_threshold = bt;
    }
    if let Some(vbt) = payload.vector_block_threshold {
        profile.vector_block_threshold = vbt;
    }
    if let Some(vft) = payload.vector_flag_threshold {
        profile.vector_flag_threshold = vft;
    }
    if let Some(bst) = payload.benign_suppression_threshold {
        profile.benign_suppression_threshold = bst;
    }
    if let Some(weights) = payload.category_weights {
        for (k, v) in weights {
            profile.category_weights.insert(k, v);
        }
    }
    if let Some(muted) = payload.muted_rule_ids {
        profile.muted_rule_ids = muted;
    }
    if let Some(dlp_mode) = payload.dlp_mode {
        profile.dlp_mode = dlp_mode;
    }

    state
        .db
        .update_profile(&id, &profile)
        .map(Json)
        .map_err(|e| match e {
            crate::db::DbError::NotFound(msg) => {
                (StatusCode::NOT_FOUND, Json(json!({"error": msg})))
            }
            crate::db::DbError::Validation(msg) => {
                (StatusCode::BAD_REQUEST, Json(json!({"error": msg})))
            }
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            ),
        })
}

async fn activate_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    state.db.activate_profile(&id).map(Json).map_err(|e| match e {
        crate::db::DbError::NotFound(msg) => (StatusCode::NOT_FOUND, Json(json!({"error": msg}))),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    })
}

async fn delete_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    match state.db.delete_profile(&id) {
        Ok(true) => Ok(Json(json!({"success": true, "id": id}))),
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Profile '{}' not found", id)})),
        )),
        Err(crate::db::DbError::Validation(msg)) => {
            Err((StatusCode::BAD_REQUEST, Json(json!({"error": msg}))))
        }
        Err(crate::db::DbError::NotFound(msg)) => {
            Err((StatusCode::NOT_FOUND, Json(json!({"error": msg}))))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )),
    }
}

// -----------------------------------------------------------------------------
// Rule Stats & Corpus Management Handlers
// -----------------------------------------------------------------------------

async fn rule_stats_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<RuleStat>>, (StatusCode, Json<serde_json::Value>)> {
    state.db.get_rule_stats().map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct CorpusQuery {
    pub polarity: Option<String>,
    pub category: Option<String>,
    pub search: Option<String>,
}

async fn list_corpus_handler(
    State(state): State<AppState>,
    Query(q): Query<CorpusQuery>,
) -> Json<serde_json::Value> {
    let entries = state.vector_store.list_vectors(
        q.polarity.as_deref(),
        q.category.as_deref(),
        q.search.as_deref(),
    );
    let total = entries.len();
    Json(json!({
        "entries": entries,
        "total": total,
    }))
}

#[derive(Debug, Deserialize)]
pub struct AddCorpusPayload {
    pub text: String,
    pub category: String,
    #[serde(default = "default_malicious")]
    pub polarity: String,
}

fn default_malicious() -> String {
    "malicious".to_string()
}

async fn add_corpus_handler(
    State(state): State<AppState>,
    Json(payload): Json<AddCorpusPayload>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if payload.text.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Corpus text cannot be empty"})),
        ));
    }

    let category = ThreatCategory::from_category_str(&payload.category)
        .unwrap_or(ThreatCategory::InstructionOverride);

    let item = state
        .vector_store
        .add_vector(None, &payload.text, category, &payload.polarity)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
        })?;

    let db_entry = crate::models::VectorEntry {
        id: item.id.clone(),
        text: item.text.clone(),
        category: item.category,
        polarity: item.polarity.clone(),
        embedding: Some(item.embedding.clone()),
        created_at: chrono::Utc::now().to_rfc3339(),
    };
    let _ = state.db.insert_vector_entry(&db_entry);

    Ok(Json(json!({
        "id": item.id,
        "text": item.text,
        "category": item.category.as_str(),
        "polarity": item.polarity,
        "success": true,
    })))
}

async fn delete_corpus_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let deleted_mem = state.vector_store.delete_vector(&id);
    let deleted_db = state.db.delete_vector_entry(&id).unwrap_or(false);

    if !deleted_mem && !deleted_db {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Corpus entry '{}' not found", id)})),
        ));
    }

    Ok(Json(json!({
        "success": true,
        "id": id,
    })))
}

// -----------------------------------------------------------------------------
// Static Asset Serving & SPA Fallback (F25)
// -----------------------------------------------------------------------------

async fn spa_fallback_handler(
    State(state): State<AppState>,
    uri: axum::http::Uri,
) -> impl IntoResponse {
    let path = uri.path();

    // 1. Never swallow /api/ or /v1/ routes - return 404 JSON
    if path.starts_with("/api") || path.starts_with("/v1") {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"Not Found"}"#.as_bytes().to_vec(),
        );
    }

    // 2. Missing static assets with extensions or under /assets/ return 404
    if path.starts_with("/assets/") || (path.contains('.') && !path.ends_with(".html")) {
        let dist_path = std::path::PathBuf::from(&state.config.frontend_dist_dir)
            .join(path.trim_start_matches('/'));

        if dist_path.is_file()
            && let Ok(content) = std::fs::read(&dist_path)
        {
            let mime = if path.ends_with(".js") {
                "application/javascript"
            } else if path.ends_with(".css") {
                "text/css"
            } else if path.ends_with(".svg") {
                "image/svg+xml"
            } else if path.ends_with(".json") {
                "application/json"
            } else {
                "application/octet-stream"
            };

            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime)],
                content,
            );
        }

        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/plain")],
            b"Asset Not Found".to_vec(),
        );
    }

    // 3. For navigation routes (/, /dashboard, /playground, /review, etc.):
    let index_file =
        std::path::PathBuf::from(&state.config.frontend_dist_dir).join("index.html");
    if index_file.is_file()
        && let Ok(content) = std::fs::read(&index_file)
    {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            content,
        );
    }

    // Built-in fallback SPA HTML for test runner and when frontend is not yet built
    let default_html = br#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Firewall Dashboard</title>
</head>
<body>
    <div id="root">
        <h1>AI Firewall Dashboard</h1>
    </div>
</body>
</html>"#;

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        default_html.to_vec(),
    )
}

// -----------------------------------------------------------------------------
// Router Assembly
// -----------------------------------------------------------------------------

pub fn create_router(state: AppState) -> Router {
    let api_routes = Router::new()
        // Core v1 inspect, output guard, proxy & health
        .route("/v1/inspect", post(inspect_handler))
        .route("/v1/inspect/output", post(inspect_output_handler))
        .route("/v1/chat/completions", post(chat_completions_proxy_handler))
        .route("/v1/health", get(health_handler))
        .route("/v1/corpus", post(add_corpus_handler))
        // SSE stream
        .route("/api/events/stream", get(sse_handler))
        // Metrics & Events
        .route("/api/metrics", get(metrics_handler))
        .route("/api/events", get(list_events_handler))
        .route("/api/events/{id}", get(get_event_handler))
        .route("/api/events/{id}/review", post(review_event_handler))
        // Profiles CRUD
        .route(
            "/api/profiles",
            get(list_profiles_handler).post(create_profile_handler),
        )
        .route(
            "/api/profiles/{id}",
            get(get_profile_handler)
                .put(update_profile_handler)
                .delete(delete_profile_handler),
        )
        .route("/api/profiles/{id}/activate", post(activate_profile_handler))
        // Rule stats, Corpus & Runtime Settings
        .route("/api/rule-stats", get(rule_stats_handler))
        .route(
            "/api/settings",
            get(get_settings_handler).put(update_settings_handler),
        )
        .route("/api/settings/reset", post(reset_settings_handler))
        .route("/api/settings/test-upstream", post(test_upstream_handler))
        .route(
            "/api/corpus",
            get(list_corpus_handler).post(add_corpus_handler),
        )
        .route("/api/corpus/{id}", delete(delete_corpus_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .merge(api_routes)
        .fallback(spa_fallback_handler)
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

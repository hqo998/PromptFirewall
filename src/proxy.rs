use crate::api::AppState;
use crate::config::Config;
use crate::engine::dlp::{self, DlpScanResult};
use crate::engine::pipeline::InspectionPipeline;
use crate::models::{
    ChatMessage, DlpMode, InspectRequest, InspectResponse, MatchedSignal, OutputInspectRequest,
    OutputInspectResponse, RefusalStyle, RiskProfile, ThreatCategory, ToolCallPayload,
    TopicMatchDetail, Verdict,
};
use crate::rate_limit::{PeerIp, resolve_client_ip};
use crate::telemetry::Telemetry;
use axum::{
    Extension, Json,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{Stream, StreamExt};
use serde_json::json;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const MAX_UPSTREAM_ERROR_BYTES: usize = 64 * 1024;
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
const STREAM_TAIL_BYTES: usize = 4096;

static PROXY_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn proxy_http_client() -> &'static reqwest::Client {
    PROXY_HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(16)
            .build()
            .expect("valid proxy HTTP client")
    })
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Merge OpenAI-style `user` field, `x-session-id`, and trusted-proxy-resolved client IP into
/// `payload.metadata` when missing so `SessionTracker` can track proxy chats safely.
fn build_proxy_metadata(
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

    if config.firewall_api_key.is_some() || config.firewall_admin_key.is_some() {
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
    tool_call_tail: String,
    last_template: Option<serde_json::Value>,
    queued_frames: VecDeque<Bytes>,
    done: bool,
    stream_redacted: bool,
    redacted_audit_tail: String,
    redacted_signals: Vec<MatchedSignal>,
    stream_started: Instant,
    telemetry: Arc<Telemetry>,
    pipeline: Arc<InspectionPipeline>,
    profile: RiskProfile,
    effective_dlp_mode: DlpMode,
    system_prompt: Option<String>,
    canary_tokens: Option<Vec<String>>,
    chars_since_last_topic_scan: usize,
    pending_topic_semantic_scan: bool,
    emitted_any_text: bool,
    borderline_topic_hit: Option<TopicMatchDetail>,
}

impl SseProxyState {
    fn has_unmuted_dlp(&self, dlp_res: &DlpScanResult) -> bool {
        dlp_res.changed
            && dlp_res
                .signals
                .iter()
                .any(|s| !self.profile.muted_rule_ids.contains(&s.rule_id))
    }

    fn record_redacted_hit(&mut self, dlp_res: &DlpScanResult) {
        self.stream_redacted = true;
        append_bounded_tail(
            &mut self.redacted_audit_tail,
            &dlp_res.redacted_text,
            STREAM_TAIL_BYTES,
        );
        for sig in &dlp_res.signals {
            if !self.profile.muted_rule_ids.contains(&sig.rule_id)
                && !self
                    .redacted_signals
                    .iter()
                    .any(|existing| existing.rule_id == sig.rule_id)
            {
                self.redacted_signals.push(sig.clone());
            }
        }
    }

    fn spawn_redaction_audit_if_needed(&mut self) {
        if !self.stream_redacted {
            return;
        }
        self.stream_redacted = false;
        self.telemetry.inc_sse_redaction();
        let pipeline = self.pipeline.clone();
        let text = std::mem::take(&mut self.redacted_audit_tail);
        let profile = self.profile.clone();
        let signals = std::mem::take(&mut self.redacted_signals);
        let latency_ms = self.stream_started.elapsed().as_secs_f64() * 1000.0;
        tokio::spawn(async move {
            pipeline
                .record_output_redaction_event(text, &profile, signals, latency_ms)
                .await;
        });
    }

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
        let dlp_hit = self.has_unmuted_dlp(&dlp_res);
        let should_block = !guards_off
            && (!guard_signals.is_empty()
                || (self.effective_dlp_mode == DlpMode::Block && dlp_hit));
        (dlp_res, dlp_hit, should_block)
    }

    fn inspect_tool_call_obj(
        &mut self,
        fn_obj: &mut serde_json::Map<String, serde_json::Value>,
    ) -> bool {
        let name = fn_obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_default();
        if !name.is_empty() {
            append_bounded_tail(&mut self.tool_call_tail, &name, STREAM_TAIL_BYTES);
        }

        let args = fn_obj
            .get("arguments")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_default();
        if !args.is_empty() {
            append_bounded_tail(&mut self.tool_call_tail, &args, STREAM_TAIL_BYTES);
        }

        if name.is_empty() && args.is_empty() {
            return true;
        }

        let (_, _, should_block) = self.scan_unmuted_guards(&self.tool_call_tail);
        if should_block {
            let snapshot = self.tool_call_tail.clone();
            self.pending_delta.clear();
            self.queue_termination_and_audit(snapshot, None);
            return false;
        }

        if !self.profile.is_guards_off()
            && self.effective_dlp_mode == DlpMode::Redact
            && !args.is_empty()
        {
            let dlp_res = dlp::scan_dlp(&args, &self.profile);
            if self.has_unmuted_dlp(&dlp_res) {
                self.record_redacted_hit(&dlp_res);
                fn_obj.insert(
                    "arguments".to_string(),
                    serde_json::Value::String(dlp_res.redacted_text),
                );
            }
        }

        true
    }

    fn push_content_chunk(&mut self, template: Option<&serde_json::Value>, content: &str) {
        if !content.is_empty() {
            self.emitted_any_text = true;
            self.queued_frames
                .push_back(build_sse_chunk_frame(template, content));
        }
    }

    fn flush_pending(&mut self) -> bool {
        if self.pending_delta.is_empty() {
            return true;
        }
        let guards_off = self.profile.is_guards_off();
        let (dlp_res, dlp_hit, should_block) = self.scan_unmuted_guards(&self.pending_delta);

        if should_block {
            let blocked_text = std::mem::take(&mut self.pending_delta);
            self.queue_termination_and_audit(blocked_text, None);
            return false;
        }

        let to_emit = if !guards_off && self.effective_dlp_mode == DlpMode::Redact && dlp_hit {
            self.record_redacted_hit(&dlp_res);
            dlp_res.redacted_text
        } else {
            std::mem::take(&mut self.pending_delta)
        };
        self.pending_delta.clear();
        if !to_emit.is_empty() {
            let template = self.last_template.clone();
            self.push_content_chunk(template.as_ref(), &to_emit);
        }
        true
    }

    fn spawn_borderline_topic_audit_if_needed(&mut self) {
        if self.borderline_topic_hit.take().is_none() || self.history_tail.trim().is_empty() {
            return;
        }
        let pipeline = self.pipeline.clone();
        let tail_snapshot = self.history_tail.clone();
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
                    skip_judge: false,
                })
                .await;
        });
    }

    fn queue_termination_and_audit(
        &mut self,
        tail_snapshot: String,
        topic_refusal: Option<String>,
    ) {
        self.stream_redacted = false;
        self.borderline_topic_hit = None;
        self.telemetry.inc_sse_block();
        if let Some(refusal) = topic_refusal
            && self.profile.topic_policy.refusal_style == RefusalStyle::AssistantMessage
            && !refusal.trim().is_empty()
        {
            let text_chunk = if self.emitted_any_text {
                format!("\n\n{}", refusal)
            } else {
                refusal
            };
            self.queued_frames
                .push_back(build_sse_chunk_frame(self.last_template.as_ref(), &text_chunk));
        }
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
                    skip_judge: true,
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
                self.spawn_redaction_audit_if_needed();
                self.spawn_borderline_topic_audit_if_needed();
                self.queued_frames
                    .push_back(Bytes::from_static(b"data: [DONE]\n\n"));
                self.done = true;
            }
            return;
        }

        let Ok(mut chunk_json) = serde_json::from_str::<serde_json::Value>(data) else {
            self.queued_frames
                .push_back(Bytes::from(format!("data: {}\n\n", data)));
            return;
        };

        self.last_template = Some(chunk_json.clone());

        // Inspect assistant `delta.tool_calls` and `delta.function_call` when present
        if let Some(choices) = chunk_json
            .get_mut("choices")
            .and_then(|c| c.as_array_mut())
            && let Some(delta_obj) = choices
                .first_mut()
                .and_then(|c| c.get_mut("delta"))
                .and_then(|d| d.as_object_mut())
        {
            let mut tc_indices_ok = true;
            if let Some(tool_calls) = delta_obj
                .get_mut("tool_calls")
                .and_then(|t| t.as_array_mut())
            {
                for tc in tool_calls.iter_mut() {
                    if let Some(fn_obj) =
                        tc.get_mut("function").and_then(|f| f.as_object_mut())
                        && !self.inspect_tool_call_obj(fn_obj)
                    {
                        tc_indices_ok = false;
                        break;
                    }
                }
            }
            if !tc_indices_ok {
                return;
            }
            if let Some(fn_obj) = delta_obj
                .get_mut("function_call")
                .and_then(|f| f.as_object_mut())
                && !self.inspect_tool_call_obj(fn_obj)
            {
                return;
            }
        }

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
            .and_then(|s| s.as_str())
            .map(str::to_string);

        if let Some(text) = delta_text {
            append_bounded_tail(&mut self.history_tail, &text, 2048);
            self.pending_delta.push_str(&text);
            self.chars_since_last_topic_scan = self
                .chars_since_last_topic_scan
                .saturating_add(text.len());

            let (_, _, should_block) = self.scan_unmuted_guards(&self.history_tail);
            if should_block {
                self.pending_delta.clear();
                let snapshot = self.history_tail.clone();
                self.queue_termination_and_audit(snapshot, None);
                return;
            }

            if self.profile.topic_policy.enabled
                && !self.profile.topic_policy.restricted_topic_ids.is_empty()
            {
                let boundary_hit = self.chars_since_last_topic_scan >= 60
                    || text.contains(['.', '!', '?', '\n'])
                    || finish_reason_present;
                if boundary_hit {
                    let kw_hit = self
                        .pipeline
                        .topic_index()
                        .check_output_keywords_fast(&self.history_tail, &self.profile);
                    if kw_hit.blocked {
                        self.pending_delta.clear();
                        let snapshot = self.history_tail.clone();
                        self.queue_termination_and_audit(snapshot, kw_hit.refusal_message);
                        return;
                    }
                }
                if self.chars_since_last_topic_scan >= 200
                    || (finish_reason_present && self.chars_since_last_topic_scan > 0)
                {
                    self.chars_since_last_topic_scan = 0;
                    self.pending_topic_semantic_scan = true;
                }
            }

            if self.profile.is_guards_off() {
                let raw_out = std::mem::take(&mut self.pending_delta);
                if !raw_out.is_empty() {
                    self.emitted_any_text = true;
                    self.queued_frames
                        .push_back(build_sse_chunk_frame(Some(&chunk_json), &raw_out));
                }
            } else {
                if self.effective_dlp_mode == DlpMode::Redact {
                    let dlp_res = dlp::scan_dlp(&self.pending_delta, &self.profile);
                    if self.has_unmuted_dlp(&dlp_res) {
                        self.record_redacted_hit(&dlp_res);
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
                    self.emitted_any_text = true;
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

/// Read an upstream HTTP response body up to `max_bytes`, aborting cleanly on oversized payloads.
async fn read_bounded_bytes(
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
fn require_upstream_base_url(cfg: &Config) -> Result<&str, Box<Response>> {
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

fn upstream_unreachable_response(err: impl std::fmt::Display) -> Response {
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

fn bad_gateway_response(message: &str, code: &str) -> Response {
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

async fn maybe_run_sse_topic_scan(st: &mut SseProxyState) -> bool {
    if !st.pending_topic_semantic_scan || st.done {
        return false;
    }
    st.pending_topic_semantic_scan = false;
    let pipeline = st.pipeline.clone();
    let tail = st.history_tail.clone();
    let scan_tail = tail.clone();
    let prof = st.profile.clone();
    let hit = tokio::task::spawn_blocking(move || {
        pipeline
            .topic_index()
            .evaluate_output_embeddings(&scan_tail, &prof, pipeline.vector_store())
    })
    .await
    .unwrap_or_default();
    if hit.blocked {
        st.pending_delta.clear();
        st.queue_termination_and_audit(tail, hit.refusal_message);
        return true;
    }
    if hit.borderline && st.borderline_topic_hit.is_none() {
        st.borderline_topic_hit = hit.detail;
    }
    false
}

async fn resolve_request_profile(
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
    policy: &crate::models::TopicPolicy,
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

fn build_synthetic_refusal_response(
    inbound: &InspectResponse,
    policy: &crate::models::TopicPolicy,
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
    hdrs.insert("x-firewall-action", header::HeaderValue::from_static("topic_refusal"));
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
async fn inspect_and_redact_text_slot(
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

async fn relay_upstream_error(upstream_resp: reqwest::Response) -> Response {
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

pub async fn chat_completions_proxy_handler(
    State(state): State<AppState>,
    peer_ip: Option<Extension<PeerIp>>,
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
    let mut req = proxy_http_client()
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
    let mut req_builder = proxy_http_client()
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

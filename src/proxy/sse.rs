use crate::engine::dlp::{self, DlpScanResult};
use crate::engine::pipeline::InspectionPipeline;
use crate::models::{
    DlpMode, MatchedSignal, OutputInspectRequest, RefusalStyle, RiskProfile, TopicMatchDetail,
};
use crate::telemetry::Telemetry;
use axum::body::Bytes;
use futures_util::Stream;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

pub(super) const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
const STREAM_TAIL_BYTES: usize = 4096;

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

pub(super) fn build_sse_choice_frame(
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
    // Never bisect a `[REDACTED:...]` tag across chunks, but cap holdback to avoid
    // unbounded `pending_delta` growth if an unclosed `[REDACTED:` appears literally.
    if let Some(tag_start) = text[..cut].rfind("[REDACTED:")
        && !text[tag_start..cut].contains(']')
        && cut - tag_start <= 64
    {
        cut = tag_start;
    }
    cut
}

pub(super) struct SseProxyState {
    pub(super) upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    pub(super) raw_line_buf: Vec<u8>,
    pub(super) pending_delta: String,
    pub(super) pending_tool_args: HashMap<String, String>,
    pub(super) history_tail: String,
    pub(super) tool_call_tail: String,
    pub(super) last_template: Option<serde_json::Value>,
    pub(super) queued_frames: VecDeque<Bytes>,
    pub(super) done: bool,
    pub(super) stream_redacted: bool,
    pub(super) redacted_audit_tail: String,
    pub(super) redacted_signals: Vec<MatchedSignal>,
    pub(super) stream_started: Instant,
    pub(super) telemetry: Arc<Telemetry>,
    pub(super) pipeline: Arc<InspectionPipeline>,
    pub(super) profile: RiskProfile,
    pub(super) effective_dlp_mode: DlpMode,
    pub(super) system_prompt: Option<String>,
    pub(super) canary_tokens: Option<Vec<String>>,
    pub(super) chars_since_last_topic_scan: usize,
    pub(super) pending_topic_semantic_scan: bool,
    pub(super) emitted_any_text: bool,
    pub(super) borderline_topic_hit: Option<TopicMatchDetail>,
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

    pub(super) fn spawn_redaction_audit_if_needed(&mut self) {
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
        tc_key: &str,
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
            self.pending_tool_args.clear();
            self.queue_termination_and_audit(snapshot, None);
            return false;
        }

        if !self.profile.is_guards_off()
            && self.effective_dlp_mode == DlpMode::Redact
            && !args.is_empty()
        {
            let mut buf = self.pending_tool_args.remove(tc_key).unwrap_or_default();
            buf.push_str(&args);
            let dlp_res = dlp::scan_dlp(&buf, &self.profile);
            if self.has_unmuted_dlp(&dlp_res) {
                self.record_redacted_hit(&dlp_res);
                buf = dlp_res.redacted_text;
            }
            let cut = find_safe_redacted_cut(&buf, 160);
            let emit_prefix: String = if cut > 0 {
                buf.drain(..cut).collect()
            } else {
                String::new()
            };
            if !buf.is_empty() {
                self.pending_tool_args.insert(tc_key.to_string(), buf);
            }
            fn_obj.insert(
                "arguments".to_string(),
                serde_json::Value::String(emit_prefix),
            );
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

    pub(super) fn flush_pending(&mut self) -> bool {
        let guards_off = self.profile.is_guards_off();

        if !self.pending_tool_args.is_empty() {
            let pending_tools = std::mem::take(&mut self.pending_tool_args);
            for (tc_key, buf) in pending_tools {
                if buf.is_empty() {
                    continue;
                }
                let (dlp_res, dlp_hit, should_block) = self.scan_unmuted_guards(&buf);
                if should_block {
                    self.pending_delta.clear();
                    self.queue_termination_and_audit(buf, None);
                    return false;
                }
                let to_emit = if !guards_off && self.effective_dlp_mode == DlpMode::Redact && dlp_hit
                {
                    self.record_redacted_hit(&dlp_res);
                    dlp_res.redacted_text
                } else {
                    buf
                };
                if !to_emit.is_empty() {
                    let delta = if tc_key == "fc" {
                        json!({ "function_call": { "arguments": to_emit } })
                    } else {
                        let idx: usize = tc_key
                            .strip_prefix("tc:")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        json!({ "tool_calls": [{ "index": idx, "function": { "arguments": to_emit } }] })
                    };
                    let template = self.last_template.clone();
                    self.queued_frames.push_back(build_sse_choice_frame(
                        template.as_ref(),
                        delta,
                        serde_json::Value::Null,
                    ));
                }
            }
        }

        if self.pending_delta.is_empty() {
            return true;
        }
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

    pub(super) fn spawn_borderline_topic_audit_if_needed(&mut self) {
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

    pub(super) fn queue_termination_and_audit(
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

    pub(super) fn process_sse_line(&mut self, line: &str) {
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
            if self.profile.is_guards_off() {
                self.queued_frames
                    .push_back(Bytes::from(format!("data: {}\n\n", data)));
            } else {
                let (_, _, should_block) = self.scan_unmuted_guards(data);
                if should_block {
                    self.pending_delta.clear();
                    self.pending_tool_args.clear();
                    self.queue_termination_and_audit(data.to_string(), None);
                } else {
                    tracing::warn!("Dropped unexpected non-JSON SSE data line while output guardrails active");
                }
            }
            return;
        };

        self.last_template = Some(chunk_json.clone());

        // Inspect assistant `delta.tool_calls`, `delta.function_call`, `reasoning_content`, and `refusal` across ALL choices
        if let Some(choices) = chunk_json
            .get_mut("choices")
            .and_then(|c| c.as_array_mut())
        {
            for (choice_idx, choice) in choices.iter_mut().enumerate() {
                let Some(delta_obj) = choice.get_mut("delta").and_then(|d| d.as_object_mut())
                else {
                    continue;
                };
                if let Some(tool_calls) = delta_obj
                    .get_mut("tool_calls")
                    .and_then(|t| t.as_array_mut())
                {
                    for (tc_pos, tc) in tool_calls.iter_mut().enumerate() {
                        let tc_idx = tc
                            .get("index")
                            .and_then(|v| v.as_u64())
                            .map(|v| v as usize)
                            .unwrap_or(tc_pos);
                        let tc_key = format!("tc:{}", tc_idx);
                        if let Some(fn_obj) =
                            tc.get_mut("function").and_then(|f| f.as_object_mut())
                            && !self.inspect_tool_call_obj(&tc_key, fn_obj)
                        {
                            return;
                        }
                    }
                }
                if let Some(fn_obj) = delta_obj
                    .get_mut("function_call")
                    .and_then(|f| f.as_object_mut())
                    && !self.inspect_tool_call_obj("fc", fn_obj)
                {
                    return;
                }
                for extra_key in ["reasoning_content", "refusal"] {
                    if let Some(extra_text) = delta_obj
                        .get(extra_key)
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        && !extra_text.is_empty()
                    {
                        append_bounded_tail(&mut self.history_tail, &extra_text, 2048);
                        let (dlp_res, dlp_hit, should_block) =
                            self.scan_unmuted_guards(&self.history_tail);
                        if should_block {
                            self.pending_delta.clear();
                            self.pending_tool_args.clear();
                            let snapshot = self.history_tail.clone();
                            self.queue_termination_and_audit(snapshot, None);
                            return;
                        }
                        if !self.profile.is_guards_off()
                            && self.effective_dlp_mode == DlpMode::Redact
                            && dlp_hit
                        {
                            let single_res = dlp::scan_dlp(&extra_text, &self.profile);
                            if self.has_unmuted_dlp(&single_res) {
                                self.record_redacted_hit(&single_res);
                                delta_obj.insert(
                                    extra_key.to_string(),
                                    serde_json::Value::String(single_res.redacted_text),
                                );
                            }
                        } else {
                            let _ = dlp_res;
                        }
                    }
                }
                if choice_idx > 0
                    && let Some(extra_content) = delta_obj
                        .get("content")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                    && !extra_content.is_empty()
                {
                    append_bounded_tail(&mut self.history_tail, &extra_content, 2048);
                    let (_, _, should_block) = self.scan_unmuted_guards(&self.history_tail);
                    if should_block {
                        self.pending_delta.clear();
                        self.pending_tool_args.clear();
                        let snapshot = self.history_tail.clone();
                        self.queue_termination_and_audit(snapshot, None);
                        return;
                    }
                    if !self.profile.is_guards_off() && self.effective_dlp_mode == DlpMode::Redact {
                        let single_res = dlp::scan_dlp(&extra_content, &self.profile);
                        if self.has_unmuted_dlp(&single_res) {
                            self.record_redacted_hit(&single_res);
                            delta_obj.insert(
                                "content".to_string(),
                                serde_json::Value::String(single_res.redacted_text),
                            );
                        }
                    }
                }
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

pub(super) async fn maybe_run_sse_topic_scan(st: &mut SseProxyState) -> bool {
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
        // Discard unyielded content frames queued by `process_sse_line` in this iteration
        // so offending text never reaches the client before the refusal/termination frame.
        st.queued_frames.clear();
        st.queue_termination_and_audit(tail, hit.refusal_message);
        return true;
    }
    if hit.borderline && st.borderline_topic_hit.is_none() {
        st.borderline_topic_hit = hit.detail;
    }
    false
}

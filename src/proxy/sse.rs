use crate::engine::dlp::{self, DlpScanResult};
use crate::engine::pipeline::InspectionPipeline;
use crate::models::{
    DlpMode, MatchedSignal, OutputInspectRequest, RefusalStyle, RiskProfile, ThreatCategory,
    TopicMatchDetail,
};
use crate::telemetry::Telemetry;
use axum::body::Bytes;
use futures_util::StreamExt;
use serde_json::json;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
const STREAM_TAIL_BYTES: usize = 4096;
const TOPIC_TAIL_BYTES: usize = 2048;
const MAX_TRACKED_TOOL_CALLS: usize = 64;
const MAX_TRACKED_CHOICES: usize = 8;

pub(super) struct SseGuardContext {
    pub(super) telemetry: Arc<Telemetry>,
    pub(super) pipeline: Arc<InspectionPipeline>,
    pub(super) profile: RiskProfile,
    pub(super) effective_dlp_mode: DlpMode,
    pub(super) system_prompt: Option<String>,
    pub(super) canary_tokens: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum StreamSlot {
    Content(usize),
    Reasoning(usize),
    Refusal(usize),
    ToolCallName { choice_idx: usize, tc_idx: usize },
    ToolCallArgs { choice_idx: usize, tc_idx: usize },
    FunctionCallName(usize),
    FunctionCallArgs(usize),
}

impl StreamSlot {
    fn choice_idx(self) -> usize {
        match self {
            Self::Content(c)
            | Self::Reasoning(c)
            | Self::Refusal(c)
            | Self::FunctionCallName(c)
            | Self::FunctionCallArgs(c) => c,
            Self::ToolCallName { choice_idx, .. } | Self::ToolCallArgs { choice_idx, .. } => {
                choice_idx
            }
        }
    }

    fn is_topic_scannable(self) -> bool {
        matches!(self, Self::Content(_) | Self::Reasoning(_))
    }

    fn is_primary_content(self) -> bool {
        matches!(self, Self::Content(_))
    }

    fn into_delta_json(self, text: &str) -> serde_json::Value {
        match self {
            Self::Content(_) => json!({ "content": text }),
            Self::Reasoning(_) => json!({ "reasoning_content": text }),
            Self::Refusal(_) => json!({ "refusal": text }),
            Self::ToolCallName { tc_idx, .. } => {
                json!({ "tool_calls": [{ "index": tc_idx, "function": { "name": text } }] })
            }
            Self::ToolCallArgs { tc_idx, .. } => {
                json!({ "tool_calls": [{ "index": tc_idx, "function": { "arguments": text } }] })
            }
            Self::FunctionCallName(_) => json!({ "function_call": { "name": text } }),
            Self::FunctionCallArgs(_) => json!({ "function_call": { "arguments": text } }),
        }
    }
}

#[derive(Default)]
struct SlotBuffer {
    pending: String,
    tail: String,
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

fn build_sse_choice_frame_for_index(
    template: Option<&serde_json::Value>,
    choice_idx: usize,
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
            "index": choice_idx,
            "delta": delta,
            "finish_reason": finish_reason
        }]
    });
    Bytes::from(format!("data: {}\n\n", frame))
}

pub(super) fn build_sse_choice_frame(
    template: Option<&serde_json::Value>,
    delta: serde_json::Value,
    finish_reason: serde_json::Value,
) -> Bytes {
    build_sse_choice_frame_for_index(template, 0, delta, finish_reason)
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
    // unbounded buffer growth if an unclosed `[REDACTED:` appears literally.
    if let Some(tag_start) = text[..cut].rfind("[REDACTED:")
        && !text[tag_start..cut].contains(']')
        && cut - tag_start <= 64
    {
        cut = tag_start;
    }
    cut
}

fn dynamic_hold_bytes(pending: &str) -> usize {
    let lower = pending.to_ascii_lowercase();
    if pending.contains("-----BEGIN ") && !pending.contains("-----END ") {
        4096
    } else if (lower.contains("<script") && !lower.contains("</script>"))
        || (lower.contains("<iframe") && !lower.contains("</iframe>"))
        || (pending.contains("![") && !pending.contains(')'))
    {
        512
    } else {
        160
    }
}

fn extract_slot_text(val: &serde_json::Value) -> String {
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
        serde_json::Value::Object(_) => serde_json::to_string(val).unwrap_or_default(),
        _ => String::new(),
    }
}

struct SseOutputGuard {
    upstream: crate::outbound::ByteStream,
    raw_line_buf: Vec<u8>,
    slot_buffers: BTreeMap<StreamSlot, SlotBuffer>,
    tracked_tool_calls: HashSet<(usize, usize)>,
    topic_tail: String,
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

impl SseOutputGuard {
    fn new(upstream: crate::outbound::ByteStream, ctx: SseGuardContext) -> Self {
        Self {
            upstream,
            raw_line_buf: Vec::new(),
            slot_buffers: BTreeMap::new(),
            tracked_tool_calls: HashSet::new(),
            topic_tail: String::new(),
            last_template: None,
            queued_frames: VecDeque::new(),
            done: false,
            stream_redacted: false,
            redacted_audit_tail: String::new(),
            redacted_signals: Vec::new(),
            stream_started: Instant::now(),
            telemetry: ctx.telemetry,
            pipeline: ctx.pipeline,
            profile: ctx.profile,
            effective_dlp_mode: ctx.effective_dlp_mode,
            system_prompt: ctx.system_prompt,
            canary_tokens: ctx.canary_tokens,
            chars_since_last_topic_scan: 0,
            pending_topic_semantic_scan: false,
            emitted_any_text: false,
            borderline_topic_hit: None,
        }
    }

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

    fn process_slot_delta(
        &mut self,
        slot: StreamSlot,
        raw_text: &str,
        finish_reason_present: bool,
    ) -> Result<String, ()> {
        let guards_off = self.profile.is_guards_off();
        let slot_tail = {
            let entry = self.slot_buffers.entry(slot).or_default();
            append_bounded_tail(&mut entry.tail, raw_text, STREAM_TAIL_BYTES);
            entry.pending.push_str(raw_text);
            entry.tail.clone()
        };

        let (_, _, should_block) = self.scan_unmuted_guards(&slot_tail);
        if should_block {
            self.queue_termination_and_audit(slot_tail, None);
            return Err(());
        }

        if slot.is_topic_scannable() {
            append_bounded_tail(&mut self.topic_tail, raw_text, TOPIC_TAIL_BYTES);
            self.chars_since_last_topic_scan = self
                .chars_since_last_topic_scan
                .saturating_add(raw_text.len());

            if self.profile.topic_policy.enabled
                && !self.profile.topic_policy.restricted_topic_ids.is_empty()
            {
                let boundary_hit = self.chars_since_last_topic_scan >= 60
                    || raw_text.contains(['.', '!', '?', '\n'])
                    || finish_reason_present;
                if boundary_hit {
                    let kw_hit = self
                        .pipeline
                        .topic_index()
                        .check_output_keywords_fast(&self.topic_tail, &self.profile);
                    if kw_hit.blocked {
                        let snapshot = self.topic_tail.clone();
                        self.queue_termination_and_audit(snapshot, kw_hit.refusal_message);
                        return Err(());
                    }
                }
                if self.chars_since_last_topic_scan >= 200
                    || (finish_reason_present && self.chars_since_last_topic_scan > 0)
                {
                    self.chars_since_last_topic_scan = 0;
                    self.pending_topic_semantic_scan = true;
                }
            }
        }

        if guards_off {
            let emitted = self
                .slot_buffers
                .get_mut(&slot)
                .map(|b| std::mem::take(&mut b.pending))
                .unwrap_or_default();
            if slot.is_primary_content() && !emitted.is_empty() {
                self.emitted_any_text = true;
            }
            return Ok(emitted);
        }

        let dlp_res_opt = if self.effective_dlp_mode == DlpMode::Redact {
            let pending_snapshot = self
                .slot_buffers
                .get(&slot)
                .map(|b| b.pending.clone())
                .unwrap_or_default();
            let dlp_res = dlp::scan_dlp(&pending_snapshot, &self.profile);
            self.has_unmuted_dlp(&dlp_res).then_some(dlp_res)
        } else {
            None
        };

        if let Some(dlp_res) = dlp_res_opt {
            self.record_redacted_hit(&dlp_res);
            if let Some(entry) = self.slot_buffers.get_mut(&slot) {
                entry.pending = dlp_res.redacted_text;
            }
        }

        let emit_prefix = if let Some(entry) = self.slot_buffers.get_mut(&slot) {
            let hold_bytes = dynamic_hold_bytes(&entry.pending);
            let cut = find_safe_redacted_cut(&entry.pending, hold_bytes);
            if cut > 0 {
                entry.pending.drain(..cut).collect()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        if slot.is_primary_content() && !emit_prefix.is_empty() {
            self.emitted_any_text = true;
        }
        Ok(emit_prefix)
    }

    fn flush_pending(&mut self) -> bool {
        let guards_off = self.profile.is_guards_off();
        let pending_slots = std::mem::take(&mut self.slot_buffers);
        let template = self.last_template.clone();

        for (slot, buf) in pending_slots {
            if buf.pending.is_empty() {
                continue;
            }
            let (dlp_res, dlp_hit, should_block) = self.scan_unmuted_guards(&buf.pending);
            if should_block {
                self.queue_termination_and_audit(buf.pending, None);
                return false;
            }
            let to_emit = if !guards_off && self.effective_dlp_mode == DlpMode::Redact && dlp_hit {
                self.record_redacted_hit(&dlp_res);
                dlp_res.redacted_text
            } else {
                buf.pending
            };
            if !to_emit.is_empty() {
                if slot.is_primary_content() {
                    self.emitted_any_text = true;
                }
                let delta = slot.into_delta_json(&to_emit);
                self.queued_frames
                    .push_back(build_sse_choice_frame_for_index(
                        template.as_ref(),
                        slot.choice_idx(),
                        delta,
                        serde_json::Value::Null,
                    ));
            }
        }
        true
    }

    fn spawn_borderline_topic_audit_if_needed(&mut self) {
        if self.borderline_topic_hit.take().is_none() || self.topic_tail.trim().is_empty() {
            return;
        }
        let pipeline = self.pipeline.clone();
        let tail_snapshot = self.topic_tail.clone();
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
        self.slot_buffers.clear();
        self.tracked_tool_calls.clear();
        self.queued_frames.clear();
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

    fn queue_explicit_block_and_audit(
        &mut self,
        reason: &str,
        category: ThreatCategory,
        rule_id: &str,
        matched_text: &str,
    ) {
        self.slot_buffers.clear();
        self.tracked_tool_calls.clear();
        self.queued_frames.clear();
        self.stream_redacted = false;
        self.borderline_topic_hit = None;
        self.telemetry.inc_sse_block();
        for frame in build_sse_filter_termination(self.last_template.as_ref()) {
            self.queued_frames.push_back(frame);
        }
        self.done = true;

        let pipeline = self.pipeline.clone();
        let profile = self.profile.clone();
        let reason_text = reason.to_string();
        let rule_id = rule_id.to_string();
        let matched = matched_text.to_string();
        let latency_ms = self.stream_started.elapsed().as_secs_f64() * 1000.0;
        tokio::spawn(async move {
            pipeline
                .record_output_block_event(
                    reason_text,
                    &profile,
                    category,
                    &rule_id,
                    &matched,
                    latency_ms,
                )
                .await;
        });
    }

    fn track_tool_slot(&mut self, choice_idx: usize, tc_idx: usize) -> bool {
        if choice_idx >= MAX_TRACKED_CHOICES {
            tracing::warn!(
                "SSE choice index {} exceeded max {}; terminating stream",
                choice_idx,
                MAX_TRACKED_CHOICES
            );
            self.queue_explicit_block_and_audit(
                "[SSE choice slot limit exceeded]",
                ThreatCategory::DataFlood,
                "OUT-SSE-TOOL-OVERFLOW",
                "sse_choice_slot_overflow",
            );
            return false;
        }
        let key = (choice_idx, tc_idx);
        if !self.tracked_tool_calls.contains(&key)
            && self.tracked_tool_calls.len() >= MAX_TRACKED_TOOL_CALLS
        {
            tracing::warn!(
                "SSE tool_calls slot count exceeded max {}; terminating stream",
                MAX_TRACKED_TOOL_CALLS
            );
            self.queue_explicit_block_and_audit(
                "[SSE tool_calls slot limit exceeded]",
                ThreatCategory::DataFlood,
                "OUT-SSE-TOOL-OVERFLOW",
                "sse_tool_slot_overflow",
            );
            return false;
        }
        self.tracked_tool_calls.insert(key);
        true
    }

    fn inspect_function_delta(
        &mut self,
        fn_obj: &mut serde_json::Map<String, serde_json::Value>,
        name_slot: StreamSlot,
        args_slot: StreamSlot,
        finish_reason_present: bool,
        had_slot_input: &mut bool,
        had_emitted_slot_text: &mut bool,
    ) -> bool {
        if let Some(name_val) = fn_obj.get("name") {
            let name_text = extract_slot_text(name_val);
            if !name_text.is_empty() {
                *had_slot_input = true;
                let Ok(emit_name) =
                    self.process_slot_delta(name_slot, &name_text, finish_reason_present)
                else {
                    return false;
                };
                if emit_name.is_empty() {
                    fn_obj.remove("name");
                } else {
                    *had_emitted_slot_text = true;
                    fn_obj.insert("name".to_string(), serde_json::Value::String(emit_name));
                }
            }
        }

        if let Some(args_val) = fn_obj.get("arguments") {
            let args_text = extract_slot_text(args_val);
            if !args_text.is_empty() {
                *had_slot_input = true;
                let Ok(emit_args) =
                    self.process_slot_delta(args_slot, &args_text, finish_reason_present)
                else {
                    return false;
                };
                if emit_args.is_empty() {
                    fn_obj.insert("arguments".to_string(), serde_json::Value::String(String::new()));
                } else {
                    *had_emitted_slot_text = true;
                    fn_obj.insert("arguments".to_string(), serde_json::Value::String(emit_args));
                }
            }
        }
        true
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
            if self.profile.is_guards_off() {
                self.queued_frames
                    .push_back(Bytes::from(format!("data: {}\n\n", data)));
            } else {
                let (_, _, should_block) = self.scan_unmuted_guards(data);
                if should_block {
                    self.queue_termination_and_audit(data.to_string(), None);
                } else {
                    tracing::warn!(
                        "Dropped unexpected non-JSON SSE data line while output guardrails active"
                    );
                }
            }
            return;
        };

        self.last_template = Some(chunk_json.clone());

        let finish_reason_present = chunk_json
            .get("choices")
            .and_then(|c| c.as_array())
            .is_some_and(|arr| {
                arr.iter().any(|c| {
                    c.get("finish_reason")
                        .is_some_and(|v| !v.is_null())
                })
            });

        let mut had_slot_input = false;
        let mut had_emitted_slot_text = false;
        let mut has_non_slot_fields = false;

        if let Some(choices) = chunk_json
            .get_mut("choices")
            .and_then(|c| c.as_array_mut())
        {
            for (arr_pos, choice) in choices.iter_mut().enumerate() {
                let choice_idx = choice
                    .get("index")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or(arr_pos);
                if choice_idx >= MAX_TRACKED_CHOICES {
                    tracing::warn!(
                        "SSE choice index {} exceeded max {}; terminating stream",
                        choice_idx,
                        MAX_TRACKED_CHOICES
                    );
                    self.queue_explicit_block_and_audit(
                        "[SSE choice slot limit exceeded]",
                        ThreatCategory::DataFlood,
                        "OUT-SSE-TOOL-OVERFLOW",
                        "sse_choice_slot_overflow",
                    );
                    return;
                }

                let Some(delta_obj) = choice.get_mut("delta").and_then(|d| d.as_object_mut())
                else {
                    continue;
                };

                if delta_obj.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "content" | "reasoning_content" | "refusal" | "tool_calls" | "function_call"
                    )
                }) {
                    has_non_slot_fields = true;
                }

                for (field_key, slot) in [
                    ("content", StreamSlot::Content(choice_idx)),
                    ("reasoning_content", StreamSlot::Reasoning(choice_idx)),
                    ("refusal", StreamSlot::Refusal(choice_idx)),
                ] {
                    if let Some(val) = delta_obj.get(field_key) {
                        let text = extract_slot_text(val);
                        if !text.is_empty() {
                            had_slot_input = true;
                            let Ok(emit_text) =
                                self.process_slot_delta(slot, &text, finish_reason_present)
                            else {
                                return;
                            };
                            if emit_text.is_empty() {
                                delta_obj.remove(field_key);
                            } else {
                                had_emitted_slot_text = true;
                                delta_obj.insert(
                                    field_key.to_string(),
                                    serde_json::Value::String(emit_text),
                                );
                            }
                        }
                    }
                }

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
                        if !self.track_tool_slot(choice_idx, tc_idx) {
                            return;
                        }
                        if tc
                            .as_object()
                            .is_some_and(|m| m.keys().any(|k| k != "index" && k != "function"))
                        {
                            has_non_slot_fields = true;
                        }
                        if let Some(fn_obj) =
                            tc.get_mut("function").and_then(|f| f.as_object_mut())
                            && !self.inspect_function_delta(
                                fn_obj,
                                StreamSlot::ToolCallName { choice_idx, tc_idx },
                                StreamSlot::ToolCallArgs { choice_idx, tc_idx },
                                finish_reason_present,
                                &mut had_slot_input,
                                &mut had_emitted_slot_text,
                            )
                        {
                            return;
                        }
                    }
                }

                if let Some(fn_obj) = delta_obj
                    .get_mut("function_call")
                    .and_then(|f| f.as_object_mut())
                    && !self.inspect_function_delta(
                        fn_obj,
                        StreamSlot::FunctionCallName(choice_idx),
                        StreamSlot::FunctionCallArgs(choice_idx),
                        finish_reason_present,
                        &mut had_slot_input,
                        &mut had_emitted_slot_text,
                    )
                {
                    return;
                }
            }
        }

        let should_emit_chunk = had_emitted_slot_text || has_non_slot_fields || !had_slot_input;

        if finish_reason_present {
            if should_emit_chunk && !self.pending_topic_semantic_scan {
                let mut pre_finish = chunk_json.clone();
                if let Some(choices) = pre_finish
                    .get_mut("choices")
                    .and_then(|c| c.as_array_mut())
                {
                    for choice in choices {
                        if let Some(obj) = choice.as_object_mut() {
                            obj.insert("finish_reason".to_string(), serde_json::Value::Null);
                        }
                    }
                }
                self.queued_frames
                    .push_back(Bytes::from(format!("data: {}\n\n", pre_finish)));
            } else if should_emit_chunk {
                // If a semantic topic scan is pending, defer chunk emission until flush_pending
                // after the semantic topic scan finishes, unless there are non-slot fields.
                if has_non_slot_fields {
                    let mut meta_chunk = chunk_json.clone();
                    if let Some(choices) = meta_chunk
                        .get_mut("choices")
                        .and_then(|c| c.as_array_mut())
                    {
                        for choice in choices {
                            if let Some(obj) = choice.as_object_mut() {
                                obj.insert("finish_reason".to_string(), serde_json::Value::Null);
                            }
                        }
                    }
                    self.queued_frames
                        .push_back(Bytes::from(format!("data: {}\n\n", meta_chunk)));
                }
            }

            if !self.flush_pending() {
                return;
            }

            let mut finish_frame = chunk_json;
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
        } else if should_emit_chunk {
            self.queued_frames
                .push_back(Bytes::from(format!("data: {}\n\n", chunk_json)));
        }
    }

    async fn maybe_run_sse_topic_scan(&mut self) -> bool {
        if !self.pending_topic_semantic_scan || self.done {
            return false;
        }
        self.pending_topic_semantic_scan = false;
        let pipeline = self.pipeline.clone();
        let tail = self.topic_tail.clone();
        let scan_tail = tail.clone();
        let prof = self.profile.clone();
        let hit = tokio::task::spawn_blocking(move || {
            pipeline
                .topic_index()
                .evaluate_output_embeddings(&scan_tail, &prof, pipeline.vector_store())
        })
        .await
        .unwrap_or_default();
        if hit.blocked {
            // Discard unyielded frames queued by `process_sse_line` in this iteration
            // so offending text never reaches the client before the refusal/termination frame.
            self.queue_termination_and_audit(tail, hit.refusal_message);
            return true;
        }
        if hit.borderline && self.borderline_topic_hit.is_none() {
            self.borderline_topic_hit = hit.detail;
        }
        false
    }
}

pub(super) fn guard_sse_stream(
    upstream: crate::outbound::ByteStream,
    ctx: SseGuardContext,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send {
    let guard = SseOutputGuard::new(upstream, ctx);
    futures_util::stream::unfold(guard, |mut st| async move {
        loop {
            if let Some(frame) = st.queued_frames.pop_front() {
                return Some((Ok::<Bytes, std::io::Error>(frame), st));
            }
            if st.done {
                return None;
            }
            match st.upstream.next().await {
                Some(Ok(chunk)) => {
                    if !chunk.contains(&b'\n')
                        && st.raw_line_buf.len().saturating_add(chunk.len()) > MAX_SSE_LINE_BYTES
                    {
                        st.raw_line_buf.clear();
                        tracing::warn!(
                            "SSE partial line buffer exceeded {} bytes limit; terminating stream",
                            MAX_SSE_LINE_BYTES
                        );
                        st.queue_explicit_block_and_audit(
                            "[oversized SSE buffer terminated]",
                            ThreatCategory::DataFlood,
                            "OUT-SSE-OVERSIZED",
                            "sse_partial_line_overflow",
                        );
                        continue;
                    }
                    if let Some(first_nl) = chunk.iter().position(|&b| b == b'\n')
                        && st.raw_line_buf.len().saturating_add(first_nl) > MAX_SSE_LINE_BYTES
                    {
                        st.raw_line_buf.clear();
                        tracing::warn!(
                            "SSE line exceeded {} bytes limit; terminating stream",
                            MAX_SSE_LINE_BYTES
                        );
                        st.queue_explicit_block_and_audit(
                            "[oversized SSE line terminated]",
                            ThreatCategory::DataFlood,
                            "OUT-SSE-OVERSIZED",
                            "sse_line_overflow",
                        );
                        continue;
                    }

                    st.raw_line_buf.extend_from_slice(&chunk);
                    while let Some(nl_pos) = st.raw_line_buf.iter().position(|&b| b == b'\n') {
                        if nl_pos > MAX_SSE_LINE_BYTES {
                            st.raw_line_buf.clear();
                            tracing::warn!(
                                "SSE line exceeded {} bytes limit; terminating stream",
                                MAX_SSE_LINE_BYTES
                            );
                            st.queue_explicit_block_and_audit(
                                "[oversized SSE line terminated]",
                                ThreatCategory::DataFlood,
                                "OUT-SSE-OVERSIZED",
                                "sse_line_overflow",
                            );
                            break;
                        }
                        let line_bytes: Vec<u8> = st.raw_line_buf.drain(..=nl_pos).collect();
                        let line = String::from_utf8_lossy(&line_bytes[..line_bytes.len() - 1]);
                        st.process_sse_line(&line);
                        if st.maybe_run_sse_topic_scan().await || st.done {
                            break;
                        }
                    }
                    if !st.done && st.raw_line_buf.len() > MAX_SSE_LINE_BYTES {
                        st.raw_line_buf.clear();
                        tracing::warn!(
                            "SSE partial line buffer exceeded {} bytes limit; terminating stream",
                            MAX_SSE_LINE_BYTES
                        );
                        st.queue_explicit_block_and_audit(
                            "[oversized SSE buffer terminated]",
                            ThreatCategory::DataFlood,
                            "OUT-SSE-OVERSIZED",
                            "sse_partial_line_overflow",
                        );
                    }
                }
                Some(Err(_)) | None => {
                    if !st.done && !st.raw_line_buf.is_empty() {
                        if st.raw_line_buf.len() > MAX_SSE_LINE_BYTES {
                            st.raw_line_buf.clear();
                            st.queue_explicit_block_and_audit(
                                "[oversized SSE buffer terminated]",
                                ThreatCategory::DataFlood,
                                "OUT-SSE-OVERSIZED",
                                "sse_partial_line_overflow",
                            );
                            continue;
                        }
                        let rem = std::mem::take(&mut st.raw_line_buf);
                        let line = String::from_utf8_lossy(&rem);
                        st.process_sse_line(&line);
                    }
                    let _ = st.maybe_run_sse_topic_scan().await;
                    if !st.done && st.flush_pending() {
                        st.spawn_redaction_audit_if_needed();
                        st.spawn_borderline_topic_audit_if_needed();
                    }
                    st.done = true;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeConfigStore;
    use crate::db::Database;
    use crate::engine::blacklist::BlacklistEngine;
    use crate::engine::vector_store::{TextEmbedder, VectorStore};
    use crate::models::{EventFilter, Verdict};
    use tokio::sync::broadcast;

    struct DummyEmbedder;
    impl TextEmbedder for DummyEmbedder {
        fn model_id(&self) -> &str {
            "dummy"
        }
        fn dimension(&self) -> usize {
            384
        }
        fn embed_batch(
            &self,
            texts: &[&str],
        ) -> crate::engine::vector_store::Result<Vec<Vec<f32>>> {
            Ok(texts.iter().map(|_| vec![0.0; 384]).collect())
        }
    }

    fn build_test_pipeline() -> (Arc<InspectionPipeline>, Database) {
        let db = Database::new(":memory:").unwrap();
        let bl = Arc::new(BlacklistEngine::new().unwrap());
        let vs = Arc::new(VectorStore::with_embedder(Arc::new(DummyEmbedder)));
        let (tx, _) = broadcast::channel(16);
        let pipeline = Arc::new(
            InspectionPipeline::new(db.clone(), bl, vs, tx, 3000).with_runtime_config(Arc::new(
                RuntimeConfigStore::from_config_infallible(crate::config::Config::default()),
            )),
        );
        (pipeline, db)
    }

    async fn collect_sse_frames(
        chunks: Vec<Result<Bytes, crate::outbound::OutboundError>>,
        ctx: SseGuardContext,
    ) -> Vec<String> {
        let upstream: crate::outbound::ByteStream = Box::pin(futures_util::stream::iter(chunks));
        let guarded = guard_sse_stream(upstream, ctx);
        futures_util::pin_mut!(guarded);
        let mut out = Vec::new();
        while let Some(item) = guarded.next().await {
            let bytes = item.unwrap();
            out.push(String::from_utf8_lossy(&bytes).into_owned());
        }
        out
    }

    #[tokio::test]
    async fn test_sse_oversized_line_records_blocked_data_flood() {
        let (pipeline, db) = build_test_pipeline();
        let profile = RiskProfile::default_preset();
        let telemetry = Arc::new(Telemetry::default());
        let ctx = SseGuardContext {
            telemetry: telemetry.clone(),
            pipeline,
            profile,
            effective_dlp_mode: DlpMode::Redact,
            system_prompt: None,
            canary_tokens: None,
        };

        let huge_payload = format!("data: {{\"text\":\"{}\"}}\n\n", "A".repeat(MAX_SSE_LINE_BYTES + 128));
        let frames = collect_sse_frames(vec![Ok(Bytes::from(huge_payload))], ctx).await;
        let combined = frames.concat();
        assert!(combined.contains("\"finish_reason\":\"content_filter\""));
        assert!(combined.contains("data: [DONE]"));
        assert!(
            telemetry
                .render_prometheus(0, true)
                .contains("prompt_firewall_sse_blocks_total 1")
        );

        // Wait briefly for async audit persistence task
        let mut found = None;
        for _ in 0..30 {
            let events = db
                .list_events(&EventFilter {
                    limit: Some(10),
                    ..Default::default()
                })
                .unwrap();
            if let Some(ev) = events.into_iter().next() {
                found = Some(ev);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let ev = found.expect("expected blocked SSE audit event");
        assert_eq!(ev.verdict, Verdict::Blocked);
        assert_eq!(ev.primary_category, ThreatCategory::DataFlood);
        assert!(ev.matched_signals.iter().any(|s| s.rule_id == "OUT-SSE-OVERSIZED"));
    }

    #[tokio::test]
    async fn test_sse_split_secret_across_reasoning_refusal_and_secondary_choice_redacted() {
        let (pipeline, _db) = build_test_pipeline();
        let profile = RiskProfile::default_preset();
        let telemetry = Arc::new(Telemetry::default());
        let ctx = SseGuardContext {
            telemetry,
            pipeline,
            profile,
            effective_dlp_mode: DlpMode::Redact,
            system_prompt: None,
            canary_tokens: None,
        };

        let part1 = "sk-proj-abcdefghij";
        let part2 = "klmnopqrstuvwxyz123456";
        let full_secret = format!("{}{}", part1, part2);

        let c1 = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"reasoning_content\":\"{}\",\"refusal\":\"{}\"}},\"finish_reason\":null}},{{\"index\":1,\"delta\":{{\"content\":\"{}\"}},\"finish_reason\":null}}]}}\n\n",
            part1, part1, part1
        );
        let c2 = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"reasoning_content\":\"{}\",\"refusal\":\"{}\"}},\"finish_reason\":\"stop\"}},{{\"index\":1,\"delta\":{{\"content\":\"{}\"}},\"finish_reason\":\"stop\"}}]}}\n\n",
            part2, part2, part2
        );
        let frames = collect_sse_frames(
            vec![
                Ok(Bytes::from(c1)),
                Ok(Bytes::from(c2)),
                Ok(Bytes::from_static(b"data: [DONE]\n\n")),
            ],
            ctx,
        )
        .await;

        let combined = frames.concat();
        assert!(!combined.contains(&full_secret), "raw secret leaked in SSE: {}", combined);
        assert!(!combined.contains(part1), "unredacted secret prefix leaked in SSE: {}", combined);
        assert!(combined.contains("[REDACTED"), "expected redaction marker in SSE: {}", combined);
        assert!(combined.contains("data: [DONE]"));
    }

    #[tokio::test]
    async fn test_sse_tool_call_slot_overflow_blocks() {
        let (pipeline, db) = build_test_pipeline();
        let profile = RiskProfile::default_preset();
        let telemetry = Arc::new(Telemetry::default());
        let ctx = SseGuardContext {
            telemetry: telemetry.clone(),
            pipeline,
            profile,
            effective_dlp_mode: DlpMode::Redact,
            system_prompt: None,
            canary_tokens: None,
        };

        let mut chunks = Vec::new();
        for idx in 0..=MAX_TRACKED_TOOL_CALLS {
            let line = format!(
                "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":{},\"function\":{{\"arguments\":\"a\"}}}}]}},\"finish_reason\":null}}]}}\n\n",
                idx
            );
            chunks.push(Ok(Bytes::from(line)));
        }

        let frames = collect_sse_frames(chunks, ctx).await;
        let combined = frames.concat();
        assert!(combined.contains("\"finish_reason\":\"content_filter\""));
        assert!(combined.contains("data: [DONE]"));
        assert!(
            telemetry
                .render_prometheus(0, true)
                .contains("prompt_firewall_sse_blocks_total 1")
        );

        let mut found = None;
        for _ in 0..30 {
            let events = db
                .list_events(&EventFilter {
                    limit: Some(10),
                    ..Default::default()
                })
                .unwrap();
            if let Some(ev) = events.into_iter().next() {
                found = Some(ev);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let ev = found.expect("expected blocked SSE tool overflow event");
        assert_eq!(ev.verdict, Verdict::Blocked);
        assert_eq!(ev.primary_category, ThreatCategory::DataFlood);
        assert!(
            ev.matched_signals
                .iter()
                .any(|s| s.rule_id == "OUT-SSE-TOOL-OVERFLOW")
        );
    }
}

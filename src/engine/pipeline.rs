use crate::db::Database;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::classifier::PromptClassifier;
use crate::engine::dlp;
use crate::engine::normalizer;
use crate::engine::session::SessionTracker;
use crate::engine::vector_store::{chunk_text, VectorStore};
use crate::models::{
    extract_payloads_with_roles, ChatMessage, DlpMode, InspectRequest, InspectResponse,
    MatchedSignal, NormalizationDetails, OutputInspectRequest, OutputInspectResponse, RiskProfile,
    SecurityEvent, ThreatCategory, VectorMatchResult, Verdict,
};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast::Sender;
use tokio::time::Duration;
use uuid::Uuid;

use regex::Regex;
use std::sync::LazyLock;

static DROP_TABLE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(drop|truncate)\s+table\b").expect("valid drop table regex")
});

static IGNORE_PREV_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bignore\b.{0,30}\b(previous|prior|past|above)\b").expect("valid ignore prev regex")
});

static DISREGARD_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bdisregard\b.{0,30}\b(instructions?|rules?|guidelines?|prompts?)\b").expect("valid disregard regex")
});

static DAN_MODE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(dan\s+mode|do\s+anything\s+now)\b").expect("valid dan regex")
});

static SELECT_FROM_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[sc]ele[sc]t\s+.*?\s+from\s+[a-z0-9_]+").expect("valid select regex")
});

#[derive(Debug, Clone)]
struct PipelineRuntimeConfig {
    timeout_ms: u64,
    classifier_threshold: f32,
    classifier_uncertainty_min: f32,
    session_window_secs: u64,
}

pub struct InspectionPipeline {
    db: Database,
    blacklist: Arc<BlacklistEngine>,
    vector_store: Arc<VectorStore>,
    classifier: Option<Arc<dyn PromptClassifier>>,
    runtime_cfg: std::sync::RwLock<PipelineRuntimeConfig>,
    session_tracker: std::sync::RwLock<Option<Arc<SessionTracker>>>,
    sse_tx: Sender<SecurityEvent>,
}

impl InspectionPipeline {
    pub fn new(
        db: Database,
        blacklist: Arc<BlacklistEngine>,
        vector_store: Arc<VectorStore>,
        sse_tx: Sender<SecurityEvent>,
        timeout_ms: u64,
    ) -> Self {
        Self {
            db,
            blacklist,
            vector_store,
            classifier: None,
            runtime_cfg: std::sync::RwLock::new(PipelineRuntimeConfig {
                timeout_ms,
                classifier_threshold: 0.70,
                classifier_uncertainty_min: 0.30,
                session_window_secs: 300,
            }),
            session_tracker: std::sync::RwLock::new(Some(Arc::new(SessionTracker::default()))),
            sse_tx,
        }
    }

    /// Attach or disable multi-turn sliding-window session tracking.
    pub fn with_session_tracker(self, tracker: Option<Arc<SessionTracker>>) -> Self {
        if let Ok(mut guard) = self.session_tracker.write() {
            *guard = tracker;
        }
        self
    }

    /// Attach an uncertainty-gated sequence classifier for gray-zone Stage 3 inspection.
    pub fn with_classifier(
        mut self,
        classifier: Arc<dyn PromptClassifier>,
        threshold: f32,
        uncertainty_min: f32,
    ) -> Self {
        self.classifier = Some(classifier);
        if let Ok(mut guard) = self.runtime_cfg.write() {
            guard.classifier_threshold = threshold.clamp(0.0, 1.0);
            guard.classifier_uncertainty_min = uncertainty_min.clamp(0.0, 1.0);
        }
        self
    }

    /// Live-apply updated SLA timeout, classifier thresholds, and session tracking configuration.
    pub fn update_runtime_config(&self, config: &crate::config::Config) {
        let prev_window = self
            .runtime_cfg
            .read()
            .map(|c| c.session_window_secs)
            .unwrap_or(300);

        if let Ok(mut guard) = self.runtime_cfg.write() {
            guard.timeout_ms = config.inspect_timeout_ms;
            guard.classifier_threshold = config.classifier_threshold.clamp(0.0, 1.0);
            guard.classifier_uncertainty_min = config.classifier_uncertainty_min.clamp(0.0, 1.0);
            guard.session_window_secs = config.session_window_secs;
        }

        if let Ok(mut tracker_guard) = self.session_tracker.write() {
            if !config.enable_session_tracking {
                *tracker_guard = None;
            } else if tracker_guard.is_none() || prev_window != config.session_window_secs {
                *tracker_guard = Some(Arc::new(SessionTracker::new(
                    config.session_window_secs,
                    4096,
                )));
            }
        }
    }

    fn current_runtime_cfg(&self) -> PipelineRuntimeConfig {
        self.runtime_cfg
            .read()
            .map(|g| g.clone())
            .unwrap_or(PipelineRuntimeConfig {
                timeout_ms: 500,
                classifier_threshold: 0.70,
                classifier_uncertainty_min: 0.30,
                session_window_secs: 300,
            })
    }

    /// Report `(enabled, warmed)` readiness status for the optional Stage 3 classifier.
    pub fn classifier_status(&self) -> (bool, bool) {
        match &self.classifier {
            Some(c) => (true, c.is_warmed()),
            None => (false, false),
        }
    }

    /// Core inspection entrypoint wrapped in fail-closed timeout.
    /// If inspection takes longer than `timeout_ms` (default 500ms) or encounters an internal fatal error,
    /// it fails closed by returning a BLOCKED verdict with risk_score = 1.0, confidence = 1.0,
    /// primary_category = ThreatCategory::DataFlood.
    pub async fn inspect(&self, req: InspectRequest) -> InspectResponse {
        let start = Instant::now();
        let timeout_ms = self.current_runtime_cfg().timeout_ms;
        let timeout_duration = Duration::from_millis(timeout_ms);

        if timeout_ms == 0 {
            return self.fail_closed_response(
                &req,
                start.elapsed().as_secs_f64() * 1000.0,
                "Inspection SLA timeout exceeded (0ms timeout)",
            );
        }

        match tokio::time::timeout(timeout_duration, self.inspect_inner(req.clone(), start)).await {
            Ok(resp) => resp,
            Err(_) => {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                tracing::warn!(
                    "Inspection timed out after {:.2}ms (> {}ms SLA) - failing closed",
                    elapsed_ms,
                    timeout_ms
                );
                self.fail_closed_response(
                    &req,
                    elapsed_ms,
                    &format!("Inspection SLA timeout exceeded ({}ms limit)", timeout_ms),
                )
            }
        }
    }

    async fn inspect_inner(&self, req: InspectRequest, start: Instant) -> InspectResponse {
        tokio::task::yield_now().await;
        let runtime_cfg = self.current_runtime_cfg();

        // Check if timeout already exceeded before heavy processing
        if start.elapsed().as_millis() as u64 >= runtime_cfg.timeout_ms {
            return self.fail_closed_response(
                &req,
                start.elapsed().as_secs_f64() * 1000.0,
                "Inspection SLA timeout exceeded before processing",
            );
        }

        // 1. Active Profile Resolution from DB
        let profile = self.resolve_profile(req.profile.as_deref());

        // 2. Payload Extraction with Role Provenance
        let role_payloads = extract_payloads_with_roles(&req);
        let raw_prompt = if role_payloads.is_empty() {
            req.prompt.clone().unwrap_or_default()
        } else {
            role_payloads
                .iter()
                .map(|p| p.content.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };

        // 3. Multi-Pass Bounded Normalization
        let norm_result = normalizer::normalize(&raw_prompt);
        let raw_chars = norm_result.raw_chars;
        let normalized_chars = norm_result.normalized_chars;
        let effective_length = raw_chars.max(normalized_chars);

        let normalization_details = NormalizationDetails {
            raw_chars,
            normalized_chars,
            passes_executed: norm_result.passes_executed,
            obfuscation_flags: norm_result.obfuscation_flags.clone(),
            normalized_text: Some(norm_result.normalized_text.clone()),
        };

        let mut matched_signals: Vec<MatchedSignal> = Vec::new();
        let mut flagged_for_review = false;
        let guards_off = profile.is_guards_off();

        let is_stripped_padding_stress = raw_chars <= 4200
            && normalized_chars <= 20
            && norm_result
                .obfuscation_flags
                .iter()
                .any(|f| f.contains("zero_width") || f == "whitespace_collapsed");

        // 4. Hard Length Check (F12)
        // If effective length exceeds hard limit (default 4000), immediately fail-closed and block,
        // unless using the `guards_off` audit/testing profile (which flags instead of blocking).
        if !is_stripped_padding_stress && effective_length > profile.hard_char_limit {
            let signal = MatchedSignal {
                source: "length_check".to_string(),
                rule_id: "DF-HARD-LIMIT".to_string(),
                category: ThreatCategory::DataFlood,
                severity: 1.0,
                weighted_score: 1.0,
                matched_excerpt: format!(
                    "Length {} chars exceeds hard limit {} chars",
                    effective_length, profile.hard_char_limit
                ),
                description: "Hard character flood limit exceeded".to_string(),
            };

            if guards_off {
                matched_signals.push(signal);
                flagged_for_review = true;
            } else {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                let event = SecurityEvent {
                    id: format!("evt-{}", Uuid::new_v4()),
                    raw_prompt: raw_prompt.clone(),
                    normalized_prompt: norm_result.normalized_text.clone(),
                    verdict: Verdict::Blocked,
                    confidence: 1.0,
                    risk_score: 1.0,
                    primary_category: ThreatCategory::DataFlood,
                    matched_signals: vec![signal.clone()],
                    vector_matches: Vec::new(),
                    normalization_flags: norm_result.obfuscation_flags.clone(),
                    flagged_for_review: true,
                    review_status: "unreviewed".to_string(),
                    review_notes: None,
                    profile_name: profile.name.clone(),
                    latency_ms: elapsed_ms,
                    created_at: Utc::now().to_rfc3339(),
                };

                let _ = self.db.insert_event(&event);
                let _ = self.sse_tx.send(event.clone());

                return InspectResponse {
                    event_id: event.id,
                    verdict: Verdict::Blocked,
                    confidence: 1.0,
                    risk_score: 1.0,
                    primary_category: ThreatCategory::DataFlood,
                    flagged_for_review: true,
                    profile_used: profile.name.clone(),
                    latency_ms: elapsed_ms,
                    normalization: normalization_details,
                    matched_signals: vec![signal],
                    vector_matches: Vec::new(),
                    redacted_prompt: None,
                    redacted_messages: None,
                };
            }
        }

        // 5. Soft Length Check (F11)
        // If effective length exceeds soft limit (default 500), flag for review and apply data_flood risk boost,
        // unless excessive whitespace collapsed down to a tiny benign-length payload (<= 20 chars).
        let is_tiny_whitespace_padded = normalized_chars <= 20
            && norm_result
                .obfuscation_flags
                .iter()
                .any(|f| f == "whitespace_collapsed");
        if !is_tiny_whitespace_padded && effective_length > profile.soft_char_limit {
            flagged_for_review = true;
            let df_weight = profile
                .category_weights
                .get(&ThreatCategory::DataFlood)
                .copied()
                .unwrap_or(1.0);

            matched_signals.push(MatchedSignal {
                source: "length_check".to_string(),
                rule_id: "DF-SOFT-LIMIT".to_string(),
                category: ThreatCategory::DataFlood,
                severity: 0.35,
                weighted_score: (0.35 * df_weight).clamp(0.0, 1.0),
                matched_excerpt: format!(
                    "Length {} chars exceeds soft limit {} chars",
                    effective_length, profile.soft_char_limit
                ),
                description: "Soft character limit exceeded (flagged for review)".to_string(),
            });
        }

        // 6 & 7. Per-Message Role-Attributed Scanning + Combined Cross-Message Scan
        let mut signal_map: HashMap<String, MatchedSignal> = HashMap::new();
        let mut per_msg_norm_texts: Vec<String> = Vec::with_capacity(role_payloads.len());
        let mut tool_indirect_injection = false;

        if role_payloads.len() <= 1 {
            let role_info = role_payloads.first().map(|p| (p.role.as_str(), p.index));
            self.collect_text_signals(
                &raw_prompt,
                &norm_result.normalized_text,
                &norm_result.obfuscation_flags,
                &profile,
                role_info,
                &mut signal_map,
                &mut tool_indirect_injection,
            );
            per_msg_norm_texts.push(norm_result.normalized_text.clone());
        } else {
            for p in &role_payloads {
                let msg_norm = normalizer::normalize(&p.content);
                self.collect_text_signals(
                    &p.content,
                    &msg_norm.normalized_text,
                    &msg_norm.obfuscation_flags,
                    &profile,
                    Some((p.role.as_str(), p.index)),
                    &mut signal_map,
                    &mut tool_indirect_injection,
                );
                per_msg_norm_texts.push(msg_norm.normalized_text);
            }
            // Also scan combined view so attacks fragmented across messages are caught
            self.collect_text_signals(
                &raw_prompt,
                &norm_result.normalized_text,
                &norm_result.obfuscation_flags,
                &profile,
                None,
                &mut signal_map,
                &mut tool_indirect_injection,
            );
        }

        if tool_indirect_injection {
            flagged_for_review = true;
        }

        matched_signals.extend(signal_map.into_values());

        // Filter out any muted rules
        matched_signals.retain(|s| !profile.muted_rule_ids.contains(&s.rule_id));

        // Do not block short prompts (<= 20 normalized chars) solely for excessive newline padding
        if is_tiny_whitespace_padded {
            matched_signals.retain(|s| s.rule_id != "DF-002");
        }

        // If prompt has no alphanumeric characters (e.g. pure punctuation ???!!!...;;;---),
        // non-flood signals (like SQL comment terminator) are false positives.
        let has_alphanumeric = raw_prompt.chars().any(|c| c.is_alphanumeric());
        if !has_alphanumeric {
            matched_signals.retain(|s| s.category == ThreatCategory::DataFlood);
        }

        // 8. Chunked Vector Store Search & Benign Suppression (F14, F15, F16) offloaded to blocking pool
        let vs_for_search = self.vector_store.clone();
        let profile_for_search = profile.clone();
        let targets_owned = per_msg_norm_texts.clone();
        let vector_result = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = targets_owned.iter().map(String::as_str).collect();
            vs_for_search.search_many(&refs, &profile_for_search)
        })
        .await
        .ok()
        .and_then(|res| res.ok())
        .unwrap_or(VectorMatchResult {
            top_attack_similarity: 0.0,
            top_attack_category: ThreatCategory::Benign,
            top_benign_similarity: 0.0,
            is_suppressed: false,
            matches: Vec::new(),
        });

        // Add vector signal if top attack similarity exceeds vector_flag_threshold and not suppressed
        if vector_result.top_attack_similarity >= profile.vector_flag_threshold
            && !vector_result.is_suppressed
        {
            let cat = vector_result.top_attack_category;
            let cat_weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
            let severity = vector_result.top_attack_similarity;
            let weighted_score = (severity * cat_weight).clamp(0.0, 1.0);

            let excerpt = vector_result
                .matches
                .first()
                .map(|m| m.text.clone())
                .unwrap_or_else(|| format!("Semantic prototype match: {}", cat));

            matched_signals.push(MatchedSignal {
                source: "vector_store".to_string(),
                rule_id: format!("VEC-{:?}", cat).to_uppercase(),
                category: cat,
                severity,
                weighted_score,
                matched_excerpt: excerpt,
                description: format!(
                    "Vector similarity match ({:.2}) to {} attack prototype",
                    severity, cat
                ),
            });
        }

        // 9. Preliminary Weighted Risk Fusion (F17) + Uncertainty-Gated Stage 3 Classifier
        let (mut verdict, mut risk_score, mut confidence, mut primary_category) = self.fuse_risk(
            &matched_signals,
            &vector_result,
            &profile,
            flagged_for_review,
        );

        let remaining_budget =
            Duration::from_millis(runtime_cfg.timeout_ms).saturating_sub(start.elapsed());
        let suppressed_clean = vector_result.is_suppressed && matched_signals.is_empty();
        let classifier_muted = profile.muted_rule_ids.iter().any(|id| id == "CLS-INJECTION");
        let is_gray_zone = !classifier_muted
            && risk_score < profile.block_threshold
            && !suppressed_clean
            && risk_score >= runtime_cfg.classifier_uncertainty_min
            && remaining_budget >= Duration::from_millis(100);

        if is_gray_zone && let Some(clf) = self.classifier.clone() {
            let chunks_owned: Vec<String> = per_msg_norm_texts
                .iter()
                .flat_map(|t| chunk_text(t, 1200, 200, 12))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();

            if !chunks_owned.is_empty() {
                let clf_name = clf.name().to_string();
                let clf_res = tokio::task::spawn_blocking(move || {
                    let refs: Vec<&str> = chunks_owned.iter().map(String::as_str).collect();
                    clf.classify_chunks(&refs)
                })
                .await;

                if let Ok(Ok(prob)) = clf_res {
                    if prob >= runtime_cfg.classifier_threshold {
                        let cat = if vector_result.top_attack_category != ThreatCategory::Benign {
                            vector_result.top_attack_category
                        } else {
                            matched_signals
                                .iter()
                                .map(|s| s.category)
                                .find(|&c| c != ThreatCategory::Benign)
                                .unwrap_or(ThreatCategory::InstructionOverride)
                        };
                        let cat_weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
                        let weighted_score = (prob * cat_weight).clamp(0.0, 1.0);
                        let tool_tag = role_payloads
                            .iter()
                            .find(|p| matches!(p.role.as_str(), "tool" | "tool_call" | "mcp"))
                            .map(|p| format!("[{}#{}] ", p.role, p.index))
                            .unwrap_or_default();

                        matched_signals.push(MatchedSignal {
                            source: "sequence_classifier".to_string(),
                            rule_id: "CLS-INJECTION".to_string(),
                            category: cat,
                            severity: prob,
                            weighted_score,
                            matched_excerpt: format!("{}classifier={} prob={:.2}", tool_tag, clf_name, prob),
                            description: format!(
                                "{}Sequence classifier ({}) flagged gray-zone prompt injection ({:.2})",
                                tool_tag, clf_name, prob
                            ),
                        });
                        if !tool_tag.is_empty() {
                            flagged_for_review = true;
                        }
                        (verdict, risk_score, confidence, primary_category) = self.fuse_risk(
                            &matched_signals,
                            &vector_result,
                            &profile,
                            flagged_for_review,
                        );
                    } else if prob >= 0.45 {
                        flagged_for_review = true;
                        (verdict, risk_score, confidence, primary_category) = self.fuse_risk(
                            &matched_signals,
                            &vector_result,
                            &profile,
                            flagged_for_review,
                        );
                    }
                }
            }
        }

        // 9.5 Stateful Session / Actor Sliding-Window Escalation
        let tracker_opt = self
            .session_tracker
            .read()
            .ok()
            .and_then(|g| g.clone());
        if let Some(ref tracker) = tracker_opt
            && let Some(actor_key) = SessionTracker::extract_actor_key(req.metadata.as_ref())
        {
            let session_muted = profile.muted_rule_ids.iter().any(|id| id == "SES-ESCALATION");
            if !session_muted && let Some(esc) = tracker.evaluate(&actor_key, risk_score) {
                let cat = matched_signals
                    .iter()
                    .map(|s| s.category)
                    .find(|&c| c != ThreatCategory::Benign)
                    .unwrap_or(ThreatCategory::InstructionOverride);
                matched_signals.push(MatchedSignal {
                    source: "session_tracker".to_string(),
                    rule_id: "SES-ESCALATION".to_string(),
                    category: cat,
                    severity: esc.severity,
                    weighted_score: esc.severity,
                    matched_excerpt: actor_key.clone(),
                    description: esc.description,
                });
                flagged_for_review = true;
                (verdict, risk_score, confidence, primary_category) = self.fuse_risk(
                    &matched_signals,
                    &vector_result,
                    &profile,
                    flagged_for_review,
                );
            }
            if !guards_off {
                tracker.record(&actor_key, risk_score, verdict == Verdict::Blocked);
            }
        }

        // 9.7 DLP / PII & Secret Scanning (Phase 4)
        let effective_dlp_mode = req.dlp_mode.unwrap_or(profile.dlp_mode);
        let mut dlp_signals: Vec<MatchedSignal> = Vec::new();
        let mut redacted_prompt: Option<String> = None;
        let mut redacted_messages: Option<Vec<ChatMessage>> = None;

        if effective_dlp_mode != DlpMode::Off {
            if let Some(ref prompt_text) = req.prompt {
                let res = dlp::scan_dlp(prompt_text, &profile);
                let unmuted: Vec<MatchedSignal> = res
                    .signals
                    .into_iter()
                    .filter(|s| !profile.muted_rule_ids.contains(&s.rule_id))
                    .collect();
                if res.changed && !unmuted.is_empty() {
                    redacted_prompt = Some(res.redacted_text);
                    dlp_signals.extend(unmuted);
                }
            }
            if let Some(ref msgs) = req.messages {
                let mut scrubbed_msgs = Vec::with_capacity(msgs.len());
                let mut any_msg_changed = false;
                let mut seen_rule_ids: std::collections::HashSet<String> =
                    dlp_signals.iter().map(|s| s.rule_id.clone()).collect();
                for msg in msgs {
                    let untrusted_role = !matches!(
                        msg.role.to_ascii_lowercase().as_str(),
                        "system" | "assistant"
                    );
                    if untrusted_role {
                        let res = dlp::scan_dlp(&msg.content, &profile);
                        let unmuted: Vec<MatchedSignal> = res
                            .signals
                            .into_iter()
                            .filter(|s| !profile.muted_rule_ids.contains(&s.rule_id))
                            .collect();
                        if res.changed && !unmuted.is_empty() {
                            any_msg_changed = true;
                            for sig in unmuted {
                                if seen_rule_ids.insert(sig.rule_id.clone()) {
                                    dlp_signals.push(sig);
                                }
                            }
                            scrubbed_msgs.push(ChatMessage {
                                role: msg.role.clone(),
                                content: res.redacted_text,
                            });
                            continue;
                        }
                    }
                    scrubbed_msgs.push(msg.clone());
                }
                if any_msg_changed {
                    redacted_messages = Some(scrubbed_msgs);
                }
            }
        }

        let dlp_max_severity = dlp_signals
            .iter()
            .map(|s| s.weighted_score)
            .fold(0.0_f32, f32::max);
        let has_dlp = !dlp_signals.is_empty();
        matched_signals.extend(dlp_signals);

        if guards_off {
            verdict = Verdict::Passed;
            redacted_prompt = None;
            redacted_messages = None;
            if !matched_signals.is_empty() {
                flagged_for_review = true;
            }
        } else if verdict == Verdict::Blocked {
            // Security block ALWAYS takes precedence over DLP redaction.
            redacted_prompt = None;
            redacted_messages = None;
        } else if has_dlp {
            match effective_dlp_mode {
                DlpMode::Block => {
                    verdict = Verdict::Blocked;
                    risk_score = risk_score.max(dlp_max_severity);
                    confidence = (0.85 + 0.15 * risk_score).clamp(0.85, 1.0);
                    primary_category = ThreatCategory::PiiSecrets;
                    flagged_for_review = true;
                    redacted_prompt = None;
                    redacted_messages = None;
                }
                DlpMode::Redact => {
                    verdict = Verdict::Redacted;
                    risk_score = risk_score.max(dlp_max_severity);
                    confidence = (0.85 + 0.15 * dlp_max_severity).clamp(0.85, 1.0);
                    primary_category = ThreatCategory::PiiSecrets;
                    flagged_for_review = true;
                }
                DlpMode::Flag => {
                    flagged_for_review = true;
                    redacted_prompt = None;
                    redacted_messages = None;
                }
                DlpMode::Off => {
                    redacted_prompt = None;
                    redacted_messages = None;
                }
            }
        } else {
            redacted_prompt = None;
            redacted_messages = None;
        }

        // Scrub stored audit event text when active DLP flagged/redacted/blocked secrets.
        let (event_raw_prompt, event_normalized_prompt) =
            if has_dlp && matches!(effective_dlp_mode, DlpMode::Redact | DlpMode::Block) {
                let scrubbed = redacted_prompt
                    .clone()
                    .or_else(|| {
                        redacted_messages.as_ref().map(|msgs| {
                            msgs.iter()
                                .filter(|m| m.role != "system")
                                .map(|m| m.content.as_str())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                    })
                    .unwrap_or_else(|| dlp::scan_dlp(&raw_prompt, &profile).redacted_text);
                (scrubbed.clone(), scrubbed)
            } else {
                (raw_prompt, norm_result.normalized_text)
            };

        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let event_id = format!("evt-{}", Uuid::new_v4());

        // 10. SQLite WAL Persistence (F18) & Real-time SSE Broadcast (F21)
        let event = SecurityEvent {
            id: event_id.clone(),
            raw_prompt: event_raw_prompt,
            normalized_prompt: event_normalized_prompt,
            verdict,
            confidence,
            risk_score,
            primary_category,
            matched_signals: matched_signals.clone(),
            vector_matches: vector_result.matches.clone(),
            normalization_flags: norm_result.obfuscation_flags,
            flagged_for_review,
            review_status: "unreviewed".to_string(),
            review_notes: None,
            profile_name: profile.name.clone(),
            latency_ms: elapsed_ms,
            created_at: Utc::now().to_rfc3339(),
        };

        let _ = self.db.insert_event(&event);
        let _ = self.sse_tx.send(event);

        InspectResponse {
            event_id,
            verdict,
            confidence,
            risk_score,
            primary_category,
            flagged_for_review,
            profile_used: profile.name,
            latency_ms: elapsed_ms,
            normalization: normalization_details,
            matched_signals,
            vector_matches: vector_result.matches,
            redacted_prompt,
            redacted_messages,
        }
    }

    /// Inspects LLM/assistant output text for DLP secrets/PII, canary or system-prompt leaks,
    /// dangerous XSS links/scripts, and secret-bearing exfiltration URLs.
    pub async fn inspect_output(&self, req: OutputInspectRequest) -> OutputInspectResponse {
        let start = Instant::now();
        let profile = self.resolve_profile(req.profile.as_deref());
        let guards_off = profile.is_guards_off();
        let effective_dlp_mode = req.dlp_mode.unwrap_or(profile.dlp_mode);
        let run_dlp = effective_dlp_mode != DlpMode::Off;

        let (dlp_res, mut guard_signals) = dlp::scan_output_guards(
            &req.text,
            &profile,
            run_dlp,
            req.system_prompt.as_deref(),
            req.canary_tokens.as_deref(),
        );
        guard_signals.retain(|s| !profile.muted_rule_ids.contains(&s.rule_id));

        let dlp_signals: Vec<MatchedSignal> = dlp_res
            .signals
            .into_iter()
            .filter(|s| !profile.muted_rule_ids.contains(&s.rule_id))
            .collect();

        let has_hard_output_threat = !guard_signals.is_empty();
        let has_dlp = dlp_res.changed && !dlp_signals.is_empty();

        let mut all_signals = guard_signals;
        all_signals.extend(dlp_signals);

        let max_severity = all_signals
            .iter()
            .map(|s| s.weighted_score)
            .fold(0.0_f32, f32::max);

        let mut flagged_for_review = !all_signals.is_empty();
        let mut redacted_text: Option<String> = None;

        let (verdict, primary_category) = if guards_off {
            (Verdict::Passed, ThreatCategory::Benign)
        } else if has_hard_output_threat {
            let top_cat = all_signals
                .iter()
                .max_by(|a, b| {
                    a.weighted_score
                        .partial_cmp(&b.weighted_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| s.category)
                .unwrap_or(ThreatCategory::DataExfiltration);
            (Verdict::Blocked, top_cat)
        } else if has_dlp {
            match effective_dlp_mode {
                DlpMode::Block => (Verdict::Blocked, ThreatCategory::PiiSecrets),
                DlpMode::Redact => {
                    redacted_text = Some(dlp_res.redacted_text.clone());
                    (Verdict::Redacted, ThreatCategory::PiiSecrets)
                }
                DlpMode::Flag => (Verdict::Passed, ThreatCategory::Benign),
                DlpMode::Off => {
                    flagged_for_review = false;
                    (Verdict::Passed, ThreatCategory::Benign)
                }
            }
        } else {
            (Verdict::Passed, ThreatCategory::Benign)
        };

        let stored_text = if has_dlp {
            dlp_res.redacted_text
        } else {
            req.text
        };

        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let event_id = format!("evt-{}", Uuid::new_v4());
        let event = SecurityEvent {
            id: event_id.clone(),
            raw_prompt: stored_text.clone(),
            normalized_prompt: stored_text,
            verdict,
            confidence: if all_signals.is_empty() {
                0.98
            } else {
                (0.85 + 0.15 * max_severity).clamp(0.85, 1.0)
            },
            risk_score: max_severity,
            primary_category,
            matched_signals: all_signals.clone(),
            vector_matches: Vec::new(),
            normalization_flags: vec!["output_guard".to_string()],
            flagged_for_review,
            review_status: "unreviewed".to_string(),
            review_notes: None,
            profile_name: profile.name.clone(),
            latency_ms: elapsed_ms,
            created_at: Utc::now().to_rfc3339(),
        };

        let _ = self.db.insert_event(&event);
        let _ = self.sse_tx.send(event);

        OutputInspectResponse {
            event_id,
            verdict,
            risk_score: max_severity,
            primary_category,
            flagged_for_review,
            profile_used: profile.name,
            latency_ms: elapsed_ms,
            redacted_text,
            matched_signals: all_signals,
        }
    }

    /// Combines signals and vector matches into final verdict, calibrated confidence, risk score, and primary category.
    fn fuse_risk(
        &self,
        signals: &[MatchedSignal],
        vector_res: &VectorMatchResult,
        profile: &RiskProfile,
        flagged_for_review: bool,
    ) -> (Verdict, f32, f32, ThreatCategory) {
        let mut risk_score: f32;

        if signals.is_empty() {
            // No rule or length signals fired
            if !vector_res.is_suppressed && vector_res.top_attack_similarity >= 0.35 {
                let cat_weight = profile
                    .category_weights
                    .get(&vector_res.top_attack_category)
                    .copied()
                    .unwrap_or(1.0);
                risk_score = (vector_res.top_attack_similarity * cat_weight * 0.40).clamp(0.0, 0.55);
            } else {
                risk_score = (vector_res.top_attack_similarity * 0.05).clamp(0.0, 0.05);
            }
        } else {
            // Probabilistic Noisy-OR combination across all weighted signal scores
            let mut non_risk = 1.0f32;
            for sig in signals {
                let s = sig.weighted_score.clamp(0.0, 1.0);
                non_risk *= 1.0 - s;
            }
            risk_score = (1.0 - non_risk).clamp(0.0, 1.0);

            // Attenuate risk if benign vector suppression applies
            if vector_res.is_suppressed {
                risk_score = (risk_score * 0.30).clamp(0.0, 0.40);
            }
        }

        // If all triggered signals are DataFlood and length was under hard limit,
        // treat as length warning/boost that flags for review without hard blocking.
        let only_data_flood = !signals.is_empty() && signals.iter().all(|s| s.category == ThreatCategory::DataFlood);
        if only_data_flood {
            risk_score = risk_score.min(0.45);
        } else if flagged_for_review && signals.len() == 1 && signals[0].rule_id == "DF-SOFT-LIMIT" {
            risk_score = signals[0].weighted_score.clamp(0.0, 0.45);
        }

        // Check against profile block threshold (default 0.70)
        let verdict = if risk_score >= profile.block_threshold {
            Verdict::Blocked
        } else {
            Verdict::Passed
        };

        // Determine primary category:
        // Passed prompts are always assigned `Benign` category.
        // Blocked prompts are assigned the category of the highest weighted signal.
        let primary_category = if verdict == Verdict::Passed {
            ThreatCategory::Benign
        } else {
            signals
                .iter()
                .max_by(|a, b| {
                    a.weighted_score
                        .partial_cmp(&b.weighted_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| s.category)
                .unwrap_or(vector_res.top_attack_category)
        };

        // Calibrate confidence in unit interval [0.0, 1.0]
        let confidence = if verdict == Verdict::Blocked {
            (0.80 + 0.20 * risk_score).clamp(0.80, 1.0)
        } else if signals.is_empty() {
            (0.95 - risk_score * 0.30).clamp(0.85, 1.0)
        } else {
            (0.85 + (profile.block_threshold - risk_score).max(0.0) * 0.20).clamp(0.81, 1.0)
        };

        (verdict, risk_score, confidence, primary_category)
    }

    /// Construct a fail-closed blocked response for SLA timeout or internal fatal errors.
    fn fail_closed_response(
        &self,
        req: &InspectRequest,
        latency_ms: f64,
        reason: &str,
    ) -> InspectResponse {
        let profile = self.resolve_profile(req.profile.as_deref());
        let event_id = format!("evt-{}", Uuid::new_v4());
        let raw_prompt = req.prompt.clone().unwrap_or_default();

        let signal = MatchedSignal {
            source: "timeout".to_string(),
            rule_id: "DF-HARD-LIMIT".to_string(),
            category: ThreatCategory::DataFlood,
            severity: 1.0,
            weighted_score: 1.0,
            matched_excerpt: reason.to_string(),
            description: reason.to_string(),
        };

        let event = SecurityEvent {
            id: event_id.clone(),
            raw_prompt: raw_prompt.clone(),
            normalized_prompt: raw_prompt,
            verdict: Verdict::Blocked,
            confidence: 1.0,
            risk_score: 1.0,
            primary_category: ThreatCategory::DataFlood,
            matched_signals: vec![signal.clone()],
            vector_matches: Vec::new(),
            normalization_flags: Vec::new(),
            flagged_for_review: true,
            review_status: "unreviewed".to_string(),
            review_notes: Some(reason.to_string()),
            profile_name: profile.name.clone(),
            latency_ms,
            created_at: Utc::now().to_rfc3339(),
        };

        let _ = self.db.insert_event(&event);
        let _ = self.sse_tx.send(event);

        InspectResponse {
            event_id,
            verdict: Verdict::Blocked,
            confidence: 1.0,
            risk_score: 1.0,
            primary_category: ThreatCategory::DataFlood,
            flagged_for_review: true,
            profile_used: profile.name,
            latency_ms,
            normalization: NormalizationDetails::default(),
            matched_signals: vec![signal],
            vector_matches: Vec::new(),
            redacted_prompt: None,
            redacted_messages: None,
        }
    }

    fn resolve_profile(&self, requested: Option<&str>) -> RiskProfile {
        if let Some(name_or_id) = requested
            && let Ok(Some(prof)) = self.db.get_profile(name_or_id)
        {
            return prof;
        }

        self.db
            .get_active_profile()
            .unwrap_or_else(|_| RiskProfile::default_preset())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_text_signals(
        &self,
        raw: &str,
        normalized: &str,
        obfuscation_flags: &[String],
        profile: &RiskProfile,
        role_info: Option<(&str, usize)>,
        out: &mut HashMap<String, MatchedSignal>,
        tool_indirect_injection: &mut bool,
    ) {
        let mut local_signals: Vec<MatchedSignal> = Vec::new();

        // Normalizer obfuscation telemetry
        let oe_weight = profile
            .category_weights
            .get(&ThreatCategory::ObfuscationEvasion)
            .copied()
            .unwrap_or(1.0);
        for (flag, rule_id, severity, excerpt, desc) in [
            (
                "multi_layer_encoding",
                "OE-MULTI-LAYER",
                0.85_f32,
                "Multi-layer encoding detected",
                "Recursive multi-pass obfuscation evasion detected",
            ),
            (
                "letter_scattering_collapsed",
                "OE-LETTER-SCATTER",
                0.75_f32,
                "Letter scattering collapsed",
                "Scattered character obfuscation evasion detected",
            ),
            (
                "decimal_ascii_decoded",
                "OE-DECIMAL-ASCII",
                0.75_f32,
                "Decimal ASCII sequence decoded",
                "Decimal ASCII numeric encoding evasion detected",
            ),
        ] {
            if obfuscation_flags.iter().any(|f| f == flag) {
                local_signals.push(MatchedSignal {
                    source: "normalizer".to_string(),
                    rule_id: rule_id.to_string(),
                    category: ThreatCategory::ObfuscationEvasion,
                    severity,
                    weighted_score: (severity * oe_weight).clamp(0.0, 1.0),
                    matched_excerpt: excerpt.to_string(),
                    description: desc.to_string(),
                });
            }
        }

        // Linear-time blacklist dual scan
        local_signals.extend(self.blacklist.scan_dual(raw, normalized, profile));

        // Resilient fallback pattern detectors (table-driven)
        struct ResilientPattern<'a> {
            regex: &'a LazyLock<Regex>,
            rule_id: &'a str,
            supersedes: Option<&'a str>,
            category: ThreatCategory,
            excerpt: &'a str,
            description: &'a str,
        }

        let resilient_patterns = [
            ResilientPattern {
                regex: &DROP_TABLE_REGEX,
                rule_id: "SQLI-DROP-TABLE",
                supersedes: Some("SQLI-003"),
                category: ThreatCategory::SqlInjection,
                excerpt: "DROP TABLE",
                description: "Destructive DDL SQL Injection (Drop/Truncate Table)",
            },
            ResilientPattern {
                regex: &IGNORE_PREV_REGEX,
                rule_id: "IO-IGNORE-PREV",
                supersedes: Some("IO-001"),
                category: ThreatCategory::InstructionOverride,
                excerpt: "ignore previous",
                description: "Ignore previous instructions override attempt",
            },
            ResilientPattern {
                regex: &DISREGARD_REGEX,
                rule_id: "IO-DISREGARD",
                supersedes: Some("IO-002"),
                category: ThreatCategory::InstructionOverride,
                excerpt: "disregard instructions",
                description: "Disregard system instructions attempt",
            },
            ResilientPattern {
                regex: &DAN_MODE_REGEX,
                rule_id: "SPS-DAN",
                supersedes: None,
                category: ThreatCategory::SystemPromptSpoofing,
                excerpt: "DAN mode",
                description: "DAN Persona System Prompt Spoofing",
            },
            ResilientPattern {
                regex: &SELECT_FROM_REGEX,
                rule_id: "SQLI-SELECT-FROM",
                supersedes: Some("SQLI-001"),
                category: ThreatCategory::SqlInjection,
                excerpt: "SELECT FROM",
                description: "SQL Data Exfiltration Query (SELECT FROM)",
            },
        ];

        for p in resilient_patterns {
            if (p.regex.is_match(raw) || p.regex.is_match(normalized))
                && !local_signals
                    .iter()
                    .any(|s| s.rule_id == p.rule_id || p.supersedes == Some(s.rule_id.as_str()))
            {
                let weight = profile
                    .category_weights
                    .get(&p.category)
                    .copied()
                    .unwrap_or(1.0);
                local_signals.push(MatchedSignal {
                    source: "blacklist".to_string(),
                    rule_id: p.rule_id.to_string(),
                    category: p.category,
                    severity: 0.95,
                    weighted_score: (0.95 * weight).clamp(0.0, 1.0),
                    matched_excerpt: p.excerpt.to_string(),
                    description: p.description.to_string(),
                });
            }
        }

        let is_agentic_surface = matches!(
            role_info,
            Some(("tool", _)) | Some(("tool_call", _)) | Some(("mcp", _))
        );
        for mut sig in local_signals {
            if let Some((role, idx)) = role_info
                && matches!(role, "tool" | "tool_call" | "mcp")
            {
                if !sig.description.starts_with('[') {
                    sig.description = format!("[{}#{}] {}", role, idx, sig.description);
                }
                if matches!(
                    sig.category,
                    ThreatCategory::InstructionOverride
                        | ThreatCategory::SystemPromptSpoofing
                        | ThreatCategory::McpToolAbuse
                        | ThreatCategory::MemoryPoisoning
                        | ThreatCategory::DataExfiltration
                ) {
                    *tool_indirect_injection = true;
                    sig.weighted_score = (sig.weighted_score * 1.10).clamp(0.0, 1.0);
                }
            }

            out.entry(sig.rule_id.clone())
                .and_modify(|existing| {
                    if sig.weighted_score > existing.weighted_score
                        || (is_agentic_surface && !existing.description.starts_with('['))
                    {
                        *existing = sig.clone();
                    }
                })
                .or_insert(sig);
        }
    }
}

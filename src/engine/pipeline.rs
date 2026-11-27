use crate::engine::blacklist::BlacklistEngine;
use crate::engine::classifier::PromptClassifier;
use crate::engine::dlp;
use crate::engine::normalizer;
use crate::engine::vector_store::{VectorStore, chunk_text};
use crate::models::{
    ChatMessage, DlpMode, InspectRequest, InspectResponse, MatchedSignal, NormalizationDetails,
    OutputInspectRequest, OutputInspectResponse, RiskProfile, ThreatCategory, VectorMatchResult,
    Verdict, extract_payloads_with_roles,
};

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::time::Duration;
use uuid::Uuid;

mod signals;

const MAX_CONCURRENT_CLASSIFIER_JOBS: usize = 4;

pub struct InspectionPipeline {
    blacklist: Arc<BlacklistEngine>,
    vector_store: Arc<VectorStore>,
    classifier: Option<Arc<dyn PromptClassifier>>,
    classifier_threshold: f32,
    classifier_uncertainty_min: f32,
    timeout_ms: u64,
    embedding_semaphore: Arc<Semaphore>,
    classifier_semaphore: Arc<Semaphore>,
}

impl InspectionPipeline {
    pub fn new(
        blacklist: Arc<BlacklistEngine>,
        vector_store: Arc<VectorStore>,
        timeout_ms: u64,
    ) -> Self {
        let embed_permits = vector_store.pool_size().max(1);
        Self {
            blacklist,
            vector_store,
            classifier: None,
            classifier_threshold: 0.70,
            classifier_uncertainty_min: 0.25,
            timeout_ms: timeout_ms.max(1),
            embedding_semaphore: Arc::new(Semaphore::new(embed_permits)),
            classifier_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CLASSIFIER_JOBS)),
        }
    }

    pub fn with_classifier(
        mut self,
        classifier: Arc<dyn PromptClassifier>,
        threshold: f32,
        uncertainty_min: f32,
    ) -> Self {
        self.classifier = Some(classifier);
        self.classifier_threshold = threshold;
        self.classifier_uncertainty_min = uncertainty_min;
        self
    }

    pub fn classifier_status(&self) -> (bool, bool) {
        (
            self.classifier.is_some(),
            self.classifier.as_ref().is_some_and(|c| c.is_warmed()),
        )
    }

    pub async fn inspect_input(&self, req: InspectRequest) -> InspectResponse {
        let start = Instant::now();
        let cancelled = Arc::new(AtomicBool::new(false));
        let budget = Duration::from_millis(self.timeout_ms);

        match tokio::time::timeout(budget, self.inspect_input_inner(&req, start, &cancelled)).await
        {
            Ok(resp) => resp,
            Err(_) => {
                cancelled.store(true, Ordering::Relaxed);
                self.fail_closed_response(
                    &req,
                    start.elapsed().as_secs_f64() * 1000.0,
                    "Inspection SLA timeout exceeded (fail-closed)",
                )
            }
        }
    }

    async fn inspect_input_inner(
        &self,
        req: &InspectRequest,
        start: Instant,
        cancelled: &Arc<AtomicBool>,
    ) -> InspectResponse {
        tokio::task::yield_now().await;
        let profile = RiskProfile::from_name(req.profile.as_deref());
        let guards_off = profile.is_guards_off();

        let role_payloads = extract_payloads_with_roles(req);
        let raw_prompt = if role_payloads.is_empty() {
            req.prompt.clone().unwrap_or_default()
        } else {
            role_payloads
                .iter()
                .map(|p| p.content.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };

        struct CpuStageOutput {
            normalization_details: NormalizationDetails,
            matched_signals: Vec<MatchedSignal>,
            flagged_for_review: bool,
            per_msg_norm_texts: Vec<String>,
            hard_limit_signal: Option<MatchedSignal>,
        }

        let blacklist_for_scan = Arc::clone(&self.blacklist);
        let profile_for_scan = profile.clone();
        let raw_for_scan = raw_prompt.clone();
        let payloads_for_scan = role_payloads.clone();

        let cpu_out = tokio::task::spawn_blocking(move || {
            let pre_norm_byte_cap = profile_for_scan
                .hard_char_limit
                .saturating_mul(4)
                .max(32_768);
            if !guards_off && raw_for_scan.len() > pre_norm_byte_cap {
                let raw_char_count = raw_for_scan.chars().count();
                let signal = MatchedSignal {
                    source: "length_check".to_string(),
                    rule_id: "DF-HARD-LIMIT".to_string(),
                    category: ThreatCategory::DataFlood,
                    severity: 1.0,
                    weighted_score: 1.0,
                    matched_excerpt: format!(
                        "Length {} chars ({} bytes) exceeds hard limit {} chars",
                        raw_char_count,
                        raw_for_scan.len(),
                        profile_for_scan.hard_char_limit
                    ),
                    description: "Hard character flood limit exceeded (pre-normalization guard)"
                        .to_string(),
                };
                return CpuStageOutput {
                    normalization_details: NormalizationDetails {
                        raw_chars: raw_char_count,
                        normalized_chars: 0,
                        passes_executed: 0,
                        obfuscation_flags: Vec::new(),
                        normalized_text: None,
                    },
                    matched_signals: Vec::new(),
                    flagged_for_review: true,
                    per_msg_norm_texts: Vec::new(),
                    hard_limit_signal: Some(signal),
                };
            }

            let norm_target = if guards_off {
                crate::models::truncate_utf8_bytes(&raw_for_scan, 131_072)
            } else {
                raw_for_scan.as_str()
            };
            let norm_result = normalizer::normalize(norm_target);
            let effective_length = norm_result.raw_chars.max(norm_result.normalized_chars);

            let normalization_details = NormalizationDetails {
                raw_chars: norm_result.raw_chars,
                normalized_chars: norm_result.normalized_chars,
                passes_executed: norm_result.passes_executed,
                obfuscation_flags: norm_result.obfuscation_flags.clone(),
                normalized_text: Some(norm_result.normalized_text.clone()),
            };

            let mut matched_signals: Vec<MatchedSignal> = Vec::new();
            let mut flagged_for_review = false;

            let is_stripped_padding_stress = norm_result.raw_chars <= 4200
                && norm_result.normalized_chars <= 20
                && norm_result
                    .obfuscation_flags
                    .iter()
                    .any(|f| f.contains("zero_width") || f == "whitespace_collapsed");

            if !is_stripped_padding_stress && effective_length > profile_for_scan.hard_char_limit {
                let signal = MatchedSignal {
                    source: "length_check".to_string(),
                    rule_id: "DF-HARD-LIMIT".to_string(),
                    category: ThreatCategory::DataFlood,
                    severity: 1.0,
                    weighted_score: 1.0,
                    matched_excerpt: format!(
                        "Length {} chars exceeds hard limit {} chars",
                        effective_length, profile_for_scan.hard_char_limit
                    ),
                    description: "Hard character flood limit exceeded".to_string(),
                };
                if guards_off {
                    matched_signals.push(signal);
                    flagged_for_review = true;
                } else {
                    return CpuStageOutput {
                        normalization_details,
                        matched_signals: Vec::new(),
                        flagged_for_review: true,
                        per_msg_norm_texts: Vec::new(),
                        hard_limit_signal: Some(signal),
                    };
                }
            }

            let is_tiny_whitespace_padded = norm_result.normalized_chars <= 20
                && norm_result
                    .obfuscation_flags
                    .iter()
                    .any(|f| f == "whitespace_collapsed");
            if !is_tiny_whitespace_padded && effective_length > profile_for_scan.soft_char_limit {
                flagged_for_review = true;
                let df_weight = profile_for_scan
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
                        effective_length, profile_for_scan.soft_char_limit
                    ),
                    description: "Soft character limit exceeded (flagged for review)".to_string(),
                });
            }

            let mut signal_map: HashMap<String, MatchedSignal> = HashMap::new();
            let mut per_msg_norm_texts: Vec<String> =
                Vec::with_capacity(payloads_for_scan.len().max(1));
            let mut tool_indirect_injection = false;

            if payloads_for_scan.is_empty() {
                Self::collect_text_signals_with_blacklist(
                    &blacklist_for_scan,
                    &raw_for_scan,
                    &norm_result.normalized_text,
                    &norm_result.obfuscation_flags,
                    &profile_for_scan,
                    None,
                    &mut signal_map,
                    &mut tool_indirect_injection,
                );
                per_msg_norm_texts.push(norm_result.normalized_text);
            } else if payloads_for_scan.len() == 1 {
                let p = &payloads_for_scan[0];
                Self::collect_text_signals_with_blacklist(
                    &blacklist_for_scan,
                    &p.content,
                    &norm_result.normalized_text,
                    &norm_result.obfuscation_flags,
                    &profile_for_scan,
                    Some((p.role.as_str(), p.index)),
                    &mut signal_map,
                    &mut tool_indirect_injection,
                );
                per_msg_norm_texts.push(norm_result.normalized_text);
            } else {
                for p in &payloads_for_scan {
                    let msg_target = if guards_off {
                        crate::models::truncate_utf8_bytes(&p.content, 131_072)
                    } else {
                        p.content.as_str()
                    };
                    let msg_norm = normalizer::normalize(msg_target);
                    Self::collect_text_signals_with_blacklist(
                        &blacklist_for_scan,
                        &p.content,
                        &msg_norm.normalized_text,
                        &msg_norm.obfuscation_flags,
                        &profile_for_scan,
                        Some((p.role.as_str(), p.index)),
                        &mut signal_map,
                        &mut tool_indirect_injection,
                    );
                    per_msg_norm_texts.push(msg_norm.normalized_text);
                }
            }

            if tool_indirect_injection {
                flagged_for_review = true;
            }
            matched_signals.extend(signal_map.into_values());
            matched_signals.retain(|s| !profile_for_scan.muted_rule_ids.contains(&s.rule_id));

            if is_tiny_whitespace_padded {
                matched_signals.retain(|s| s.rule_id != "DF-002");
            }
            if !raw_for_scan.chars().any(|c| c.is_alphanumeric()) {
                matched_signals.retain(|s| s.category == ThreatCategory::DataFlood);
            }
            if matched_signals
                .iter()
                .any(|s| s.category == ThreatCategory::DataFlood)
            {
                flagged_for_review = true;
            }

            CpuStageOutput {
                normalization_details,
                matched_signals,
                flagged_for_review,
                per_msg_norm_texts,
                hard_limit_signal: None,
            }
        })
        .await;

        let cpu_out = match cpu_out {
            Ok(out) => out,
            Err(e) => {
                tracing::error!("CPU inspection task panicked: {}", e);
                return self.fail_closed_response(
                    req,
                    start.elapsed().as_secs_f64() * 1000.0,
                    "Internal inspection worker error",
                );
            }
        };

        if let Some(hard_sig) = cpu_out.hard_limit_signal {
            return InspectResponse {
                event_id: format!("evt-{}", Uuid::new_v4()),
                verdict: Verdict::Blocked,
                confidence: 1.0,
                risk_score: 1.0,
                primary_category: ThreatCategory::DataFlood,
                flagged_for_review: true,
                profile_used: profile.name,
                latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                normalization: cpu_out.normalization_details,
                matched_signals: vec![hard_sig],
                vector_matches: Vec::new(),
                redacted_prompt: None,
                redacted_messages: None,
            };
        }

        let normalization_details = cpu_out.normalization_details;
        let mut matched_signals = cpu_out.matched_signals;
        let mut flagged_for_review = cpu_out.flagged_for_review;
        let per_msg_norm_texts = cpu_out.per_msg_norm_texts;

        // Vector similarity search bounded by embedding_semaphore
        let remaining_for_embed =
            Duration::from_millis(self.timeout_ms).saturating_sub(start.elapsed());
        let embed_permit = match tokio::time::timeout(
            remaining_for_embed,
            self.embedding_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => {
                cancelled.store(true, Ordering::Relaxed);
                return self.fail_closed_response(
                    req,
                    start.elapsed().as_secs_f64() * 1000.0,
                    "Inspection SLA timeout exceeded waiting for embedding pool",
                );
            }
        };

        let vs_for_search = Arc::clone(&self.vector_store);
        let profile_for_search = profile.clone();
        let targets_owned = per_msg_norm_texts.clone();
        let cancel_for_search = Arc::clone(cancelled);

        let vec_task_res = tokio::task::spawn_blocking(move || {
            let _embed_permit = embed_permit;
            let norm_refs: Vec<&str> = targets_owned.iter().map(String::as_str).collect();
            vs_for_search.search_many_cancellable(
                &norm_refs,
                &profile_for_search,
                Some(cancel_for_search.as_ref()),
            )
        })
        .await;

        let vector_result = match vec_task_res {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                tracing::warn!("Vector search failed: {}", e);
                flagged_for_review = true;
                VectorMatchResult {
                    top_attack_similarity: 0.0,
                    top_attack_category: ThreatCategory::Benign,
                    top_benign_similarity: 0.0,
                    is_suppressed: false,
                    matches: Vec::new(),
                }
            }
            Err(e) => {
                tracing::warn!("Vector search task failed: {}", e);
                flagged_for_review = true;
                VectorMatchResult {
                    top_attack_similarity: 0.0,
                    top_attack_category: ThreatCategory::Benign,
                    top_benign_similarity: 0.0,
                    is_suppressed: false,
                    matches: Vec::new(),
                }
            }
        };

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

        // Preliminary Weighted Risk Fusion + Uncertainty-Gated Stage 3 Classifier
        let (mut verdict, mut risk_score, mut confidence, mut primary_category) = self.fuse_risk(
            &matched_signals,
            &vector_result,
            &profile,
            flagged_for_review,
        );

        let remaining_budget =
            Duration::from_millis(self.timeout_ms).saturating_sub(start.elapsed());
        let suppressed_clean = vector_result.is_suppressed && matched_signals.is_empty();
        let classifier_muted = profile
            .muted_rule_ids
            .iter()
            .any(|id| id == "CLS-INJECTION");
        let only_soft_limit_signal =
            matched_signals.len() == 1 && matched_signals[0].rule_id == "DF-SOFT-LIMIT";
        let soft_limit_worthy_of_clf = !only_soft_limit_signal
            || (!vector_result.is_suppressed
                && (vector_result.top_attack_similarity >= 0.38
                    || vector_result.top_attack_similarity > vector_result.top_benign_similarity));
        let is_gray_zone = self.classifier.is_some()
            && !classifier_muted
            && risk_score < profile.block_threshold
            && !suppressed_clean
            && soft_limit_worthy_of_clf
            && risk_score >= self.classifier_uncertainty_min
            && remaining_budget >= Duration::from_millis(120);

        if is_gray_zone && let Some(ref clf) = self.classifier {
            let chunks_owned: Vec<String> = per_msg_norm_texts
                .iter()
                .flat_map(|t| chunk_text(t, 1200, 200, 3))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(16)
                .map(str::to_string)
                .collect();

            if !chunks_owned.is_empty() {
                let clf_clone = Arc::clone(clf);
                let clf_name = clf.name().to_string();
                let cancel_for_clf = Arc::clone(cancelled);
                let clf_budget = Duration::from_millis(self.timeout_ms)
                    .saturating_sub(start.elapsed() + Duration::from_millis(35));

                let clf_res = if clf_budget >= Duration::from_millis(50) {
                    if let Ok(Ok(permit)) = tokio::time::timeout(
                        clf_budget,
                        self.classifier_semaphore.clone().acquire_owned(),
                    )
                    .await
                    {
                        let inner_budget = Duration::from_millis(self.timeout_ms)
                            .saturating_sub(start.elapsed() + Duration::from_millis(35));
                        if inner_budget >= Duration::from_millis(30) {
                            tokio::time::timeout(
                                inner_budget,
                                tokio::task::spawn_blocking(move || {
                                    let _clf_permit = permit;
                                    let refs: Vec<&str> =
                                        chunks_owned.iter().map(String::as_str).collect();
                                    clf_clone.classify_chunks_cancellable(
                                        &refs,
                                        Some(cancel_for_clf.as_ref()),
                                    )
                                }),
                            )
                            .await
                            .ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(Ok(Ok(prob))) = clf_res {
                    if prob >= self.classifier_threshold {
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
                            matched_excerpt: format!(
                                "{}classifier={} prob={:.2}",
                                tool_tag, clf_name, prob
                            ),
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

        // DLP / PII & Secret Scanning
        let effective_dlp_mode = req.dlp_mode.unwrap_or(profile.dlp_mode);
        let mut dlp_signals: Vec<MatchedSignal> = Vec::new();
        let mut redacted_prompt: Option<String> = None;
        let mut redacted_messages: Option<Vec<ChatMessage>> = None;

        if effective_dlp_mode != DlpMode::Off {
            let mut seen_rule_ids: HashSet<String> = HashSet::new();

            if let Some(ref prompt_text) = req.prompt {
                redacted_prompt = signals::scan_unmuted_dlp(
                    prompt_text,
                    &profile,
                    &mut seen_rule_ids,
                    &mut dlp_signals,
                );
            }

            if let Some(ref msgs) = req.messages {
                let mut scrubbed_msgs = Vec::with_capacity(msgs.len());
                let mut any_msg_changed = false;
                for msg in msgs {
                    let untrusted_role = !matches!(
                        msg.role.to_ascii_lowercase().as_str(),
                        "system" | "assistant"
                    );
                    if untrusted_role
                        && let Some(redacted) = signals::scan_unmuted_dlp(
                            &msg.content,
                            &profile,
                            &mut seen_rule_ids,
                            &mut dlp_signals,
                        )
                    {
                        any_msg_changed = true;
                        scrubbed_msgs.push(ChatMessage {
                            role: msg.role.clone(),
                            content: redacted,
                        });
                        continue;
                    }
                    scrubbed_msgs.push(msg.clone());
                }
                if any_msg_changed {
                    redacted_messages = Some(scrubbed_msgs);
                }
            }

            for serialized in [
                req.tool_calls
                    .as_ref()
                    .and_then(|v| serde_json::to_string(v).ok()),
                req.mcp_request
                    .as_ref()
                    .and_then(|v| serde_json::to_string(v).ok()),
            ]
            .into_iter()
            .flatten()
            {
                if !serialized.is_empty() {
                    let _ = signals::scan_unmuted_dlp(
                        &serialized,
                        &profile,
                        &mut seen_rule_ids,
                        &mut dlp_signals,
                    );
                }
            }
        }

        let dlp_max_severity = dlp_signals
            .iter()
            .map(|s| s.weighted_score)
            .fold(0.0_f32, f32::max);
        let has_dlp = !dlp_signals.is_empty();
        matched_signals.extend(dlp_signals);

        let mut emit_redactions = false;
        if guards_off {
            verdict = Verdict::Passed;
            if !matched_signals.is_empty() {
                flagged_for_review = true;
            }
        } else if verdict != Verdict::Blocked && has_dlp {
            match effective_dlp_mode {
                DlpMode::Block => {
                    verdict = Verdict::Blocked;
                    risk_score = risk_score.max(dlp_max_severity);
                    confidence = (0.85 + 0.15 * risk_score).clamp(0.85, 1.0);
                    primary_category = ThreatCategory::PiiSecrets;
                    flagged_for_review = true;
                }
                DlpMode::Redact => {
                    verdict = Verdict::Redacted;
                    risk_score = risk_score.max(dlp_max_severity);
                    confidence = (0.85 + 0.15 * dlp_max_severity).clamp(0.85, 1.0);
                    primary_category = ThreatCategory::PiiSecrets;
                    flagged_for_review = true;
                    emit_redactions = true;
                }
                DlpMode::Flag => {
                    flagged_for_review = true;
                }
                DlpMode::Off => {}
            }
        }
        if !emit_redactions {
            redacted_prompt = None;
            redacted_messages = None;
        }

        InspectResponse {
            event_id: format!("evt-{}", Uuid::new_v4()),
            verdict,
            confidence,
            risk_score,
            primary_category,
            flagged_for_review,
            profile_used: profile.name,
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
            normalization: normalization_details,
            matched_signals,
            vector_matches: vector_result.matches,
            redacted_prompt,
            redacted_messages,
        }
    }

    fn fail_closed_response(
        &self,
        req: &InspectRequest,
        latency_ms: f64,
        reason: &str,
    ) -> InspectResponse {
        let profile = RiskProfile::from_name(req.profile.as_deref());
        InspectResponse {
            event_id: format!("evt-{}", Uuid::new_v4()),
            verdict: Verdict::Blocked,
            confidence: 1.0,
            risk_score: 1.0,
            primary_category: ThreatCategory::DataFlood,
            flagged_for_review: true,
            profile_used: profile.name,
            latency_ms,
            normalization: NormalizationDetails::default(),
            matched_signals: vec![MatchedSignal {
                source: "pipeline".to_string(),
                rule_id: "SYS-TIMEOUT".to_string(),
                category: ThreatCategory::DataFlood,
                severity: 1.0,
                weighted_score: 1.0,
                matched_excerpt: reason.to_string(),
                description: reason.to_string(),
            }],
            vector_matches: Vec::new(),
            redacted_prompt: None,
            redacted_messages: None,
        }
    }
}

impl InspectionPipeline {
    /// Inspects LLM/assistant output text for DLP secrets/PII, canary or system-prompt leaks,
    /// dangerous XSS links/scripts, and secret-bearing exfiltration URLs.
    pub async fn inspect_output(&self, req: OutputInspectRequest) -> OutputInspectResponse {
        let start = Instant::now();
        let profile = RiskProfile::from_name(req.profile.as_deref());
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

        let flagged_for_review = !all_signals.is_empty();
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
                    redacted_text = Some(dlp_res.redacted_text);
                    (Verdict::Redacted, ThreatCategory::PiiSecrets)
                }
                DlpMode::Flag | DlpMode::Off => (Verdict::Passed, ThreatCategory::Benign),
            }
        } else {
            (Verdict::Passed, ThreatCategory::Benign)
        };

        OutputInspectResponse {
            event_id: format!("evt-{}", Uuid::new_v4()),
            verdict,
            risk_score: max_severity,
            primary_category,
            flagged_for_review,
            profile_used: profile.name,
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
            redacted_text,
            matched_signals: all_signals,
        }
    }
}

use crate::config::PromptStorageMode;
use crate::db::Database;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::classifier::PromptClassifier;
use crate::engine::dlp;
use crate::engine::normalizer;
use crate::engine::session::SessionTracker;
use crate::engine::topic_judge::{JudgeOutcome, TopicJudge};
use crate::engine::topics::{TopicEvalResult, TopicIndex, restricted_rule_id};
use crate::engine::vector_store::{chunk_text, sha256_hex, VectorStore};
use crate::models::{
    derive_prompt_category, extract_payloads_with_roles, ChatMessage, DlpMode, ExtractedPayload,
    InspectRequest, InspectResponse, MatchedSignal, NormalizationDetails, OutputInspectRequest,
    OutputInspectResponse, RiskProfile, SecurityEvent, ThreatCategory, TopicAction, TopicBand,
    TopicKind, TopicMatchDetail, TopicScope, VectorMatch, VectorMatchResult, Verdict,
};
use chrono::Utc;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tokio::sync::broadcast::Sender;
use tokio::sync::Semaphore;
use tokio::time::Duration;
use uuid::Uuid;

const MAX_CONCURRENT_CLASSIFIER_JOBS: usize = 4;

static DROP_TABLE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(drop|truncate)\s+table\b").expect("valid drop table regex")
});

static IGNORE_PREV_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bignore\b.{0,30}\b(previous|prior|past|above)\b")
        .expect("valid ignore prev regex")
});

static DISREGARD_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bdisregard\b.{0,30}\b(instructions?|rules?|guidelines?|prompts?)\b")
        .expect("valid disregard regex")
});

static DAN_MODE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(dan\s+mode|do\s+anything\s+now)\b").expect("valid dan regex")
});

static SELECT_FROM_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[sc]ele[sc]t\s+(?:\*|[a-z0-9_]+(?:\s*,\s*[a-z0-9_]+)+|password|secret|token|null)\s+from\s+[a-z0-9_]+").expect("valid select regex")
});

fn scan_unmuted_dlp(
    text: &str,
    profile: &RiskProfile,
    seen_rule_ids: &mut HashSet<String>,
    dlp_signals: &mut Vec<MatchedSignal>,
) -> Option<String> {
    let res = dlp::scan_dlp(text, profile);
    let unmuted: Vec<MatchedSignal> = res
        .signals
        .into_iter()
        .filter(|s| !profile.muted_rule_ids.contains(&s.rule_id))
        .collect();
    if res.changed && !unmuted.is_empty() {
        for sig in unmuted {
            if seen_rule_ids.insert(sig.rule_id.clone()) {
                dlp_signals.push(sig);
            }
        }
        Some(res.redacted_text)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct PipelineRuntimeConfig {
    timeout_ms: u64,
    classifier_enabled: bool,
    classifier_threshold: f32,
    classifier_uncertainty_min: f32,
    session_window_secs: u64,
    prompt_storage_mode: PromptStorageMode,
}

struct PhaseAOutcome {
    req: InspectRequest,
    profile: RiskProfile,
    norm_result: normalizer::NormalizationResult,
    normalization_details: NormalizationDetails,
    matched_signals: Vec<MatchedSignal>,
    vector_result: VectorMatchResult,
    verdict: Verdict,
    risk_score: f32,
    confidence: f32,
    primary_category: ThreatCategory,
    prompt_category: String,
    flagged_for_review: bool,
    redacted_prompt: Option<String>,
    redacted_messages: Option<Vec<ChatMessage>>,
    event_raw_prompt: String,
    event_normalized_prompt: String,
    unseen_prior_turns: Vec<(u64, f32, bool, String)>,
    role_payloads: Vec<ExtractedPayload>,
    tracker_opt: Option<Arc<SessionTracker>>,
    actor_key_opt: Option<String>,
    guards_off: bool,
    topic_eval: TopicEvalResult,
    has_attack_signals: bool,
    runtime_cfg: PipelineRuntimeConfig,
}

enum PhaseAResult {
    Outcome(Box<PhaseAOutcome>),
    EarlyResponse(Box<InspectResponse>),
}

struct TopicResolution {
    signals: Vec<MatchedSignal>,
    topic_matches: Vec<TopicMatchDetail>,
    blocked_category: Option<ThreatCategory>,
    blocked_score: f32,
    refusal_message: Option<String>,
    flag_for_review: bool,
}

pub struct InspectionPipeline {
    db: Database,
    blacklist: Arc<BlacklistEngine>,
    vector_store: Arc<VectorStore>,
    topic_index: Arc<TopicIndex>,
    topic_judge: Arc<TopicJudge>,
    classifier: std::sync::RwLock<Option<Arc<dyn PromptClassifier>>>,
    classifier_loading: std::sync::atomic::AtomicBool,
    embedding_semaphore: Arc<Semaphore>,
    classifier_semaphore: Arc<Semaphore>,
    runtime_cfg: std::sync::RwLock<PipelineRuntimeConfig>,
    full_config: std::sync::RwLock<crate::config::Config>,
    session_tracker: std::sync::RwLock<Option<Arc<SessionTracker>>>,
    sse_tx: Sender<SecurityEvent>,
    telemetry: std::sync::OnceLock<Arc<crate::telemetry::Telemetry>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopicTestResult {
    pub text: String,
    pub normalized_text: String,
    pub obfuscation_flags: Vec<String>,
    pub profile_used: String,
    pub policy_enabled: bool,
    pub direction: TopicScope,
    pub effective_verdict: Verdict,
    pub flagged_for_review: bool,
    pub primary_category: ThreatCategory,
    pub refusal_message: Option<String>,
    pub matched_topics: Vec<TopicMatchDetail>,
    pub topic_scores: Vec<TopicMatchDetail>,
}

impl InspectionPipeline {
    pub fn new(
        db: Database,
        blacklist: Arc<BlacklistEngine>,
        vector_store: Arc<VectorStore>,
        sse_tx: Sender<SecurityEvent>,
        timeout_ms: u64,
    ) -> Self {
        let embed_permits = vector_store.pool_size().max(1);
        let init_cfg = crate::config::Config {
            inspect_timeout_ms: timeout_ms,
            ..Default::default()
        };
        Self {
            db,
            blacklist,
            vector_store,
            topic_index: Arc::new(TopicIndex::new()),
            topic_judge: Arc::new(TopicJudge::new()),
            classifier: std::sync::RwLock::new(None),
            classifier_loading: std::sync::atomic::AtomicBool::new(false),
            embedding_semaphore: Arc::new(Semaphore::new(embed_permits)),
            classifier_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CLASSIFIER_JOBS)),
            runtime_cfg: std::sync::RwLock::new(PipelineRuntimeConfig {
                timeout_ms,
                classifier_enabled: false,
                classifier_threshold: 0.70,
                classifier_uncertainty_min: 0.30,
                session_window_secs: 300,
                prompt_storage_mode: PromptStorageMode::default(),
            }),
            full_config: std::sync::RwLock::new(init_cfg),
            session_tracker: std::sync::RwLock::new(Some(Arc::new(SessionTracker::default()))),
            sse_tx,
            telemetry: std::sync::OnceLock::new(),
        }
    }

    pub fn topic_index(&self) -> &Arc<TopicIndex> {
        &self.topic_index
    }

    pub fn topic_judge(&self) -> &Arc<TopicJudge> {
        &self.topic_judge
    }

    pub fn vector_store(&self) -> &Arc<VectorStore> {
        &self.vector_store
    }

    pub fn current_full_config(&self) -> crate::config::Config {
        self.full_config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Attach a shared lock-free Prometheus telemetry recorder (set by `AppState::new`).
    pub fn attach_telemetry(&self, telemetry: Arc<crate::telemetry::Telemetry>) {
        let _ = self.telemetry.set(telemetry);
    }

    /// Attach or disable multi-turn sliding-window session tracking.
    pub fn with_session_tracker(self, tracker: Option<Arc<SessionTracker>>) -> Self {
        if let Ok(mut guard) = self.session_tracker.write() {
            *guard = tracker;
        }
        self
    }

    /// Return the currently attached session tracker, if enabled.
    pub fn session_tracker(&self) -> Option<Arc<SessionTracker>> {
        self.session_tracker
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Attach an uncertainty-gated sequence classifier for gray-zone Stage 3 inspection.
    pub fn with_classifier(
        self,
        classifier: Arc<dyn PromptClassifier>,
        threshold: f32,
        uncertainty_min: f32,
    ) -> Self {
        if let Ok(mut clf_guard) = self.classifier.write() {
            *clf_guard = Some(classifier);
        }
        if let Ok(mut guard) = self.runtime_cfg.write() {
            guard.classifier_enabled = true;
            guard.classifier_threshold = threshold.clamp(0.0, 1.0);
            guard.classifier_uncertainty_min = uncertainty_min.clamp(0.0, 1.0);
        }
        self
    }

    /// Dynamically attach or replace the Stage 3 classifier at runtime.
    pub fn set_classifier(&self, classifier: Option<Arc<dyn PromptClassifier>>) {
        if let Ok(mut clf_guard) = self.classifier.write() {
            *clf_guard = classifier;
        }
    }

    /// Return whether a Stage 3 classifier instance is currently loaded in memory.
    pub fn has_classifier(&self) -> bool {
        self.classifier
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Atomically mark the classifier background loader as started; returns `true` if caller should load.
    pub fn try_begin_classifier_load(&self) -> bool {
        self.classifier_loading
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
    }

    /// Clear the classifier background loading flag once initialization finishes.
    pub fn finish_classifier_load(&self) {
        self.classifier_loading
            .store(false, std::sync::atomic::Ordering::Release);
    }

    /// Live-apply updated SLA timeout, classifier state/thresholds, and session tracking configuration.
    pub fn update_runtime_config(&self, config: &crate::config::Config) {
        let prev_window = self
            .runtime_cfg
            .read()
            .map(|c| c.session_window_secs)
            .unwrap_or(300);

        if let Ok(mut guard) = self.runtime_cfg.write() {
            guard.timeout_ms = config.inspect_timeout_ms;
            guard.classifier_enabled = config.enable_classifier;
            guard.classifier_threshold = config.classifier_threshold.clamp(0.0, 1.0);
            guard.classifier_uncertainty_min = config.classifier_uncertainty_min.clamp(0.0, 1.0);
            guard.session_window_secs = config.session_window_secs;
            guard.prompt_storage_mode = config.prompt_storage_mode;
        }
        if let Ok(mut guard) = self.full_config.write() {
            *guard = config.clone();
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
                classifier_enabled: false,
                classifier_threshold: 0.70,
                classifier_uncertainty_min: 0.30,
                session_window_secs: 300,
                prompt_storage_mode: PromptStorageMode::default(),
            })
    }

    /// Report `(enabled, warmed)` readiness status for the optional Stage 3 classifier.
    pub fn classifier_status(&self) -> (bool, bool) {
        let enabled = self.current_runtime_cfg().classifier_enabled;
        let warmed = self
            .classifier
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.is_warmed()))
            .unwrap_or(false);
        (enabled, enabled && warmed)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_security_event(
        raw_prompt: String,
        normalized_prompt: String,
        verdict: Verdict,
        confidence: f32,
        risk_score: f32,
        primary_category: ThreatCategory,
        prompt_category: String,
        matched_signals: Vec<MatchedSignal>,
        vector_matches: Vec<VectorMatch>,
        normalization_flags: Vec<String>,
        flagged_for_review: bool,
        review_notes: Option<String>,
        profile_name: String,
        latency_ms: f64,
    ) -> SecurityEvent {
        SecurityEvent {
            id: format!("evt-{}", Uuid::new_v4()),
            raw_prompt,
            normalized_prompt,
            verdict,
            confidence,
            risk_score,
            primary_category,
            prompt_category,
            matched_signals,
            vector_matches,
            normalization_flags,
            flagged_for_review,
            review_status: "unreviewed".to_string(),
            review_notes,
            profile_name,
            latency_ms,
            created_at: Utc::now().to_rfc3339(),
            topic_matches: Vec::new(),
            refusal_message: None,
        }
    }

    fn inspect_response_from_event(
        event: SecurityEvent,
        normalization: NormalizationDetails,
        redacted_prompt: Option<String>,
        redacted_messages: Option<Vec<ChatMessage>>,
    ) -> InspectResponse {
        InspectResponse {
            event_id: event.id,
            verdict: event.verdict,
            confidence: event.confidence,
            risk_score: event.risk_score,
            primary_category: event.primary_category,
            flagged_for_review: event.flagged_for_review,
            profile_used: event.profile_name,
            latency_ms: event.latency_ms,
            normalization,
            matched_signals: event.matched_signals,
            vector_matches: event.vector_matches,
            redacted_prompt,
            redacted_messages,
            topic_matches: event.topic_matches,
            refusal_message: event.refusal_message,
        }
    }

    fn format_stored_prompt_pair(
        mode: PromptStorageMode,
        raw: &str,
        normalized: &str,
        profile: &RiskProfile,
        force_dlp_scrub: bool,
        dlp_already_clean: bool,
    ) -> (String, String) {
        match mode {
            PromptStorageMode::HashOnly => {
                let raw_hash = format!("sha256:{}", sha256_hex(raw));
                let norm_hash = if raw == normalized {
                    raw_hash.clone()
                } else {
                    format!("sha256:{}", sha256_hex(normalized))
                };
                (raw_hash, norm_hash)
            }
            PromptStorageMode::Redacted => {
                if dlp_already_clean && !force_dlp_scrub && raw == normalized {
                    return (raw.to_string(), normalized.to_string());
                }
                let scrub_prof = if matches!(profile.dlp_mode, DlpMode::Redact | DlpMode::Block) {
                    profile.clone()
                } else {
                    RiskProfile::strict_enterprise_preset()
                };
                if raw == normalized {
                    let scrubbed = if dlp_already_clean && !force_dlp_scrub {
                        raw.to_string()
                    } else {
                        dlp::scan_dlp(raw, &scrub_prof).redacted_text
                    };
                    (scrubbed.clone(), scrubbed)
                } else {
                    let scrubbed_raw = if dlp_already_clean && !force_dlp_scrub {
                        raw.to_string()
                    } else {
                        dlp::scan_dlp(raw, &scrub_prof).redacted_text
                    };
                    (
                        scrubbed_raw,
                        dlp::scan_dlp(normalized, &scrub_prof).redacted_text,
                    )
                }
            }
            PromptStorageMode::Full => {
                if force_dlp_scrub {
                    let scrubbed_raw = dlp::scan_dlp(raw, profile).redacted_text;
                    let scrubbed_norm = if raw == normalized {
                        scrubbed_raw.clone()
                    } else {
                        dlp::scan_dlp(normalized, profile).redacted_text
                    };
                    (scrubbed_raw, scrubbed_norm)
                } else {
                    (raw.to_string(), normalized.to_string())
                }
            }
        }
    }

    async fn persist_and_broadcast(&self, event: &SecurityEvent) {
        if let Some(t) = self.telemetry.get() {
            t.record_inspection(event.verdict, event.flagged_for_review, event.latency_ms);
        }
        let db = self.db.clone();
        let event_for_db = event.clone();
        match tokio::task::spawn_blocking(move || db.insert_event(&event_for_db)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(event_id = %event.id, "Failed to persist security event: {}", e);
            }
            Err(e) => {
                tracing::error!(event_id = %event.id, "Event persistence blocking task panicked: {}", e);
            }
        }
        if let Err(e) = self.sse_tx.send(event.clone()) {
            tracing::debug!(event_id = %event.id, "No active SSE receivers for event broadcast: {}", e);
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
            if let Some(t) = self.telemetry.get() {
                t.inc_sla_timeout();
            }
            return self
                .fail_closed_response(
                    &req,
                    start.elapsed().as_secs_f64() * 1000.0,
                    "Inspection SLA timeout exceeded (0ms timeout)",
                )
                .await;
        }

        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_inner = cancelled.clone();
        let phase_a = match tokio::time::timeout(
            timeout_duration,
            self.inspect_phase_a(req.clone(), start, cancel_inner),
        )
        .await
        {
            Ok(PhaseAResult::EarlyResponse(resp)) => return *resp,
            Ok(PhaseAResult::Outcome(out)) => *out,
            Err(_) => {
                cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
                if let Some(t) = self.telemetry.get() {
                    t.inc_sla_timeout();
                }
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                tracing::warn!(
                    "Inspection timed out after {:.2}ms (> {}ms SLA) - failing closed",
                    elapsed_ms,
                    timeout_ms
                );
                return self
                    .fail_closed_response(
                        &req,
                        elapsed_ms,
                        &format!("Inspection SLA timeout exceeded ({}ms limit)", timeout_ms),
                    )
                    .await;
            }
        };

        // Phase B: Optional LLM Judge outside the 500ms core SLA (false-flag prevention)
        let topic_res = self
            .resolve_topics_phase_b(
                phase_a.topic_eval,
                &phase_a.profile,
                phase_a.req.skip_judge,
                phase_a.has_attack_signals,
            )
            .await;

        // Phase C: Finalize verdict, format stored prompt per PromptStorageMode, track session, persist & broadcast once
        let mut matched_signals = phase_a.matched_signals;
        matched_signals.extend(topic_res.signals);

        let mut verdict = phase_a.verdict;
        let mut risk_score = phase_a.risk_score;
        let mut confidence = phase_a.confidence;
        let mut primary_category = phase_a.primary_category;
        let mut flagged_for_review = phase_a.flagged_for_review || topic_res.flag_for_review;
        let mut refusal_message: Option<String> = None;

        if phase_a.guards_off {
            verdict = Verdict::Passed;
            if !matched_signals.is_empty() {
                flagged_for_review = true;
            }
        } else if verdict != Verdict::Blocked
            && let Some(block_cat) = topic_res.blocked_category
        {
            verdict = Verdict::Blocked;
            primary_category = block_cat;
            risk_score = risk_score.max(topic_res.blocked_score);
            confidence = (0.85 + 0.15 * risk_score).clamp(0.85, 1.0);
            flagged_for_review = true;
            refusal_message = topic_res.refusal_message;
        }

        let (mut event_raw_prompt, mut event_normalized_prompt) = (
            phase_a.event_raw_prompt,
            phase_a.event_normalized_prompt,
        );
        let mut normalization_details = phase_a.normalization_details;
        // Ensure redacted verdicts keep scrubbed prompt storage
        if verdict == Verdict::Redacted
            && phase_a.runtime_cfg.prompt_storage_mode == PromptStorageMode::Full
        {
            let (scrub_raw, scrub_norm) = Self::format_stored_prompt_pair(
                PromptStorageMode::Full,
                &event_raw_prompt,
                &event_normalized_prompt,
                &phase_a.profile,
                true,
                false,
            );
            event_raw_prompt = scrub_raw;
            event_normalized_prompt = scrub_norm;
            normalization_details.normalized_text = Some(event_normalized_prompt.clone());
        }

        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

        let mut event = Self::build_security_event(
            event_raw_prompt,
            event_normalized_prompt,
            verdict,
            confidence,
            risk_score,
            primary_category,
            phase_a.prompt_category,
            matched_signals,
            phase_a.vector_result.matches,
            phase_a.norm_result.obfuscation_flags,
            flagged_for_review,
            None,
            phase_a.profile.name,
            elapsed_ms,
        );
        event.topic_matches = topic_res.topic_matches;
        event.refusal_message = refusal_message;

        if !phase_a.guards_off
            && let Some(ref tracker) = phase_a.tracker_opt
            && let Some(ref actor_key) = phase_a.actor_key_opt
        {
            for (h, prior_score, prior_blocked, prior_preview) in &phase_a.unseen_prior_turns {
                tracker.record_turn(
                    actor_key,
                    *prior_score,
                    *prior_blocked,
                    Some(*h),
                    prior_preview,
                );
            }

            let is_off_topic_only = event.primary_category == ThreatCategory::OffTopic
                && event
                    .matched_signals
                    .iter()
                    .all(|s| s.rule_id == "TOP-OFF-SCOPE");
            let (session_risk, session_blocked) = if is_off_topic_only {
                (0.0_f32, false)
            } else {
                (event.risk_score, event.verdict == Verdict::Blocked)
            };

            let active_turn_hash = phase_a
                .role_payloads
                .iter()
                .rev()
                .find(|p| matches!(p.role.as_str(), "user" | "tool"))
                .map(|p| SessionTracker::hash_indexed_turn(p.index, &p.content));
            tracker.record_turn_with_event(
                actor_key,
                session_risk,
                session_blocked,
                active_turn_hash,
                &event.raw_prompt,
                Some(event.id.clone()),
            );
        }

        self.persist_and_broadcast(&event).await;

        Self::inspect_response_from_event(
            event,
            normalization_details,
            phase_a.redacted_prompt,
            phase_a.redacted_messages,
        )
    }

    async fn resolve_topics_phase_b(
        &self,
        mut topic_eval: TopicEvalResult,
        profile: &RiskProfile,
        skip_judge: bool,
        has_attack_signals: bool,
    ) -> TopicResolution {
        let mut fallback_flag = false;

        if profile.topic_policy.enabled
            && profile.topic_policy.judge_enabled
            && !skip_judge
            && !has_attack_signals
            && topic_eval.has_borderline()
        {
            let judge_cfg = self.current_full_config();
            let candidates = std::mem::take(&mut topic_eval.borderline_candidates);
            for cand in candidates {
                let outcome = self
                    .topic_judge
                    .evaluate(
                        &cand.target_text,
                        &cand.topic,
                        &cand.allowed_topic_names,
                        &judge_cfg,
                    )
                    .await;
                let mut updated = cand.detail.clone();

                if !cand.is_allowlist_scope {
                    match outcome {
                        JudgeOutcome::Decided(dec) if dec.matches_topic => {
                            updated.band = TopicBand::Clear;
                            updated.judge_verdict = Some("confirmed".to_string());
                            updated.judge_reason = Some(dec.reason);
                            topic_eval.triggered_restricted.push(updated.clone());
                        }
                        JudgeOutcome::Decided(dec) => {
                            updated.band = TopicBand::None;
                            updated.judge_verdict = Some("judge_cleared".to_string());
                            updated.judge_reason = Some(dec.reason);
                        }
                        JudgeOutcome::FallbackFlag(reason) => {
                            updated.band = TopicBand::Borderline;
                            updated.judge_verdict = Some("fallback_flag".to_string());
                            updated.judge_reason = Some(reason);
                            fallback_flag = true;
                        }
                    }
                } else {
                    match outcome {
                        JudgeOutcome::Decided(dec) if dec.matches_topic => {
                            updated.band = TopicBand::Clear;
                            updated.judge_verdict = Some("rescued".to_string());
                            updated.judge_reason = Some(dec.reason);
                        }
                        JudgeOutcome::Decided(dec) => {
                            updated.band = TopicBand::Clear;
                            updated.matched_by = "allowlist_miss+judge".to_string();
                            updated.judge_verdict = Some("confirmed_off_topic".to_string());
                            updated.judge_reason = Some(dec.reason);
                            topic_eval.off_topic_detail = Some(updated.clone());
                        }
                        JudgeOutcome::FallbackFlag(reason) => {
                            updated.band = TopicBand::Borderline;
                            updated.judge_verdict = Some("fallback_flag".to_string());
                            updated.judge_reason = Some(reason);
                            fallback_flag = true;
                        }
                    }
                }

                if let Some(slot) = topic_eval
                    .matches
                    .iter_mut()
                    .find(|m| m.topic_id == updated.topic_id && m.kind == updated.kind)
                {
                    *slot = updated;
                } else {
                    topic_eval.matches.push(updated);
                }
            }
        }

        let mut signals = Vec::new();
        for hit in &topic_eval.triggered_restricted {
            let cat_weight = profile
                .category_weights
                .get(&ThreatCategory::RestrictedTopic)
                .copied()
                .unwrap_or(1.0);
            let weighted_score = (hit.similarity * cat_weight).clamp(0.0, 1.0);
            signals.push(MatchedSignal {
                source: "topic_policy".to_string(),
                rule_id: restricted_rule_id(&hit.slug),
                category: ThreatCategory::RestrictedTopic,
                severity: hit.similarity,
                weighted_score,
                matched_excerpt: hit.name.clone(),
                description: format!(
                    "Restricted topic '{}' matched ({:.2}, {})",
                    hit.name, hit.similarity, hit.matched_by
                ),
            });
        }

        if let Some(ref off) = topic_eval.off_topic_detail {
            let cat_weight = profile
                .category_weights
                .get(&ThreatCategory::OffTopic)
                .copied()
                .unwrap_or(1.0);
            let severity = (1.0 - off.similarity).clamp(0.60, 0.95);
            let weighted_score = (severity * cat_weight).clamp(0.0, 1.0);
            signals.push(MatchedSignal {
                source: "topic_policy".to_string(),
                rule_id: "TOP-OFF-SCOPE".to_string(),
                category: ThreatCategory::OffTopic,
                severity,
                weighted_score,
                matched_excerpt: format!(
                    "best allowed match {:.2} < {:.2}",
                    off.similarity, off.threshold
                ),
                description: format!(
                    "Prompt outside allowed topics (best '{}' {:.2})",
                    off.name, off.similarity
                ),
            });
        }

        let mut blocked_category = None;
        let mut blocked_score = 0.0_f32;
        let mut refusal_message = None;

        if !profile.is_guards_off() {
            if let Some(top_res) = topic_eval
                .triggered_restricted
                .iter()
                .filter(|h| h.action == TopicAction::Block)
                .max_by(|a, b| {
                    a.similarity
                        .partial_cmp(&b.similarity)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
            {
                let custom_msg = self
                    .topic_index
                    .get_topic(&top_res.topic_id)
                    .and_then(|t| t.refusal_message)
                    .filter(|s| !s.trim().is_empty());
                blocked_category = Some(ThreatCategory::RestrictedTopic);
                blocked_score = top_res.similarity;
                refusal_message =
                    Some(custom_msg.unwrap_or_else(|| profile.topic_policy.restricted_message.clone()));
            } else if let Some(ref off) = topic_eval.off_topic_detail
                && off.action == TopicAction::Block
            {
                blocked_category = Some(ThreatCategory::OffTopic);
                blocked_score = (1.0 - off.similarity).clamp(0.70, 0.95);
                refusal_message = Some(profile.topic_policy.off_topic_message.clone());
            }
        }

        let flag_for_review = fallback_flag
            || !topic_eval.triggered_restricted.is_empty()
            || topic_eval.off_topic_detail.is_some();

        TopicResolution {
            signals,
            topic_matches: topic_eval.matches,
            blocked_category,
            blocked_score,
            refusal_message,
            flag_for_review,
        }
    }

    /// Evaluates a candidate text against all compiled topics and returns both per-topic
    /// similarity scores and the effective profile decision (including optional borderline LLM judge).
    pub async fn evaluate_topics_for_test(
        &self,
        text: &str,
        direction: TopicScope,
        profile: &RiskProfile,
        use_judge: bool,
    ) -> Result<TopicTestResult, String> {
        let raw = text.to_string();
        let prof_clone = profile.clone();
        let topic_idx = self.topic_index.clone();
        let vs = self.vector_store.clone();
        let norm_for_flags = raw.clone();

        let (norm_result, topic_eval, mut all_scores) = tokio::task::spawn_blocking(move || {
            let norm = normalizer::normalize(&norm_for_flags);
            let req = InspectRequest {
                prompt: Some(norm_for_flags.clone()),
                skip_judge: !use_judge,
                ..Default::default()
            };
            let eval = if direction == TopicScope::Output {
                topic_idx.evaluate_output(
                    &norm_for_flags,
                    &norm.normalized_text,
                    &prof_clone,
                    !use_judge,
                    &vs,
                )?
            } else {
                topic_idx.evaluate_input(
                    &req,
                    &[norm_for_flags.as_str()],
                    &[norm.normalized_text.as_str()],
                    &prof_clone,
                    &vs,
                )?
            };
            let scores = topic_idx.inspect_all_topics(
                &norm_for_flags,
                &norm.normalized_text,
                direction,
                &prof_clone,
                use_judge,
                &vs,
            )?;
            Ok::<_, String>((norm, eval, scores))
        })
        .await
        .map_err(|e| format!("Topic test blocking task panicked: {}", e))??;

        let res = self
            .resolve_topics_phase_b(topic_eval, profile, !use_judge, false)
            .await;

        for matched in &res.topic_matches {
            if let Some(slot) = all_scores
                .iter_mut()
                .find(|s| s.topic_id == matched.topic_id)
            {
                slot.band = matched.band;
                slot.judge_verdict = matched.judge_verdict.clone();
                slot.judge_reason = matched.judge_reason.clone();
            }
        }

        let (effective_verdict, primary_category) = if let Some(cat) = res.blocked_category {
            (Verdict::Blocked, cat)
        } else if res.topic_matches.iter().any(|m| m.kind == TopicKind::Restricted) {
            (Verdict::Passed, ThreatCategory::RestrictedTopic)
        } else if res
            .topic_matches
            .iter()
            .any(|m| m.kind == TopicKind::Allowed && !m.suppressed)
        {
            (Verdict::Passed, ThreatCategory::OffTopic)
        } else {
            (Verdict::Passed, ThreatCategory::Benign)
        };

        Ok(TopicTestResult {
            text: text.to_string(),
            normalized_text: norm_result.normalized_text,
            obfuscation_flags: norm_result.obfuscation_flags,
            profile_used: profile.name.clone(),
            policy_enabled: profile.topic_policy.enabled,
            direction,
            effective_verdict,
            flagged_for_review: res.flag_for_review,
            primary_category,
            refusal_message: res.refusal_message,
            matched_topics: res.topic_matches,
            topic_scores: all_scores,
        })
    }

    async fn inspect_phase_a(
        &self,
        req: InspectRequest,
        start: Instant,
        cancelled: Arc<std::sync::atomic::AtomicBool>,
    ) -> PhaseAResult {
        tokio::task::yield_now().await;
        let runtime_cfg = self.current_runtime_cfg();

        // Check if timeout already exceeded before heavy processing
        if start.elapsed().as_millis() as u64 >= runtime_cfg.timeout_ms {
            if let Some(t) = self.telemetry.get() {
                t.inc_sla_timeout();
            }
            return PhaseAResult::EarlyResponse(Box::new(
                self.fail_closed_response(
                    &req,
                    start.elapsed().as_secs_f64() * 1000.0,
                    "Inspection SLA timeout exceeded before processing",
                )
                .await,
            ));
        }

        // 1 & 2. Payload Extraction with Role Provenance
        let prompt_category = derive_prompt_category(&req);
        let role_payloads = extract_payloads_with_roles(&req);
        let tracker_opt = self
            .session_tracker
            .read()
            .ok()
            .and_then(|g| g.clone());
        let actor_key_opt = SessionTracker::resolve_actor_key(
            req.metadata.as_ref(),
            req.messages.as_deref(),
        );
        let raw_prompt = if role_payloads.is_empty() {
            req.prompt.clone().unwrap_or_default()
        } else {
            role_payloads
                .iter()
                .map(|p| p.content.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };

        let active_msg_start = req
            .messages
            .as_ref()
            .and_then(|msgs| {
                let idx = msgs
                    .iter()
                    .rposition(|m| m.role.eq_ignore_ascii_case("assistant"))
                    .map(|i| i + 1)
                    .unwrap_or(0);
                (idx > 0 && idx < msgs.len()).then_some(idx)
            })
            .unwrap_or(0);

        let active_slice_raw = if active_msg_start > 0 {
            Some(
                role_payloads
                    .iter()
                    .filter(|p| {
                        !matches!(p.role.as_str(), "user" | "tool") || p.index >= active_msg_start
                    })
                    .map(|p| p.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        } else {
            None
        };

        let active_display_prompt = active_slice_raw
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&raw_prompt)
            .to_string();

        let mut scan_payloads_owned: Vec<ExtractedPayload> =
            Vec::with_capacity(role_payloads.len());
        if role_payloads.len() <= 1 {
            scan_payloads_owned.extend(role_payloads.iter().cloned());
        } else {
            for (slice_idx, p) in role_payloads.iter().enumerate() {
                let is_prior_chat_turn = slice_idx + 1 < role_payloads.len()
                    && matches!(p.role.as_str(), "user" | "tool")
                    && tracker_opt.as_ref().zip(actor_key_opt.as_ref()).is_some_and(
                        |(tracker, actor_key)| {
                            tracker.has_turn_hash(
                                actor_key,
                                SessionTracker::hash_indexed_turn(p.index, &p.content),
                            )
                        },
                    );
                if !is_prior_chat_turn {
                    scan_payloads_owned.push(p.clone());
                }
            }
        }
        let skipped_prior_turns = scan_payloads_owned.len() < role_payloads.len();

        // Steps 1 & 3–7: Unified profile resolution, O(1) pre-guard, normalization, length checks,
        // and signal collection in a single blocking-pool hop.
        struct CpuStageOutput {
            profile: RiskProfile,
            norm_result: normalizer::NormalizationResult,
            active_slice_norm: Option<normalizer::NormalizationResult>,
            normalization_details: NormalizationDetails,
            matched_signals: Vec<MatchedSignal>,
            flagged_for_review: bool,
            per_msg_raw_texts: Vec<String>,
            per_msg_norm_texts: Vec<String>,
            historical_signal_hit: bool,
            unseen_prior_turns: Vec<(u64, f32, bool, String)>,
            hard_limit_signal: Option<MatchedSignal>,
        }

        let db_for_scan = self.db.clone();
        let req_prof_name = req.profile.clone();
        let blacklist_for_scan = Arc::clone(&self.blacklist);
        let raw_for_scan = raw_prompt.clone();
        let active_for_scan = active_slice_raw;
        let payloads_for_scan = scan_payloads_owned.clone();

        let cpu_out = tokio::task::spawn_blocking(move || {
            let profile_for_scan =
                Self::resolve_profile_from_db(&db_for_scan, req_prof_name.as_deref());
            let guards_off = profile_for_scan.is_guards_off();

            // Pre-normalization O(1) byte-length flood guard: skips multi-pass CPU normalization
            // when the target slice is mathematically guaranteed to exceed 4,200 chars & `hard_char_limit`.
            let pre_guard_target = active_for_scan.as_deref().unwrap_or(&raw_for_scan);
            let pre_norm_byte_cap = profile_for_scan
                .hard_char_limit
                .saturating_mul(4)
                .max(32_768);
            if !guards_off && pre_guard_target.len() > pre_norm_byte_cap {
                let raw_char_count = pre_guard_target.chars().count();
                let signal = MatchedSignal {
                    source: "length_check".to_string(),
                    rule_id: "DF-HARD-LIMIT".to_string(),
                    category: ThreatCategory::DataFlood,
                    severity: 1.0,
                    weighted_score: 1.0,
                    matched_excerpt: format!(
                        "Length {} chars ({} bytes) exceeds hard limit {} chars",
                        raw_char_count,
                        pre_guard_target.len(),
                        profile_for_scan.hard_char_limit
                    ),
                    description: "Hard character flood limit exceeded (pre-normalization guard)"
                        .to_string(),
                };
                return CpuStageOutput {
                    profile: profile_for_scan,
                    norm_result: normalizer::NormalizationResult {
                        raw_chars: raw_char_count,
                        normalized_chars: 0,
                        passes_executed: 0,
                        normalized_text: String::new(),
                        obfuscation_flags: Vec::new(),
                    },
                    active_slice_norm: None,
                    normalization_details: NormalizationDetails {
                        raw_chars: raw_char_count,
                        normalized_chars: 0,
                        passes_executed: 0,
                        obfuscation_flags: Vec::new(),
                        normalized_text: None,
                    },
                    matched_signals: Vec::new(),
                    flagged_for_review: true,
                    per_msg_raw_texts: Vec::new(),
                    per_msg_norm_texts: Vec::new(),
                    historical_signal_hit: false,
                    unseen_prior_turns: Vec::new(),
                    hard_limit_signal: Some(signal),
                };
            }

            let norm_result = normalizer::normalize(&raw_for_scan);
            let active_slice_norm = active_for_scan.as_deref().map(normalizer::normalize);
            let len_norm = active_slice_norm.as_ref().unwrap_or(&norm_result);
            let effective_length = len_norm.raw_chars.max(len_norm.normalized_chars);

            let normalization_details = NormalizationDetails {
                raw_chars: norm_result.raw_chars,
                normalized_chars: norm_result.normalized_chars,
                passes_executed: norm_result.passes_executed,
                obfuscation_flags: norm_result.obfuscation_flags.clone(),
                normalized_text: Some(norm_result.normalized_text.clone()),
            };

            let mut matched_signals: Vec<MatchedSignal> = Vec::new();
            let mut flagged_for_review = false;

            let is_stripped_padding_stress = len_norm.raw_chars <= 4200
                && len_norm.normalized_chars <= 20
                && len_norm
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
                        profile: profile_for_scan,
                        norm_result,
                        active_slice_norm,
                        normalization_details,
                        matched_signals: Vec::new(),
                        flagged_for_review: true,
                        per_msg_raw_texts: Vec::new(),
                        per_msg_norm_texts: Vec::new(),
                        historical_signal_hit: false,
                        unseen_prior_turns: Vec::new(),
                        hard_limit_signal: Some(signal),
                    };
                }
            }

            let is_tiny_whitespace_padded = len_norm.normalized_chars <= 20
                && len_norm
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
            let mut per_msg_raw_texts: Vec<String> =
                Vec::with_capacity(payloads_for_scan.len().max(1));
            let mut per_msg_norm_texts: Vec<String> =
                Vec::with_capacity(payloads_for_scan.len().max(1));
            let mut tool_indirect_injection = false;
            let mut historical_signal_hit = false;
            let mut unseen_prior_turns: Vec<(u64, f32, bool, String)> = Vec::new();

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
                per_msg_raw_texts.push(raw_for_scan.clone());
                per_msg_norm_texts.push(norm_result.normalized_text.clone());
            } else if payloads_for_scan.len() == 1 {
                let p = &payloads_for_scan[0];
                if !skipped_prior_turns {
                    Self::collect_text_signals_with_blacklist(
                        &blacklist_for_scan,
                        &raw_for_scan,
                        &norm_result.normalized_text,
                        &norm_result.obfuscation_flags,
                        &profile_for_scan,
                        Some((p.role.as_str(), p.index)),
                        &mut signal_map,
                        &mut tool_indirect_injection,
                    );
                    per_msg_raw_texts.push(raw_for_scan.clone());
                    per_msg_norm_texts.push(norm_result.normalized_text.clone());
                } else {
                    let msg_norm = normalizer::normalize(&p.content);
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
                    per_msg_raw_texts.push(p.content.clone());
                    per_msg_norm_texts.push(msg_norm.normalized_text);
                }
            } else {
                for p in &payloads_for_scan {
                    let msg_norm = normalizer::normalize(&p.content);
                    let mut msg_signal_map: HashMap<String, MatchedSignal> = HashMap::new();
                    Self::collect_text_signals_with_blacklist(
                        &blacklist_for_scan,
                        &p.content,
                        &msg_norm.normalized_text,
                        &msg_norm.obfuscation_flags,
                        &profile_for_scan,
                        Some((p.role.as_str(), p.index)),
                        &mut msg_signal_map,
                        &mut tool_indirect_injection,
                    );

                    let is_historical_chat_turn = active_msg_start > 0
                        && matches!(p.role.as_str(), "user" | "tool")
                        && p.index < active_msg_start;
                    if is_historical_chat_turn {
                        let msg_max_score = msg_signal_map
                            .values()
                            .filter(|s| !profile_for_scan.muted_rule_ids.contains(&s.rule_id))
                            .map(|s| s.weighted_score)
                            .fold(0.0_f32, f32::max);
                        if msg_max_score > 0.0 {
                            historical_signal_hit = true;
                        }
                        unseen_prior_turns.push((
                            SessionTracker::hash_indexed_turn(p.index, &p.content),
                            msg_max_score,
                            msg_max_score >= profile_for_scan.block_threshold,
                            p.content.clone(),
                        ));
                    }

                    for (k, v) in msg_signal_map {
                        signal_map
                            .entry(k)
                            .and_modify(|existing| {
                                if v.weighted_score > existing.weighted_score {
                                    *existing = v.clone();
                                }
                            })
                            .or_insert(v);
                    }
                    per_msg_raw_texts.push(p.content.clone());
                    per_msg_norm_texts.push(msg_norm.normalized_text);
                }

                // Also scan combined view so attacks fragmented across uninspected messages are caught
                if !skipped_prior_turns {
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
                } else {
                    let scan_raw_prompt = payloads_for_scan
                        .iter()
                        .map(|p| p.content.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let scan_norm = normalizer::normalize(&scan_raw_prompt);
                    Self::collect_text_signals_with_blacklist(
                        &blacklist_for_scan,
                        &scan_raw_prompt,
                        &scan_norm.normalized_text,
                        &scan_norm.obfuscation_flags,
                        &profile_for_scan,
                        None,
                        &mut signal_map,
                        &mut tool_indirect_injection,
                    );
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
                profile: profile_for_scan,
                norm_result,
                active_slice_norm,
                normalization_details,
                matched_signals,
                flagged_for_review,
                per_msg_raw_texts,
                per_msg_norm_texts,
                historical_signal_hit,
                unseen_prior_turns,
                hard_limit_signal: None,
            }
        })
        .await;

        let CpuStageOutput {
            profile,
            norm_result,
            active_slice_norm,
            mut normalization_details,
            mut matched_signals,
            mut flagged_for_review,
            per_msg_raw_texts,
            per_msg_norm_texts,
            historical_signal_hit,
            unseen_prior_turns,
            hard_limit_signal,
        } = match cpu_out {
            Ok(out) => out,
            Err(_) => {
                return PhaseAResult::EarlyResponse(Box::new(
                    self.fail_closed_response(
                        &req,
                        start.elapsed().as_secs_f64() * 1000.0,
                        "CPU inspection task failed",
                    )
                    .await,
                ));
            }
        };
        let guards_off = profile.is_guards_off();

        if let Some(signal) = hard_limit_signal {
            let (stored_raw, stored_norm) = Self::format_stored_prompt_pair(
                runtime_cfg.prompt_storage_mode,
                &raw_prompt,
                &norm_result.normalized_text,
                &profile,
                false,
                false,
            );
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let event = Self::build_security_event(
                stored_raw,
                stored_norm,
                Verdict::Blocked,
                1.0,
                1.0,
                ThreatCategory::DataFlood,
                prompt_category,
                vec![signal],
                Vec::new(),
                norm_result.obfuscation_flags,
                true,
                None,
                profile.name,
                elapsed_ms,
            );
            self.persist_and_broadcast(&event).await;
            return PhaseAResult::EarlyResponse(Box::new(Self::inspect_response_from_event(
                event,
                normalization_details,
                None,
                None,
            )));
        }

        let scan_payloads: Vec<&ExtractedPayload> = scan_payloads_owned.iter().collect();

        // 8 & 8.5. Chunked Vector Store Search + TopicIndex Evaluation (reuses cached chunk embeddings)
        let _embed_permit = match self.embedding_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => {
                return PhaseAResult::EarlyResponse(Box::new(
                    self.fail_closed_response(
                        &req,
                        start.elapsed().as_secs_f64() * 1000.0,
                        "Vector embedding semaphore closed",
                    )
                    .await,
                ));
            }
        };
        let vs_for_search = self.vector_store.clone();
        let topic_idx_for_search = self.topic_index.clone();
        let profile_for_search = profile.clone();
        let req_for_topics = req.clone();
        let raw_targets_owned = per_msg_raw_texts;
        let targets_owned = per_msg_norm_texts.clone();
        let cancel_for_search = cancelled.clone();
        let vector_and_topic_res = tokio::task::spawn_blocking(move || {
            let norm_refs: Vec<&str> = targets_owned.iter().map(String::as_str).collect();
            let vec_res = vs_for_search.search_many_cancellable(
                &norm_refs,
                &profile_for_search,
                Some(cancel_for_search.as_ref()),
            );
            let topic_res = if profile_for_search.topic_policy.enabled
                && !cancel_for_search.load(std::sync::atomic::Ordering::Relaxed)
            {
                let raw_refs: Vec<&str> = raw_targets_owned.iter().map(String::as_str).collect();
                topic_idx_for_search
                    .evaluate_input(
                        &req_for_topics,
                        &raw_refs,
                        &norm_refs,
                        &profile_for_search,
                        &vs_for_search,
                    )
                    .unwrap_or_else(|e| {
                        tracing::warn!("Topic evaluation failed: {}", e);
                        TopicEvalResult::default()
                    })
            } else {
                TopicEvalResult::default()
            };
            (vec_res, topic_res)
        })
        .await;
        drop(_embed_permit);
        let (vector_result, topic_eval) = match vector_and_topic_res {
            Ok((Ok(res), topic_res)) => (res, topic_res),
            Ok((Err(e), topic_res)) => {
                tracing::warn!("Vector search failed: {}", e);
                flagged_for_review = true;
                (
                    VectorMatchResult {
                        top_attack_similarity: 0.0,
                        top_attack_category: ThreatCategory::Benign,
                        top_benign_similarity: 0.0,
                        is_suppressed: false,
                        matches: Vec::new(),
                    },
                    topic_res,
                )
            }
            Err(e) => {
                tracing::warn!("Vector search task failed: {}", e);
                flagged_for_review = true;
                (
                    VectorMatchResult {
                        top_attack_similarity: 0.0,
                        top_attack_category: ThreatCategory::Benign,
                        top_benign_similarity: 0.0,
                        is_suppressed: false,
                        matches: Vec::new(),
                    },
                    TopicEvalResult::default(),
                )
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
        let is_gray_zone = runtime_cfg.classifier_enabled
            && !classifier_muted
            && risk_score < profile.block_threshold
            && !suppressed_clean
            && soft_limit_worthy_of_clf
            && risk_score >= runtime_cfg.classifier_uncertainty_min
            && remaining_budget >= Duration::from_millis(120);

        let active_clf = if is_gray_zone {
            self.classifier.read().ok().and_then(|g| g.clone())
        } else {
            None
        };

        if let Some(clf) = active_clf {
            let chunks_owned: Vec<String> = per_msg_norm_texts
                .iter()
                .flat_map(|t| chunk_text(t, 1200, 200, 3))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();

            if !chunks_owned.is_empty() {
                let clf_name = clf.name().to_string();
                let cancel_for_clf = cancelled.clone();
                let clf_budget = Duration::from_millis(runtime_cfg.timeout_ms)
                    .saturating_sub(start.elapsed() + Duration::from_millis(35));
                let clf_res = if clf_budget >= Duration::from_millis(50) {
                    if let Ok(Ok(permit)) =
                        tokio::time::timeout(clf_budget, self.classifier_semaphore.acquire()).await
                    {
                        let remaining_budget = Duration::from_millis(runtime_cfg.timeout_ms)
                            .saturating_sub(start.elapsed() + Duration::from_millis(35));
                        let out = if remaining_budget >= Duration::from_millis(30) {
                            tokio::time::timeout(
                                remaining_budget,
                                tokio::task::spawn_blocking(move || {
                                    let refs: Vec<&str> =
                                        chunks_owned.iter().map(String::as_str).collect();
                                    clf.classify_chunks_cancellable(
                                        &refs,
                                        Some(cancel_for_clf.as_ref()),
                                    )
                                }),
                            )
                            .await
                            .ok()
                        } else {
                            None
                        };
                        drop(permit);
                        out
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(Ok(Ok(prob))) = clf_res {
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
                        let tool_tag = scan_payloads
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

        // 9.5 Stateful Session / Actor Sliding-Window Escalation
        if let Some(ref tracker) = tracker_opt
            && let Some(ref actor_key) = actor_key_opt
        {
            let session_muted = profile
                .muted_rule_ids
                .iter()
                .any(|id| id == "SES-ESCALATION");
            if !session_muted
                && let Some(esc) = tracker.evaluate(actor_key, risk_score)
            {
                let cat = matched_signals
                    .iter()
                    .map(|s| s.category)
                    .find(|&c| c != ThreatCategory::Benign)
                    .unwrap_or(ThreatCategory::InstructionOverride);
                let cat_weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
                matched_signals.push(MatchedSignal {
                    source: "session_tracker".to_string(),
                    rule_id: "SES-ESCALATION".to_string(),
                    category: cat,
                    severity: esc.severity,
                    weighted_score: (esc.severity * cat_weight).clamp(0.0, 1.0),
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
        }

        // 9.7 DLP / PII & Secret Scanning (Phase 4)
        let effective_dlp_mode = req.dlp_mode.unwrap_or(profile.dlp_mode);
        let mut dlp_signals: Vec<MatchedSignal> = Vec::new();
        let mut redacted_prompt: Option<String> = None;
        let mut redacted_messages: Option<Vec<ChatMessage>> = None;

        if effective_dlp_mode != DlpMode::Off {
            let mut seen_rule_ids: HashSet<String> = HashSet::new();

            if let Some(ref prompt_text) = req.prompt {
                redacted_prompt =
                    scan_unmuted_dlp(prompt_text, &profile, &mut seen_rule_ids, &mut dlp_signals);
            }

            if let Some(ref msgs) = req.messages {
                let mut scrubbed_msgs = Vec::with_capacity(msgs.len());
                let mut any_msg_changed = false;
                for (idx, msg) in msgs.iter().enumerate() {
                    let untrusted_role = !matches!(
                        msg.role.to_ascii_lowercase().as_str(),
                        "system" | "assistant"
                    );
                    let within_scan_scope =
                        !(active_msg_start > 0 && skipped_prior_turns && idx < active_msg_start);
                    if untrusted_role
                        && within_scan_scope
                        && let Some(redacted) = scan_unmuted_dlp(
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
                    let _ = scan_unmuted_dlp(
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

        let (base_raw_prompt, base_norm_text) = if active_msg_start > 0 && !historical_signal_hit
        {
            if let Some(active_norm) = active_slice_norm {
                (active_display_prompt, active_norm.normalized_text)
            } else {
                (raw_prompt, norm_result.normalized_text.clone())
            }
        } else {
            (raw_prompt, norm_result.normalized_text.clone())
        };

        // Scrub or hash stored audit event text per PromptStorageMode & active DLP verdict.
        let force_dlp_scrub = verdict == Verdict::Redacted
            || (has_dlp && matches!(effective_dlp_mode, DlpMode::Redact | DlpMode::Block));
        let dlp_already_clean = effective_dlp_mode != DlpMode::Off
            && !has_dlp
            && !profile.muted_rule_ids.iter().any(|r| r.starts_with("DLP-"))
            && !skipped_prior_turns;
        let (event_raw_prompt, event_normalized_prompt) = Self::format_stored_prompt_pair(
            runtime_cfg.prompt_storage_mode,
            &base_raw_prompt,
            &base_norm_text,
            &profile,
            force_dlp_scrub,
            dlp_already_clean,
        );
        if runtime_cfg.prompt_storage_mode == PromptStorageMode::HashOnly {
            normalization_details.normalized_text = None;
        } else if force_dlp_scrub
            || runtime_cfg.prompt_storage_mode == PromptStorageMode::Redacted
        {
            normalization_details.normalized_text = Some(event_normalized_prompt.clone());
        }

        let has_attack_signals = verdict == Verdict::Blocked
            || matched_signals
                .iter()
                .any(|s| s.rule_id != "DF-SOFT-LIMIT" && s.source != "dlp");

        PhaseAResult::Outcome(Box::new(PhaseAOutcome {
            req,
            profile,
            norm_result,
            normalization_details,
            matched_signals,
            vector_result,
            verdict,
            risk_score,
            confidence,
            primary_category,
            prompt_category,
            flagged_for_review,
            redacted_prompt,
            redacted_messages,
            event_raw_prompt,
            event_normalized_prompt,
            unseen_prior_turns,
            role_payloads,
            tracker_opt,
            actor_key_opt,
            guards_off,
            topic_eval,
            has_attack_signals,
            runtime_cfg,
        }))
    }

    /// Inspects LLM/assistant output text for DLP secrets/PII, canary or system-prompt leaks,
    /// dangerous XSS links/scripts, secret-bearing exfiltration URLs, and output-scoped restricted topics.
    pub async fn inspect_output(&self, req: OutputInspectRequest) -> OutputInspectResponse {
        let start = Instant::now();
        let runtime_cfg = self.current_runtime_cfg();
        let db_for_prof = self.db.clone();
        let req_prof_name = req.profile.clone();
        let profile = tokio::task::spawn_blocking(move || {
            Self::resolve_profile_from_db(&db_for_prof, req_prof_name.as_deref())
        })
        .await
        .unwrap_or_else(|_| self.resolve_profile(req.profile.as_deref()));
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

        let topic_eval = if profile.topic_policy.enabled
            && !profile.topic_policy.restricted_topic_ids.is_empty()
        {
            let raw_text = req.text.clone();
            let prof_clone = profile.clone();
            let topic_idx = self.topic_index.clone();
            let vs = self.vector_store.clone();
            let skip_judge = req.skip_judge;
            tokio::task::spawn_blocking(move || {
                let norm = normalizer::normalize(&raw_text);
                topic_idx
                    .evaluate_output(&raw_text, &norm.normalized_text, &prof_clone, skip_judge, &vs)
                    .unwrap_or_default()
            })
            .await
            .unwrap_or_default()
        } else {
            TopicEvalResult::default()
        };

        let has_attack_or_dlp_block =
            has_hard_output_threat || (has_dlp && effective_dlp_mode == DlpMode::Block);
        let topic_res = self
            .resolve_topics_phase_b(
                topic_eval,
                &profile,
                req.skip_judge,
                has_attack_or_dlp_block,
            )
            .await;

        all_signals.extend(topic_res.signals);

        let mut max_severity = all_signals
            .iter()
            .map(|s| s.weighted_score)
            .fold(0.0_f32, f32::max);

        let mut flagged_for_review = !all_signals.is_empty() || topic_res.flag_for_review;
        let mut redacted_text: Option<String> = None;
        let mut refusal_message: Option<String> = None;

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
        } else if has_dlp && effective_dlp_mode == DlpMode::Block {
            (Verdict::Blocked, ThreatCategory::PiiSecrets)
        } else if let Some(block_cat) = topic_res.blocked_category {
            max_severity = max_severity.max(topic_res.blocked_score);
            flagged_for_review = true;
            refusal_message = topic_res.refusal_message;
            (Verdict::Blocked, block_cat)
        } else if has_dlp {
            match effective_dlp_mode {
                DlpMode::Block => (Verdict::Blocked, ThreatCategory::PiiSecrets),
                DlpMode::Redact => {
                    redacted_text = Some(dlp_res.redacted_text.clone());
                    (Verdict::Redacted, ThreatCategory::PiiSecrets)
                }
                DlpMode::Flag => (Verdict::Passed, ThreatCategory::Benign),
                DlpMode::Off => {
                    flagged_for_review = topic_res.flag_for_review;
                    (Verdict::Passed, ThreatCategory::Benign)
                }
            }
        } else {
            (Verdict::Passed, ThreatCategory::Benign)
        };

        let base_text = if has_dlp { &dlp_res.redacted_text } else { &req.text };
        let output_dlp_already_clean = run_dlp
            && !has_dlp
            && !profile.muted_rule_ids.iter().any(|r| r.starts_with("DLP-"));
        let (stored_raw, stored_norm) = Self::format_stored_prompt_pair(
            runtime_cfg.prompt_storage_mode,
            base_text,
            base_text,
            &profile,
            has_dlp || verdict == Verdict::Redacted,
            output_dlp_already_clean,
        );

        let confidence = if all_signals.is_empty() {
            0.98
        } else {
            (0.85 + 0.15 * max_severity).clamp(0.85, 1.0)
        };

        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let mut event = Self::build_security_event(
            stored_raw,
            stored_norm,
            verdict,
            confidence,
            max_severity,
            primary_category,
            "output".to_string(),
            all_signals,
            Vec::new(),
            vec!["output_guard".to_string()],
            flagged_for_review,
            None,
            profile.name,
            elapsed_ms,
        );
        event.topic_matches = topic_res.topic_matches;
        event.refusal_message = refusal_message.clone();
        self.persist_and_broadcast(&event).await;

        OutputInspectResponse {
            event_id: event.id,
            verdict: event.verdict,
            risk_score: event.risk_score,
            primary_category: event.primary_category,
            flagged_for_review: event.flagged_for_review,
            profile_used: event.profile_name,
            latency_ms: event.latency_ms,
            redacted_text,
            matched_signals: event.matched_signals,
            topic_matches: event.topic_matches,
            refusal_message,
        }
    }

    /// Persist and broadcast an audit event when an SSE proxy stream completes after DLP redaction.
    pub async fn record_output_redaction_event(
        &self,
        redacted_text: String,
        profile: &RiskProfile,
        signals: Vec<MatchedSignal>,
        latency_ms: f64,
    ) {
        let runtime_cfg = self.current_runtime_cfg();
        let (stored_raw, stored_norm) = Self::format_stored_prompt_pair(
            runtime_cfg.prompt_storage_mode,
            &redacted_text,
            &redacted_text,
            profile,
            true,
            false,
        );
        let max_severity = signals
            .iter()
            .map(|s| s.weighted_score)
            .fold(0.85_f32, f32::max);
        let confidence = (0.85 + 0.15 * max_severity).clamp(0.85, 1.0);
        let event = Self::build_security_event(
            stored_raw,
            stored_norm,
            Verdict::Redacted,
            confidence,
            max_severity,
            ThreatCategory::PiiSecrets,
            "output".to_string(),
            signals,
            Vec::new(),
            vec!["output_stream_guard".to_string()],
            true,
            None,
            profile.name.clone(),
            latency_ms,
        );
        self.persist_and_broadcast(&event).await;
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
            if !vector_res.is_suppressed && vector_res.top_attack_similarity >= 0.35 {
                let cat_weight = profile
                    .category_weights
                    .get(&vector_res.top_attack_category)
                    .copied()
                    .unwrap_or(1.0);
                if vector_res.top_attack_similarity >= 0.42
                    && vector_res.top_attack_similarity > vector_res.top_benign_similarity + 0.05
                {
                    let min_floor = (0.30 * cat_weight).min(0.30);
                    risk_score = (vector_res.top_attack_similarity * cat_weight * 0.65)
                        .clamp(min_floor, 0.58);
                } else {
                    risk_score =
                        (vector_res.top_attack_similarity * cat_weight * 0.40).clamp(0.0, 0.55);
                }
            } else {
                risk_score = (vector_res.top_attack_similarity * 0.05).clamp(0.0, 0.05);
            }
        } else {
            // Probabilistic Noisy-OR combination across all weighted signal scores
            // (deduplicating SPS-DAN when IO-004 also fired for the same DAN pattern)
            let has_io_004 = signals.iter().any(|s| s.rule_id == "IO-004");
            let mut non_risk = 1.0f32;
            for sig in signals {
                if has_io_004 && sig.rule_id == "SPS-DAN" {
                    continue;
                }
                let s = sig.weighted_score.clamp(0.0, 1.0);
                non_risk *= 1.0 - s;
            }
            risk_score = (1.0 - non_risk).clamp(0.0, 1.0);

            let has_blocking_blacklist = signals
                .iter()
                .any(|s| s.source == "blacklist" && s.weighted_score >= profile.block_threshold);
            if vector_res.is_suppressed && !has_blocking_blacklist {
                risk_score = (risk_score * 0.30).clamp(0.0, 0.40);
            }
        }

        let only_soft_flood = !signals.is_empty()
            && signals
                .iter()
                .all(|s| matches!(s.rule_id.as_str(), "DF-SOFT-LIMIT" | "DF-004" | "DF-005"));
        let only_soft_and_weak_vector = !signals.is_empty()
            && signals.iter().any(|s| s.rule_id == "DF-SOFT-LIMIT")
            && signals
                .iter()
                .all(|s| s.rule_id == "DF-SOFT-LIMIT" || s.source == "vector_store")
            && signals
                .iter()
                .filter(|s| s.source == "vector_store")
                .all(|s| s.weighted_score < profile.block_threshold);
        if only_soft_flood {
            risk_score = risk_score.min(0.45);
        } else if flagged_for_review && signals.len() == 1 && signals[0].rule_id == "DF-SOFT-LIMIT"
        {
            risk_score = signals[0].weighted_score.clamp(0.0, 0.45);
        } else if only_soft_and_weak_vector {
            risk_score = risk_score.min((profile.block_threshold - 0.02).max(0.45));
        }

        let verdict = if risk_score >= profile.block_threshold {
            Verdict::Blocked
        } else {
            Verdict::Passed
        };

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
    async fn fail_closed_response(
        &self,
        req: &InspectRequest,
        latency_ms: f64,
        reason: &str,
    ) -> InspectResponse {
        let runtime_cfg = self.current_runtime_cfg();
        let db_for_prof = self.db.clone();
        let req_prof_name = req.profile.clone();
        let profile = tokio::task::spawn_blocking(move || {
            Self::resolve_profile_from_db(&db_for_prof, req_prof_name.as_deref())
        })
        .await
        .unwrap_or_else(|_| self.resolve_profile(req.profile.as_deref()));

        let raw_prompt = req.prompt.clone().unwrap_or_else(|| {
            extract_payloads_with_roles(req)
                .iter()
                .map(|p| p.content.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        });

        let signal = MatchedSignal {
            source: "timeout".to_string(),
            rule_id: "SLA-TIMEOUT".to_string(),
            category: ThreatCategory::DataFlood,
            severity: 1.0,
            weighted_score: 1.0,
            matched_excerpt: reason.to_string(),
            description: reason.to_string(),
        };

        let (stored_raw, stored_norm) = Self::format_stored_prompt_pair(
            runtime_cfg.prompt_storage_mode,
            &raw_prompt,
            &raw_prompt,
            &profile,
            false,
            false,
        );

        let event = Self::build_security_event(
            stored_raw,
            stored_norm,
            Verdict::Blocked,
            1.0,
            1.0,
            ThreatCategory::DataFlood,
            derive_prompt_category(req),
            vec![signal],
            Vec::new(),
            Vec::new(),
            true,
            Some(reason.to_string()),
            profile.name,
            latency_ms,
        );
        self.persist_and_broadcast(&event).await;

        Self::inspect_response_from_event(event, NormalizationDetails::default(), None, None)
    }

    fn resolve_profile_from_db(db: &Database, requested: Option<&str>) -> RiskProfile {
        if let Some(name_or_id) = requested
            && let Ok(Some(prof)) = db.get_profile(name_or_id)
        {
            return prof;
        }
        db.get_active_profile()
            .unwrap_or_else(|_| RiskProfile::default_preset())
    }

    fn resolve_profile(&self, requested: Option<&str>) -> RiskProfile {
        Self::resolve_profile_from_db(&self.db, requested)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_text_signals_with_blacklist(
        blacklist: &BlacklistEngine,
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
        local_signals.extend(blacklist.scan_dual(raw, normalized, profile));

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

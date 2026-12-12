use crate::config::{Config, PromptStorageMode, RuntimeConfigStore};
use crate::db::Database;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::classifier::PromptClassifier;
use crate::engine::normalizer;
use crate::engine::session::SessionTracker;
use crate::engine::topic_judge::TopicJudge;
use crate::engine::topics::{TopicEvalResult, TopicIndex};
use crate::engine::vector_store::VectorStore;
use crate::models::{
    ChatMessage, DlpMode, ExtractedPayload, InspectRequest, InspectResponse, MatchedSignal,
    NormalizationDetails, RiskProfile, SecurityEvent, ThreatCategory, TopicMatchDetail, TopicScope,
    VectorMatch, VectorMatchResult, Verdict, derive_prompt_category, extract_payloads_with_roles,
    is_chat_message_payload,
};
use crate::privacy::format_stored_prompt_pair;
use chrono::Utc;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::sync::broadcast::Sender;
use tokio::time::Duration;
use uuid::Uuid;

mod decision;
mod output;
mod phase_a;
mod signals;
mod topic_stage;

const MAX_CONCURRENT_CLASSIFIER_JOBS: usize = 4;

pub(super) struct VerdictSnapshot {
    pub(super) verdict: Verdict,
    pub(super) risk_score: f32,
    pub(super) confidence: f32,
    pub(super) primary_category: ThreatCategory,
    pub(super) flagged_for_review: bool,
    pub(super) redacted_prompt: Option<String>,
    pub(super) redacted_messages: Option<Vec<ChatMessage>>,
    pub(super) guards_off: bool,
    pub(super) has_attack_signals: bool,
}

pub(super) struct AuditSnapshot {
    pub(super) profile: RiskProfile,
    pub(super) norm_result: normalizer::NormalizationResult,
    pub(super) normalization_details: NormalizationDetails,
    pub(super) matched_signals: Vec<MatchedSignal>,
    pub(super) vector_result: VectorMatchResult,
    pub(super) prompt_category: String,
    pub(super) event_raw_prompt: String,
    pub(super) event_normalized_prompt: String,
}

pub(super) struct SessionHandoff {
    pub(super) unseen_prior_turns: Vec<(u64, f32, bool, String)>,
    pub(super) role_payloads: Vec<ExtractedPayload>,
    pub(super) tracker_opt: Option<Arc<SessionTracker>>,
    pub(super) actor_key_opt: Option<String>,
}

pub(super) struct PhaseAState {
    pub(super) skip_judge: bool,
    pub(super) verdict: VerdictSnapshot,
    pub(super) audit: AuditSnapshot,
    pub(super) session: SessionHandoff,
    pub(super) topic_eval: TopicEvalResult,
    pub(super) runtime_cfg: Config,
}

pub(super) enum PhaseAResult {
    Outcome(Box<PhaseAState>),
    EarlyResponse(Box<InspectResponse>),
}

pub(super) struct TopicResolution {
    pub(super) signals: Vec<MatchedSignal>,
    pub(super) topic_matches: Vec<TopicMatchDetail>,
    pub(super) blocked_category: Option<ThreatCategory>,
    pub(super) blocked_score: f32,
    pub(super) refusal_message: Option<String>,
    pub(super) flag_for_review: bool,
}

pub struct InspectionPipeline {
    pub(super) db: Database,
    pub(super) blacklist: Arc<BlacklistEngine>,
    pub(super) vector_store: Arc<VectorStore>,
    pub(super) topic_index: Arc<TopicIndex>,
    pub(super) topic_judge: Arc<TopicJudge>,
    pub(super) classifier: std::sync::RwLock<Option<Arc<dyn PromptClassifier>>>,
    pub(super) explicit_classifier_cfg: std::sync::RwLock<Option<(f32, f32)>>,
    pub(super) classifier_loading: std::sync::atomic::AtomicBool,
    pub(super) embedding_semaphore: Arc<Semaphore>,
    pub(super) classifier_semaphore: Arc<Semaphore>,
    pub(super) runtime_config: std::sync::RwLock<Arc<RuntimeConfigStore>>,
    pub(super) session_tracker: std::sync::RwLock<Option<Arc<SessionTracker>>>,
    pub(super) sse_tx: Sender<SecurityEvent>,
    pub(super) telemetry: std::sync::OnceLock<Arc<crate::telemetry::Telemetry>>,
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
        let init_cfg = Config {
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
            explicit_classifier_cfg: std::sync::RwLock::new(None),
            classifier_loading: std::sync::atomic::AtomicBool::new(false),
            embedding_semaphore: Arc::new(Semaphore::new(embed_permits)),
            classifier_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CLASSIFIER_JOBS)),
            runtime_config: std::sync::RwLock::new(Arc::new(
                RuntimeConfigStore::from_config_infallible(init_cfg),
            )),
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

    pub fn attach_runtime_config(&self, store: Arc<RuntimeConfigStore>) {
        if let Some((threshold, uncertainty_min)) = *self
            .explicit_classifier_cfg
            .read()
            .unwrap_or_else(|e| e.into_inner())
            && !store.snapshot().enable_classifier
        {
            store.enable_classifier_override(threshold, uncertainty_min);
        }
        if !store.snapshot().enable_session_tracking
            && let Ok(mut tracker_guard) = self.session_tracker.write()
        {
            *tracker_guard = None;
        }
        *self
            .runtime_config
            .write()
            .unwrap_or_else(|e| e.into_inner()) = store;
    }

    pub fn with_runtime_config(self, store: Arc<RuntimeConfigStore>) -> Self {
        self.attach_runtime_config(store);
        self
    }

    pub fn current_full_config(&self) -> Config {
        self.runtime_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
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
        *self
            .explicit_classifier_cfg
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some((threshold, uncertainty_min));
        self.runtime_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .enable_classifier_override(threshold, uncertainty_min);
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
    fn try_begin_classifier_load(&self) -> bool {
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
    fn finish_classifier_load(&self) {
        self.classifier_loading
            .store(false, std::sync::atomic::Ordering::Release);
    }

    pub fn sync_session_tracker(&self, prev_window_secs: u64, config: &Config) {
        if let Ok(mut tracker_guard) = self.session_tracker.write() {
            if !config.enable_session_tracking {
                *tracker_guard = None;
            } else if tracker_guard.is_none() || prev_window_secs != config.session_window_secs {
                *tracker_guard = Some(Arc::new(SessionTracker::new(
                    config.session_window_secs,
                    4096,
                )));
            }
        }
    }

    /// Synchronize session tracker and lazily load the Stage 3 classifier after a live config change.
    pub fn sync_after_config_change(
        self: &Arc<Self>,
        prev_window_secs: u64,
        effective: &Config,
    ) {
        self.sync_session_tracker(prev_window_secs, effective);

        if effective.enable_classifier && !self.has_classifier() && self.try_begin_classifier_load()
        {
            struct ClassifierLoadGuard(Arc<InspectionPipeline>);
            impl Drop for ClassifierLoadGuard {
                fn drop(&mut self) {
                    self.0.finish_classifier_load();
                }
            }

            let guard = ClassifierLoadGuard(Arc::clone(self));
            let model_id = effective.classifier_model_id.clone();
            let model_path = effective.classifier_model_path.clone();
            let cache_dir = effective.classifier_cache_dir.clone();
            tokio::spawn(async move {
                let _load_guard = guard;
                let load_res = tokio::task::spawn_blocking(move || {
                    let clf_cache =
                        (!cache_dir.is_empty()).then(|| std::path::PathBuf::from(&cache_dir));
                    let clf_local = model_path.as_deref().map(std::path::Path::new);
                    crate::engine::classifier::OnnxPromptClassifier::from_hf_or_dir(
                        &model_id,
                        clf_local,
                        clf_cache.as_deref(),
                    )
                })
                .await;

                match load_res {
                    Ok(Ok(clf)) => {
                        tracing::info!(
                            "Stage 3 ONNX PromptClassifier loaded and warmed dynamically at runtime"
                        );
                        _load_guard.0.set_classifier(Some(Arc::new(clf)));
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(
                            "Runtime initialization of Stage 3 classifier failed: {}",
                            e
                        );
                    }
                    Err(e) => {
                        tracing::warn!("Runtime classifier loader task panicked: {}", e);
                    }
                }
            });
        }
    }

    /// Live-apply updated SLA timeout, classifier state/thresholds, and session tracking configuration.
    pub fn update_runtime_config(&self, config: &Config) {
        let prev_window = self.current_full_config().session_window_secs;
        self.runtime_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .set_live_config(config.clone());
        self.sync_session_tracker(prev_window, config);
    }

    pub(super) fn current_runtime_cfg(&self) -> Config {
        self.current_full_config()
    }

    /// Report `(enabled, warmed)` readiness status for the optional Stage 3 classifier.
    pub fn classifier_status(&self) -> (bool, bool) {
        let enabled = self.current_full_config().enable_classifier;
        let warmed = self
            .classifier
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.is_warmed()))
            .unwrap_or(false);
        (enabled, enabled && warmed)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_security_event(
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

    pub(super) fn inspect_response_from_event(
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

    pub(super) async fn persist_and_broadcast(&self, event: &SecurityEvent) {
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
        let timeout_ms = self.current_runtime_cfg().inspect_timeout_ms;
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
                &phase_a.audit.profile,
                phase_a.skip_judge,
                phase_a.verdict.has_attack_signals,
            )
            .await;

        // Phase C: Finalize verdict, format stored prompt per PromptStorageMode, track session, persist & broadcast once
        let mut matched_signals = phase_a.audit.matched_signals;
        matched_signals.extend(topic_res.signals);

        let final_verdict = decision::finalize_verdict(
            decision::FinalVerdictInput {
                guards_off: phase_a.verdict.guards_off,
                phase_a_verdict: phase_a.verdict.verdict,
                phase_a_risk_score: phase_a.verdict.risk_score,
                phase_a_confidence: phase_a.verdict.confidence,
                phase_a_primary_category: phase_a.verdict.primary_category,
                phase_a_flagged_for_review: phase_a.verdict.flagged_for_review,
                redacted_prompt: phase_a.verdict.redacted_prompt,
                redacted_messages: phase_a.verdict.redacted_messages,
                topic_blocked_category: topic_res.blocked_category,
                topic_blocked_score: topic_res.blocked_score,
                topic_refusal_message: topic_res.refusal_message,
                topic_flag_for_review: topic_res.flag_for_review,
            },
            &matched_signals,
        );

        let (mut event_raw_prompt, mut event_normalized_prompt) = (
            phase_a.audit.event_raw_prompt,
            phase_a.audit.event_normalized_prompt,
        );
        let mut normalization_details = phase_a.audit.normalization_details;
        // Ensure redacted verdicts keep scrubbed prompt storage
        if final_verdict.verdict == Verdict::Redacted
            && phase_a.runtime_cfg.prompt_storage_mode == PromptStorageMode::Full
        {
            let (scrub_raw, scrub_norm) = format_stored_prompt_pair(
                PromptStorageMode::Full,
                &event_raw_prompt,
                &event_normalized_prompt,
                &phase_a.audit.profile,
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
            final_verdict.verdict,
            final_verdict.confidence,
            final_verdict.risk_score,
            final_verdict.primary_category,
            phase_a.audit.prompt_category,
            matched_signals,
            phase_a.audit.vector_result.matches,
            phase_a.audit.norm_result.obfuscation_flags,
            final_verdict.flagged_for_review,
            None,
            phase_a.audit.profile.name.clone(),
            elapsed_ms,
        );
        event.topic_matches = topic_res.topic_matches;
        event.refusal_message = final_verdict.refusal_message;

        if !phase_a.verdict.guards_off
            && let Some(ref tracker) = phase_a.session.tracker_opt
            && let Some(ref actor_key) = phase_a.session.actor_key_opt
        {
            for (h, prior_score, prior_blocked, prior_preview) in
                &phase_a.session.unseen_prior_turns
            {
                let (stored_preview, _) = format_stored_prompt_pair(
                    phase_a.runtime_cfg.prompt_storage_mode,
                    prior_preview,
                    prior_preview,
                    &phase_a.audit.profile,
                    false,
                    false,
                );
                tracker.record_turn(
                    actor_key,
                    *prior_score,
                    *prior_blocked,
                    Some(*h),
                    &stored_preview,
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
                .session
                .role_payloads
                .iter()
                .rev()
                .find(|p| is_chat_message_payload(&p.role))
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
            final_verdict.redacted_prompt,
            final_verdict.redacted_messages,
        )
    }

    /// Fast auxiliary inspection for OpenAI `tools`/`functions` schemas and `messages[i].name`
    /// fields without polluting `raw_prompt` or triggering `DF-HARD-LIMIT` on large benign tool lists.
    pub async fn inspect_auxiliary_fields(
        &self,
        fields: &[String],
        profile: &RiskProfile,
        effective_dlp_mode: DlpMode,
    ) -> Option<InspectResponse> {
        if fields.is_empty() || profile.is_guards_off() {
            return None;
        }
        let start = Instant::now();
        let fields_owned = fields.to_vec();
        let profile_clone = profile.clone();
        let blacklist = Arc::clone(&self.blacklist);

        let result = tokio::task::spawn_blocking(move || {
            let mut signal_map = std::collections::HashMap::new();
            let mut tool_indirect = false;
            let mut seen_dlp = std::collections::HashSet::new();
            let mut dlp_signals = Vec::new();
            let mut first_norm_flags = Vec::new();
            let mut flagged_snippet = String::new();

            for (idx, raw) in fields_owned.iter().enumerate() {
                let bounded = crate::models::truncate_utf8_bytes(raw, 4_096);
                let norm = normalizer::normalize(bounded);
                if first_norm_flags.is_empty() && !norm.obfuscation_flags.is_empty() {
                    first_norm_flags = norm.obfuscation_flags.clone();
                }
                let before_len = signal_map.len();
                Self::collect_text_signals_with_blacklist(
                    &blacklist,
                    bounded,
                    &norm.normalized_text,
                    &norm.obfuscation_flags,
                    &profile_clone,
                    Some(("tool_call", idx)),
                    &mut signal_map,
                    &mut tool_indirect,
                );
                if signal_map.len() > before_len && flagged_snippet.is_empty() {
                    flagged_snippet = bounded.to_string();
                }
                if effective_dlp_mode == DlpMode::Block {
                    let before_dlp = dlp_signals.len();
                    let _ = signals::scan_unmuted_dlp(
                        bounded,
                        &profile_clone,
                        &mut seen_dlp,
                        &mut dlp_signals,
                    );
                    if dlp_signals.len() > before_dlp && flagged_snippet.is_empty() {
                        flagged_snippet = bounded.to_string();
                    }
                }
            }
            (
                signal_map,
                dlp_signals,
                tool_indirect,
                first_norm_flags,
                flagged_snippet,
            )
        })
        .await
        .ok()?;

        let (signal_map, dlp_signals, tool_indirect, norm_flags, flagged_snippet) = result;
        let mut matched_signals: Vec<MatchedSignal> = signal_map.into_values().collect();
        matched_signals.retain(|s| !profile.muted_rule_ids.contains(&s.rule_id));

        let empty_vec = VectorMatchResult {
            top_attack_similarity: 0.0,
            top_attack_category: ThreatCategory::Benign,
            top_benign_similarity: 0.0,
            is_suppressed: false,
            matches: Vec::new(),
        };
        let (mut verdict, mut risk_score, mut confidence, mut primary_category) =
            self.fuse_risk(&matched_signals, &empty_vec, profile, tool_indirect);

        if verdict != Verdict::Blocked && !dlp_signals.is_empty() && effective_dlp_mode == DlpMode::Block {
            let dlp_max = dlp_signals
                .iter()
                .map(|s| s.weighted_score)
                .fold(0.0_f32, f32::max);
            verdict = Verdict::Blocked;
            risk_score = risk_score.max(dlp_max);
            confidence = (0.85 + 0.15 * risk_score).clamp(0.85, 1.0);
            primary_category = ThreatCategory::PiiSecrets;
        }
        matched_signals.extend(dlp_signals);

        if verdict != Verdict::Blocked {
            return None;
        }

        let runtime_cfg = self.current_runtime_cfg();
        let (stored_raw, stored_norm) = format_stored_prompt_pair(
            runtime_cfg.prompt_storage_mode,
            &flagged_snippet,
            &flagged_snippet,
            profile,
            true,
            false,
        );
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let event = Self::build_security_event(
            stored_raw,
            stored_norm,
            Verdict::Blocked,
            confidence,
            risk_score,
            primary_category,
            "tool".to_string(),
            matched_signals,
            Vec::new(),
            norm_flags,
            true,
            None,
            profile.name.clone(),
            elapsed_ms,
        );
        self.persist_and_broadcast(&event).await;
        Some(Self::inspect_response_from_event(
            event,
            NormalizationDetails::default(),
            None,
            None,
        ))
    }

    /// Construct a fail-closed blocked response for SLA timeout or internal fatal errors.
    pub(super) async fn fail_closed_response(
        &self,
        req: &InspectRequest,
        latency_ms: f64,
        reason: &str,
    ) -> InspectResponse {
        let runtime_cfg = self.current_runtime_cfg();
        let profile = RiskProfile::default_preset();
        let profile_name = req
            .profile
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| profile.name.clone());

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

        let (stored_raw, stored_norm) = format_stored_prompt_pair(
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
            profile_name,
            latency_ms,
        );

        if let Some(tracker) = self.session_tracker()
            && let Some(actor_key) = crate::engine::session::SessionTracker::resolve_actor_key(
                req.metadata.as_ref(),
                req.messages.as_deref(),
            )
        {
            tracker.record_turn_with_event(
                &actor_key,
                1.0,
                true,
                None,
                &event.raw_prompt,
                Some(event.id.clone()),
            );
        }

        // Persist & broadcast asynchronously so the 500ms fail-closed response returns immediately.
        let db = self.db.clone();
        let sse_tx = self.sse_tx.clone();
        let telemetry = self.telemetry.get().cloned();
        let event_for_bg = event.clone();
        tokio::spawn(async move {
            let db_evt = event_for_bg.clone();
            match tokio::task::spawn_blocking(move || db.insert_event(&db_evt)).await {
                Ok(Ok(())) => {}
                Ok(Err(db_err)) => {
                    tracing::error!("Failed persisting fail-closed event to DB: {}", db_err);
                }
                Err(e) => {
                    tracing::error!("Failed spawning DB insert on fail-closed timeout: {}", e);
                }
            }
            if let Some(t) = telemetry {
                t.record_inspection(
                    event_for_bg.verdict,
                    event_for_bg.flagged_for_review,
                    event_for_bg.latency_ms,
                );
            }
            let _ = sse_tx.send(event_for_bg);
        });

        Self::inspect_response_from_event(event, NormalizationDetails::default(), None, None)
    }

    pub(super) fn resolve_profile_from_db(db: &Database, requested: Option<&str>) -> RiskProfile {
        db.resolve_profile_or_default(requested)
    }

    pub(super) fn resolve_profile(&self, requested: Option<&str>) -> RiskProfile {
        Self::resolve_profile_from_db(&self.db, requested)
    }
}

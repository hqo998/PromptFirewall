use super::InspectionPipeline;
use crate::engine::dlp;
use crate::engine::normalizer;
use crate::engine::topics::TopicEvalResult;
use crate::models::{
    DlpMode, MatchedSignal, OutputInspectRequest, OutputInspectResponse, RiskProfile,
    ThreatCategory, Verdict,
};
use std::time::Instant;

impl InspectionPipeline {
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
                let norm_input = crate::models::truncate_utf8_bytes(&raw_text, 131_072);
                let norm = normalizer::normalize(norm_input);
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

        let base_text = if has_dlp {
            &dlp_res.redacted_text
        } else {
            &req.text
        };
        let output_dlp_already_clean = run_dlp
            && !has_dlp
            && !profile.muted_rule_ids.iter().any(|r| r.starts_with("DLP-"));
        let (stored_raw, stored_norm) = crate::privacy::format_stored_prompt_pair(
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
        let (stored_raw, stored_norm) = crate::privacy::format_stored_prompt_pair(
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

    /// Persist and broadcast an explicit blocked output event (e.g. SSE line or slot overflow)
    /// without re-running `inspect_output` on synthetic reason text.
    pub async fn record_output_block_event(
        &self,
        reason_text: String,
        profile: &RiskProfile,
        category: ThreatCategory,
        rule_id: &str,
        matched_text: &str,
        latency_ms: f64,
    ) {
        let runtime_cfg = self.current_runtime_cfg();
        let (stored_raw, stored_norm) = crate::privacy::format_stored_prompt_pair(
            runtime_cfg.prompt_storage_mode,
            &reason_text,
            &reason_text,
            profile,
            false,
            false,
        );
        let signal = MatchedSignal {
            source: "output_stream_guard".to_string(),
            rule_id: rule_id.to_string(),
            category,
            severity: 1.0,
            weighted_score: 1.0,
            matched_excerpt: matched_text.to_string(),
            description: reason_text,
        };
        let event = Self::build_security_event(
            stored_raw,
            stored_norm,
            Verdict::Blocked,
            1.0,
            1.0,
            category,
            "output".to_string(),
            vec![signal],
            Vec::new(),
            vec!["output_stream_guard".to_string()],
            true,
            None,
            profile.name.clone(),
            latency_ms,
        );
        self.persist_and_broadcast(&event).await;
    }
}

use super::{InspectionPipeline, TopicResolution, TopicTestResult};
use crate::engine::normalizer;
use crate::engine::topic_judge::JudgeOutcome;
use crate::engine::topics::{TopicEvalResult, restricted_rule_id};
use crate::models::{
    InspectRequest, MatchedSignal, RiskProfile, ThreatCategory, TopicAction, TopicBand, TopicKind,
    TopicScope, Verdict,
};

impl InspectionPipeline {
    pub(super) async fn resolve_topics_phase_b(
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
            let agg_timeout =
                std::time::Duration::from_millis(judge_cfg.topic_judge_timeout_ms.clamp(100, 30_000));
            let outcomes: Vec<JudgeOutcome> = match tokio::time::timeout(
                agg_timeout,
                futures_util::future::join_all(candidates.iter().map(|cand| {
                    self.topic_judge.evaluate(
                        &cand.target_text,
                        &cand.topic,
                        &cand.allowed_topic_names,
                        &judge_cfg,
                    )
                })),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => candidates
                    .iter()
                    .map(|_| {
                        JudgeOutcome::FallbackFlag(format!(
                            "Topic judge aggregate timeout ({}ms)",
                            agg_timeout.as_millis()
                        ))
                    })
                    .collect(),
            };

            for (cand, outcome) in candidates.into_iter().zip(outcomes) {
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
                    .and_then(|t| t.refusal_message);
                blocked_category = Some(ThreatCategory::RestrictedTopic);
                blocked_score = top_res.similarity;
                refusal_message = Some(profile.topic_policy.resolve_refusal_message(
                    ThreatCategory::RestrictedTopic,
                    custom_msg.as_deref(),
                ));
            } else if let Some(ref off) = topic_eval.off_topic_detail
                && off.action == TopicAction::Block
            {
                blocked_category = Some(ThreatCategory::OffTopic);
                blocked_score = (1.0 - off.similarity).clamp(0.70, 0.95);
                refusal_message = Some(
                    profile
                        .topic_policy
                        .resolve_refusal_message(ThreatCategory::OffTopic, None),
                );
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
        } else if res
            .topic_matches
            .iter()
            .any(|m| m.kind == TopicKind::Restricted)
        {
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
}

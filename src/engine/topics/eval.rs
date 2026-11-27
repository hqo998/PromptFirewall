use super::{
    BorderlineTopicCandidate, COUNTER_SUPPRESSION_MIN_SIM, CompiledTopic, StreamingTopicHit,
    TOPIC_CHUNK_MAX_CHARS, TOPIC_CHUNK_OVERLAP_CHARS, TOPIC_MAX_CHUNKS, TopicEvalResult,
    TopicIndex, is_small_talk_fallback, restricted_rule_id,
};
use crate::engine::normalizer;
use crate::engine::vector_store::{VectorStore, chunk_text, dot_product_normalized};
use crate::models::{
    ChatMessage, InspectRequest, RiskProfile, Topic, TopicAction, TopicBand, TopicKind,
    TopicMatchDetail, TopicPolicy, TopicScope,
};

impl TopicIndex {
    fn embed_chunks(
        texts: &[&str],
        vector_store: &VectorStore,
    ) -> Result<Vec<Vec<f32>>, String> {
        let mut chunks: Vec<&str> = Vec::new();
        for &t in texts {
            if t.trim().is_empty() {
                continue;
            }
            chunks.extend(chunk_text(
                t,
                TOPIC_CHUNK_MAX_CHARS,
                TOPIC_CHUNK_OVERLAP_CHARS,
                TOPIC_MAX_CHUNKS,
            ));
        }
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        vector_store
            .get_or_embed_batch(&chunks)
            .map_err(|e| format!("Failed embedding topic chunks: {}", e))
    }

    fn score_compiled_topic(
        compiled: &CompiledTopic,
        raw_texts: &[&str],
        norm_texts: &[&str],
        chunk_embeddings: &[Vec<f32>],
        effective_threshold: f32,
        effective_action: TopicAction,
    ) -> (TopicMatchDetail, bool, bool) {
        let mut pos = 0.0_f32;
        let mut neg = 0.0_f32;

        for chunk_emb in chunk_embeddings {
            for ex_emb in &compiled.example_embeddings {
                let sim = dot_product_normalized(chunk_emb, ex_emb);
                if sim > pos {
                    pos = sim;
                }
            }
            for counter_emb in &compiled.counter_embeddings {
                let sim = dot_product_normalized(chunk_emb, counter_emb);
                if sim > neg {
                    neg = sim;
                }
            }
        }

        let kw_hit = compiled.keyword_regex_set.as_ref().is_some_and(|set| {
            raw_texts.iter().any(|t| set.is_match(t))
                || norm_texts.iter().any(|t| set.is_match(t))
        });

        let semantic_suppressed = neg >= pos && neg >= COUNTER_SUPPRESSION_MIN_SIM;
        let kw_suppressed = neg > pos && neg >= COUNTER_SUPPRESSION_MIN_SIM;
        let suppressed = if kw_hit {
            kw_suppressed
        } else {
            semantic_suppressed
        };

        let score = if kw_hit && !kw_suppressed {
            pos.max(0.95)
        } else if !suppressed {
            pos
        } else {
            0.0
        };

        let matched_by = match (kw_hit && !kw_suppressed, pos >= effective_threshold - 0.12) {
            (true, true) => "keyword+semantic".to_string(),
            (true, false) => "keyword".to_string(),
            (false, _) => "semantic".to_string(),
        };

        let detail = TopicMatchDetail {
            topic_id: compiled.topic.id.clone(),
            slug: compiled.topic.slug.clone(),
            name: compiled.topic.name.clone(),
            kind: compiled.topic.kind,
            similarity: score,
            counter_similarity: neg,
            threshold: effective_threshold,
            band: TopicBand::None,
            matched_by,
            suppressed,
            action: effective_action,
            judge_verdict: None,
            judge_reason: None,
        };

        (detail, kw_hit && !kw_suppressed, suppressed)
    }

    fn classify_restricted_band(
        score: f32,
        threshold: f32,
        kw_hit: bool,
        neg: f32,
        judge_enabled: bool,
    ) -> TopicBand {
        if !judge_enabled {
            return if score >= threshold || kw_hit {
                TopicBand::Clear
            } else {
                TopicBand::None
            };
        }

        if kw_hit {
            if neg < threshold - 0.05 {
                TopicBand::Clear
            } else {
                TopicBand::Borderline
            }
        } else if score >= threshold + 0.12 {
            TopicBand::Clear
        } else if score >= threshold - 0.04 {
            TopicBand::Borderline
        } else {
            TopicBand::None
        }
    }

    fn effective_topic_settings(
        topic: &Topic,
        policy: &TopicPolicy,
    ) -> (f32, TopicAction) {
        let ov = policy.per_topic_overrides.get(&topic.id);
        let threshold = ov
            .and_then(|o| o.threshold)
            .unwrap_or(topic.threshold)
            .clamp(0.10, 0.99);
        let action = ov.and_then(|o| o.action).unwrap_or(topic.action);
        (threshold, action)
    }

    pub fn evaluate_input(
        &self,
        req: &InspectRequest,
        raw_targets: &[&str],
        norm_targets: &[&str],
        profile: &RiskProfile,
        vector_store: &VectorStore,
    ) -> Result<TopicEvalResult, String> {
        self.evaluate_input_cancellable(req, raw_targets, norm_targets, profile, vector_store, None)
    }

    pub fn evaluate_input_cancellable(
        &self,
        req: &InspectRequest,
        raw_targets: &[&str],
        norm_targets: &[&str],
        profile: &RiskProfile,
        vector_store: &VectorStore,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<TopicEvalResult, String> {
        let policy = &profile.topic_policy;
        if !policy.enabled {
            return Ok(TopicEvalResult::default());
        }
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Ok(TopicEvalResult::default());
        }

        let has_topics = {
            let guard = self
                .topics
                .read()
                .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
            !guard.is_empty()
        };
        if !has_topics {
            return Ok(TopicEvalResult::default());
        }

        let mut result = TopicEvalResult::default();
        let judge_active = policy.judge_enabled && !req.skip_judge;
        let combined_raw = raw_targets.join("\n");
        let combined_norm = norm_targets.join("\n");

        // Compute restricted chunk embeddings BEFORE acquiring `self.topics.read()`
        // so ONNX inference never blocks concurrent topic CRUD writes.
        let chunk_embs = if !policy.restricted_topic_ids.is_empty() {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Ok(TopicEvalResult::default());
            }
            Self::embed_chunks(norm_targets, vector_store)?
        } else {
            Vec::new()
        };

        let guard = self
            .topics
            .read()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;

        // 1. Evaluate Restricted (Blocklist) Topics
        if !policy.restricted_topic_ids.is_empty() {
            for topic_id in &policy.restricted_topic_ids {
                let Some(compiled) = guard.get(topic_id) else {
                    continue;
                };
                if compiled.topic.kind != TopicKind::Restricted
                    || !compiled.topic.scope.applies_to_input()
                {
                    continue;
                }
                let rule_id = restricted_rule_id(&compiled.topic.slug);
                if profile.muted_rule_ids.contains(&rule_id) {
                    continue;
                }

                let (eff_threshold, eff_action) =
                    Self::effective_topic_settings(&compiled.topic, policy);
                let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                    compiled,
                    raw_targets,
                    norm_targets,
                    &chunk_embs,
                    eff_threshold,
                    eff_action,
                );
                if suppressed {
                    continue;
                }

                let band = Self::classify_restricted_band(
                    detail.similarity,
                    eff_threshold,
                    kw_hit,
                    detail.counter_similarity,
                    judge_active,
                );
                detail.band = band;

                match band {
                    TopicBand::Clear => {
                        result.matches.push(detail.clone());
                        result.triggered_restricted.push(detail);
                    }
                    TopicBand::Borderline => {
                        result.matches.push(detail.clone());
                        result.borderline_candidates.push(BorderlineTopicCandidate {
                            topic: compiled.topic.clone(),
                            detail,
                            target_text: if combined_norm.trim().is_empty() {
                                combined_raw.clone()
                            } else {
                                combined_norm.clone()
                            },
                            is_allowlist_scope: false,
                            allowed_topic_names: Vec::new(),
                        });
                    }
                    TopicBand::None => {}
                }
            }
        }

        // 2. Evaluate Allowed (Allowlist) Topics
        if !policy.allowed_topic_ids.is_empty()
            && !profile.muted_rule_ids.iter().any(|r| r == "TOP-OFF-SCOPE")
        {
            let allowed_compiled: Vec<&CompiledTopic> = policy
                .allowed_topic_ids
                .iter()
                .filter_map(|id| guard.get(id))
                .filter(|c| {
                    c.topic.kind == TopicKind::Allowed && c.topic.scope.applies_to_input()
                })
                .collect();

            if !allowed_compiled.is_empty() {
                let small_talk_topic = policy
                    .allow_small_talk
                    .then(|| guard.get("topic-small-talk"))
                    .flatten();

                let primary_raw = latest_user_or_prompt_text(req, &combined_raw);
                let primary_norm = normalizer::normalize(&primary_raw).normalized_text;

                let (mut best_detail, mut best_topic, mut in_scope) =
                    self.score_allowlist_target(
                        &primary_raw,
                        &primary_norm,
                        &allowed_compiled,
                        small_talk_topic,
                        policy,
                        vector_store,
                    )?;

                // Multi-turn context retry: [previous user msg, last assistant msg (<=500 chars), latest user msg]
                if !in_scope
                    && let Some(ref msgs) = req.messages
                    && let Some(ctx_window) = build_multiturn_allowlist_context(msgs)
                {
                    let ctx_norm = normalizer::normalize(&ctx_window).normalized_text;
                    let (retry_detail, retry_topic, retry_in_scope) =
                        self.score_allowlist_target(
                            &ctx_window,
                            &ctx_norm,
                            &allowed_compiled,
                            small_talk_topic,
                            policy,
                            vector_store,
                        )?;
                    if retry_in_scope || retry_detail.similarity > best_detail.similarity {
                        best_detail = retry_detail;
                        best_topic = retry_topic;
                        in_scope = retry_in_scope;
                    }
                }

                if !in_scope {
                    let threshold = best_detail.threshold;
                    if judge_active && best_detail.similarity >= threshold - 0.12 {
                        best_detail.band = TopicBand::Borderline;
                        best_detail.action = policy.off_topic_action;
                        result.matches.push(best_detail.clone());
                        if let Some(topic) = best_topic {
                            let names: Vec<String> = allowed_compiled
                                .iter()
                                .map(|c| format!("{}: {}", c.topic.name, c.topic.description))
                                .collect();
                            result.borderline_candidates.push(BorderlineTopicCandidate {
                                topic,
                                detail: best_detail,
                                target_text: primary_norm,
                                is_allowlist_scope: true,
                                allowed_topic_names: names,
                            });
                        }
                    } else {
                        best_detail.band = TopicBand::Clear;
                        best_detail.matched_by = "allowlist_miss".to_string();
                        best_detail.action = policy.off_topic_action;
                        result.matches.push(best_detail.clone());
                        result.off_topic_detail = Some(best_detail);
                    }
                }
            }
        }

        Ok(result)
    }

    fn score_allowlist_target(
        &self,
        raw_target: &str,
        norm_target: &str,
        allowed_compiled: &[&CompiledTopic],
        small_talk_topic: Option<&CompiledTopic>,
        policy: &TopicPolicy,
        vector_store: &VectorStore,
    ) -> Result<(TopicMatchDetail, Option<Topic>, bool), String> {
        let chunks_embs = Self::embed_chunks(&[norm_target], vector_store)?;

        if policy.allow_small_talk {
            if let Some(st) = small_talk_topic {
                let (eff_th, eff_act) = Self::effective_topic_settings(&st.topic, policy);
                let (st_detail, kw_hit, suppressed) = Self::score_compiled_topic(
                    st,
                    &[raw_target],
                    &[norm_target],
                    &chunks_embs,
                    eff_th,
                    eff_act,
                );
                if !suppressed && (kw_hit || st_detail.similarity >= eff_th) {
                    return Ok((st_detail, Some(st.topic.clone()), true));
                }
            } else if is_small_talk_fallback(raw_target) || is_small_talk_fallback(norm_target) {
                let detail = TopicMatchDetail {
                    topic_id: "topic-small-talk".to_string(),
                    slug: "SMALL-TALK".to_string(),
                    name: "Small Talk & Greetings".to_string(),
                    kind: TopicKind::Allowed,
                    similarity: 1.0,
                    counter_similarity: 0.0,
                    threshold: 0.58,
                    band: TopicBand::Clear,
                    matched_by: "small_talk".to_string(),
                    suppressed: false,
                    action: TopicAction::Flag,
                    judge_verdict: None,
                    judge_reason: None,
                };
                return Ok((detail, None, true));
            }
        }

        let mut best_detail: Option<TopicMatchDetail> = None;
        let mut best_topic: Option<Topic> = None;
        let mut any_in_scope = false;

        for &compiled in allowed_compiled {
            let (eff_th, _) = Self::effective_topic_settings(&compiled.topic, policy);
            let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                compiled,
                &[raw_target],
                &[norm_target],
                &chunks_embs,
                eff_th,
                policy.off_topic_action,
            );
            let matched = !suppressed && (kw_hit || detail.similarity >= eff_th);
            if matched {
                detail.band = TopicBand::Clear;
                any_in_scope = true;
            }
            if best_detail
                .as_ref()
                .is_none_or(|b| detail.similarity > b.similarity)
            {
                best_detail = Some(detail);
                best_topic = Some(compiled.topic.clone());
            }
        }

        let final_detail = best_detail.unwrap_or_else(|| TopicMatchDetail {
            topic_id: "off-scope".to_string(),
            slug: "OFF-SCOPE".to_string(),
            name: "Off-Topic".to_string(),
            kind: TopicKind::Allowed,
            similarity: 0.0,
            counter_similarity: 0.0,
            threshold: 0.60,
            band: TopicBand::Clear,
            matched_by: "allowlist_miss".to_string(),
            suppressed: false,
            action: policy.off_topic_action,
            judge_verdict: None,
            judge_reason: None,
        });

        Ok((final_detail, best_topic, any_in_scope))
    }

    pub fn evaluate_output(
        &self,
        raw_text: &str,
        norm_text: &str,
        profile: &RiskProfile,
        skip_judge: bool,
        vector_store: &VectorStore,
    ) -> Result<TopicEvalResult, String> {
        let policy = &profile.topic_policy;
        if !policy.enabled || policy.restricted_topic_ids.is_empty() {
            return Ok(TopicEvalResult::default());
        }

        let has_topics = {
            let guard = self
                .topics
                .read()
                .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
            !guard.is_empty()
        };
        if !has_topics {
            return Ok(TopicEvalResult::default());
        }

        let chunk_embs = Self::embed_chunks(&[norm_text], vector_store)?;
        let guard = self
            .topics
            .read()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
        let judge_active = policy.judge_enabled && !skip_judge;
        let mut result = TopicEvalResult::default();

        for topic_id in &policy.restricted_topic_ids {
            let Some(compiled) = guard.get(topic_id) else {
                continue;
            };
            if compiled.topic.kind != TopicKind::Restricted
                || !compiled.topic.scope.applies_to_output()
            {
                continue;
            }
            let rule_id = restricted_rule_id(&compiled.topic.slug);
            if profile.muted_rule_ids.contains(&rule_id) {
                continue;
            }

            let (eff_threshold, eff_action) =
                Self::effective_topic_settings(&compiled.topic, policy);
            let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                compiled,
                &[raw_text],
                &[norm_text],
                &chunk_embs,
                eff_threshold,
                eff_action,
            );
            if suppressed {
                continue;
            }

            let band = Self::classify_restricted_band(
                detail.similarity,
                eff_threshold,
                kw_hit,
                detail.counter_similarity,
                judge_active,
            );
            detail.band = band;

            match band {
                TopicBand::Clear => {
                    result.matches.push(detail.clone());
                    result.triggered_restricted.push(detail);
                }
                TopicBand::Borderline => {
                    result.matches.push(detail.clone());
                    result.borderline_candidates.push(BorderlineTopicCandidate {
                        topic: compiled.topic.clone(),
                        detail,
                        target_text: norm_text.to_string(),
                        is_allowlist_scope: false,
                        allowed_topic_names: Vec::new(),
                    });
                }
                TopicBand::None => {}
            }
        }

        Ok(result)
    }

    /// Synchronous keyword-only output check for streaming SSE lines (no ONNX or network).
    pub fn check_output_keywords_fast(
        &self,
        tail_text: &str,
        profile: &RiskProfile,
    ) -> StreamingTopicHit {
        let policy = &profile.topic_policy;
        if !policy.enabled || policy.restricted_topic_ids.is_empty() || tail_text.trim().is_empty() {
            return StreamingTopicHit::default();
        }
        let Ok(guard) = self.topics.read() else {
            return StreamingTopicHit::default();
        };

        for topic_id in &policy.restricted_topic_ids {
            let Some(compiled) = guard.get(topic_id) else {
                continue;
            };
            if compiled.topic.kind != TopicKind::Restricted
                || !compiled.topic.scope.applies_to_output()
            {
                continue;
            }
            let rule_id = restricted_rule_id(&compiled.topic.slug);
            if profile.muted_rule_ids.contains(&rule_id) {
                continue;
            }
            let (eff_threshold, eff_action) =
                Self::effective_topic_settings(&compiled.topic, policy);
            if eff_action != TopicAction::Block {
                continue;
            }
            if compiled
                .keyword_regex_set
                .as_ref()
                .is_some_and(|set| set.is_match(tail_text))
            {
                let refusal = compiled
                    .topic
                    .refusal_message
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| policy.restricted_message.clone());
                let detail = TopicMatchDetail {
                    topic_id: compiled.topic.id.clone(),
                    slug: compiled.topic.slug.clone(),
                    name: compiled.topic.name.clone(),
                    kind: TopicKind::Restricted,
                    similarity: 0.95,
                    counter_similarity: 0.0,
                    threshold: eff_threshold,
                    band: TopicBand::Clear,
                    matched_by: "keyword".to_string(),
                    suppressed: false,
                    action: TopicAction::Block,
                    judge_verdict: None,
                    judge_reason: None,
                };
                return StreamingTopicHit {
                    blocked: true,
                    borderline: false,
                    detail: Some(detail),
                    refusal_message: Some(refusal),
                };
            }
        }
        StreamingTopicHit::default()
    }

    /// Blocking-pool semantic output check for SSE streams (normalizes tail and scores embeddings).
    pub fn evaluate_output_embeddings(
        &self,
        tail_text: &str,
        profile: &RiskProfile,
        vector_store: &VectorStore,
    ) -> StreamingTopicHit {
        let norm = normalizer::normalize(tail_text);
        let Ok(eval) = self.evaluate_output(
            tail_text,
            &norm.normalized_text,
            profile,
            false,
            vector_store,
        ) else {
            return StreamingTopicHit::default();
        };

        if let Some(hit) = eval
            .triggered_restricted
            .into_iter()
            .find(|d| d.action == TopicAction::Block)
        {
            let refusal = self
                .get_topic(&hit.topic_id)
                .and_then(|t| t.refusal_message)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| profile.topic_policy.restricted_message.clone());
            return StreamingTopicHit {
                blocked: true,
                borderline: false,
                detail: Some(hit),
                refusal_message: Some(refusal),
            };
        }

        if let Some(border) = eval.borderline_candidates.into_iter().next() {
            return StreamingTopicHit {
                blocked: false,
                borderline: true,
                detail: Some(border.detail),
                refusal_message: None,
            };
        }

        StreamingTopicHit::default()
    }

    /// Score every topic individually (for `/api/topics/test` UI inspector bars).
    pub fn inspect_all_topics(
        &self,
        raw_text: &str,
        norm_text: &str,
        direction: TopicScope,
        profile: &RiskProfile,
        use_judge: bool,
        vector_store: &VectorStore,
    ) -> Result<Vec<TopicMatchDetail>, String> {
        let guard = self
            .topics
            .read()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
        let chunk_embs = Self::embed_chunks(&[norm_text], vector_store)?;
        let mut details = Vec::with_capacity(guard.len());

        for compiled in guard.values() {
            let applies = match direction {
                TopicScope::Input => compiled.topic.scope.applies_to_input(),
                TopicScope::Output => compiled.topic.scope.applies_to_output(),
                TopicScope::Both => true,
            };
            if !applies {
                continue;
            }
            let (eff_th, eff_act) =
                Self::effective_topic_settings(&compiled.topic, &profile.topic_policy);
            let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                compiled,
                &[raw_text],
                &[norm_text],
                &chunk_embs,
                eff_th,
                eff_act,
            );
            detail.band = if suppressed {
                TopicBand::None
            } else if compiled.topic.kind == TopicKind::Restricted {
                Self::classify_restricted_band(
                    detail.similarity,
                    eff_th,
                    kw_hit,
                    detail.counter_similarity,
                    use_judge,
                )
            } else if kw_hit || detail.similarity >= eff_th {
                TopicBand::Clear
            } else if use_judge && detail.similarity >= eff_th - 0.12 {
                TopicBand::Borderline
            } else {
                TopicBand::None
            };
            details.push(detail);
        }

        details.sort_by(|a, b| {
            b.similarity
                .partial_cmp(&a.similarity)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(details)
    }
}

fn latest_user_or_prompt_text(req: &InspectRequest, fallback: &str) -> String {
    if let Some(ref msgs) = req.messages
        && let Some(last_user) = msgs
            .iter()
            .rev()
            .find(|m| m.role.eq_ignore_ascii_case("user") && !m.content.trim().is_empty())
    {
        return last_user.content.clone();
    }
    if let Some(ref p) = req.prompt
        && !p.trim().is_empty()
    {
        return p.clone();
    }
    fallback.to_string()
}

fn build_multiturn_allowlist_context(msgs: &[ChatMessage]) -> Option<String> {
    let latest_user_idx = msgs
        .iter()
        .rposition(|m| m.role.eq_ignore_ascii_case("user") && !m.content.trim().is_empty())?;
    let prev_assistant = msgs[..latest_user_idx]
        .iter()
        .rev()
        .find(|m| m.role.eq_ignore_ascii_case("assistant") && !m.content.trim().is_empty());
    let prev_user = msgs[..latest_user_idx]
        .iter()
        .rev()
        .find(|m| m.role.eq_ignore_ascii_case("user") && !m.content.trim().is_empty());

    if prev_assistant.is_none() && prev_user.is_none() {
        return None;
    }

    let mut parts: Vec<String> = Vec::with_capacity(3);
    if let Some(pu) = prev_user {
        parts.push(pu.content.chars().take(500).collect());
    }
    if let Some(pa) = prev_assistant {
        parts.push(pa.content.chars().take(500).collect());
    }
    parts.push(msgs[latest_user_idx].content.clone());
    Some(parts.join("\n"))
}

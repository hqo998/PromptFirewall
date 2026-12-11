use super::{InspectionPipeline, PhaseAOutcome, PhaseAResult};
use crate::config::PromptStorageMode;
use crate::engine::normalizer;
use crate::engine::session::SessionTracker;
use crate::engine::topics::TopicEvalResult;
use crate::engine::vector_store::chunk_text;
use crate::models::{
    ChatMessage, DlpMode, ExtractedPayload, InspectRequest, MatchedSignal, NormalizationDetails,
    RiskProfile, ThreatCategory, VectorMatchResult, Verdict, derive_prompt_category,
    extract_payloads_with_roles,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;
use tokio::time::Duration;

impl InspectionPipeline {
    pub(super) async fn inspect_phase_a(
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
                        !matches!(p.role.as_str(), "user" | "tool" | "developer" | "function")
                            || p.index >= active_msg_start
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
                    && matches!(p.role.as_str(), "user" | "tool" | "developer" | "function")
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
        let all_payloads_for_window = role_payloads.clone();

        let cpu_out = tokio::task::spawn_blocking(move || {
            let profile_for_scan =
                Self::resolve_profile_from_db(&db_for_scan, req_prof_name.as_deref());
            let guards_off = profile_for_scan.is_guards_off();

            // Pre-normalization O(1) byte-length flood guard: skips multi-pass CPU normalization
            // when the active slice OR total raw message payload exceeds the hard limit caps.
            let pre_guard_target = active_for_scan.as_deref().unwrap_or(&raw_for_scan);
            let pre_norm_byte_cap = profile_for_scan
                .hard_char_limit
                .saturating_mul(4)
                .max(32_768);
            let total_history_char_limit = profile_for_scan
                .hard_char_limit
                .saturating_mul(4)
                .max(8_192);
            let total_raw_byte_cap = total_history_char_limit.saturating_mul(4).max(32_768);
            let active_exceeded = pre_guard_target.len() > pre_norm_byte_cap;
            let total_exceeded = raw_for_scan.len() > total_raw_byte_cap;
            if !guards_off && (active_exceeded || total_exceeded) {
                let measured = if active_exceeded {
                    pre_guard_target
                } else {
                    &raw_for_scan
                };
                let raw_char_count = measured.chars().count();
                let limit_used = if active_exceeded {
                    profile_for_scan.hard_char_limit
                } else {
                    total_history_char_limit
                };
                let signal = MatchedSignal {
                    source: "length_check".to_string(),
                    rule_id: "DF-HARD-LIMIT".to_string(),
                    category: ThreatCategory::DataFlood,
                    severity: 1.0,
                    weighted_score: 1.0,
                    matched_excerpt: format!(
                        "Length {} chars ({} bytes) exceeds hard limit {} chars",
                        raw_char_count,
                        measured.len(),
                        limit_used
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

            let norm_target = if guards_off {
                crate::models::truncate_utf8_bytes(&raw_for_scan, 131_072)
            } else {
                raw_for_scan.as_str()
            };
            let norm_result = normalizer::normalize(norm_target);
            let active_slice_norm = active_for_scan.as_deref().map(|s| {
                let slice = if guards_off {
                    crate::models::truncate_utf8_bytes(s, 131_072)
                } else {
                    s
                };
                normalizer::normalize(slice)
            });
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

            let total_effective_length = norm_result.raw_chars.max(norm_result.normalized_chars);
            let active_hard_exceeded = effective_length > profile_for_scan.hard_char_limit;
            let total_hard_exceeded = total_effective_length > total_history_char_limit;

            if !is_stripped_padding_stress && (active_hard_exceeded || total_hard_exceeded) {
                let (reported_len, reported_limit) = if active_hard_exceeded {
                    (effective_length, profile_for_scan.hard_char_limit)
                } else {
                    (total_effective_length, total_history_char_limit)
                };
                let signal = MatchedSignal {
                    source: "length_check".to_string(),
                    rule_id: "DF-HARD-LIMIT".to_string(),
                    category: ThreatCategory::DataFlood,
                    severity: 1.0,
                    weighted_score: 1.0,
                    matched_excerpt: format!(
                        "Length {} chars exceeds hard limit {} chars",
                        reported_len, reported_limit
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
                        && matches!(p.role.as_str(), "user" | "tool" | "developer" | "function")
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

            // Bounded sliding-window combined check when prior turns were skipped from embedding
            // so split-payload evasion across turns cannot bypass blacklist/normalizer detection,
            // while signals already contained within a previously tracked turn are not re-attributed.
            if skipped_prior_turns && all_payloads_for_window.len() > 1 {
                let start_idx = all_payloads_for_window.len().saturating_sub(4);
                let window_slice = &all_payloads_for_window[start_idx..];
                let joined_window = window_slice
                    .iter()
                    .map(|p| p.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let bounded_window = crate::models::truncate_utf8_bytes(&joined_window, 4_096);
                if !bounded_window.is_empty() {
                    let win_norm = normalizer::normalize(bounded_window);
                    let mut win_signals: HashMap<String, MatchedSignal> = HashMap::new();
                    let mut win_tool_indirect = false;
                    Self::collect_text_signals_with_blacklist(
                        &blacklist_for_scan,
                        bounded_window,
                        &win_norm.normalized_text,
                        &win_norm.obfuscation_flags,
                        &profile_for_scan,
                        None,
                        &mut win_signals,
                        &mut win_tool_indirect,
                    );
                    if !win_signals.is_empty() {
                        // Exclude signals that already fire on an individual skipped prior turn alone
                        let mut prior_only_signals: HashMap<String, MatchedSignal> = HashMap::new();
                        let mut dummy_indirect = false;
                        for p in window_slice {
                            let is_skipped = !payloads_for_scan
                                .iter()
                                .any(|sp| sp.index == p.index && sp.role == p.role);
                            if is_skipped {
                                let p_bounded = crate::models::truncate_utf8_bytes(&p.content, 4_096);
                                let p_norm = normalizer::normalize(p_bounded);
                                Self::collect_text_signals_with_blacklist(
                                    &blacklist_for_scan,
                                    p_bounded,
                                    &p_norm.normalized_text,
                                    &p_norm.obfuscation_flags,
                                    &profile_for_scan,
                                    None,
                                    &mut prior_only_signals,
                                    &mut dummy_indirect,
                                );
                            }
                        }
                        for (k, v) in win_signals {
                            if !prior_only_signals.contains_key(&k) {
                                signal_map
                                    .entry(k)
                                    .and_modify(|existing| {
                                        if v.weighted_score > existing.weighted_score {
                                            *existing = v.clone();
                                        }
                                    })
                                    .or_insert(v);
                            }
                        }
                        if win_tool_indirect && !dummy_indirect {
                            tool_indirect_injection = true;
                        }
                    }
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
            if !guards_off
                && let Some(ref tracker) = tracker_opt
                && let Some(ref actor_key) = actor_key_opt
            {
                tracker.record_turn_with_event(
                    actor_key,
                    1.0,
                    true,
                    None,
                    &event.raw_prompt,
                    Some(event.id.clone()),
                );
            }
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
        let embed_permit = match self.embedding_semaphore.clone().acquire_owned().await {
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
            let _embed_permit = embed_permit;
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
                    .evaluate_input_cancellable(
                        &req_for_topics,
                        &raw_refs,
                        &norm_refs,
                        &profile_for_search,
                        &vs_for_search,
                        Some(cancel_for_search.as_ref()),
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
                .take(16)
                .map(str::to_string)
                .collect();

            if !chunks_owned.is_empty() {
                let clf_name = clf.name().to_string();
                let cancel_for_clf = cancelled.clone();
                let clf_budget = Duration::from_millis(runtime_cfg.timeout_ms)
                    .saturating_sub(start.elapsed() + Duration::from_millis(35));
                let clf_res = if clf_budget >= Duration::from_millis(50) {
                    if let Ok(Ok(permit)) = tokio::time::timeout(
                        clf_budget,
                        self.classifier_semaphore.clone().acquire_owned(),
                    )
                    .await
                    {
                        let remaining_budget = Duration::from_millis(runtime_cfg.timeout_ms)
                            .saturating_sub(start.elapsed() + Duration::from_millis(35));
                        if remaining_budget >= Duration::from_millis(30) {
                            tokio::time::timeout(
                                remaining_budget,
                                tokio::task::spawn_blocking(move || {
                                    let _clf_permit = permit;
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
                        }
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

        let mut skipped_non_user_dlp = false;
        if effective_dlp_mode != DlpMode::Off {
            let mut seen_rule_ids: HashSet<String> = HashSet::new();

            if let Some(ref prompt_text) = req.prompt {
                redacted_prompt = super::signals::scan_unmuted_dlp(
                    prompt_text,
                    &profile,
                    &mut seen_rule_ids,
                    &mut dlp_signals,
                );
            }

            if let Some(ref msgs) = req.messages {
                let mut scrubbed_msgs = Vec::with_capacity(msgs.len());
                let mut any_msg_changed = false;
                for (idx, msg) in msgs.iter().enumerate() {
                    let untrusted_role = !matches!(
                        msg.role.to_ascii_lowercase().as_str(),
                        "system" | "assistant"
                    );
                    if !untrusted_role && !msg.content.is_empty() {
                        skipped_non_user_dlp = true;
                    }
                    let within_scan_scope =
                        !(active_msg_start > 0 && skipped_prior_turns && idx < active_msg_start);
                    if untrusted_role
                        && within_scan_scope
                        && let Some(redacted) = super::signals::scan_unmuted_dlp(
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
                    let _ = super::signals::scan_unmuted_dlp(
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
            && !skipped_prior_turns
            && !skipped_non_user_dlp;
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
}

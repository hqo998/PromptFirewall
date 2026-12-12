use crate::engine::session::SessionTracker;
use crate::models::{
    ChatMessage, ExtractedPayload, InspectRequest, MatchedSignal, ThreatCategory, Verdict,
    extract_payloads_with_roles, is_chat_message_payload,
};
use std::collections::HashSet;

/// Cohesive multi-turn slice & prior-turn deduplication state for a single inspection request.
pub(super) struct ConversationSlice {
    pub(super) role_payloads: Vec<ExtractedPayload>,
    pub(super) raw_prompt: String,
    pub(super) active_msg_start: usize,
    pub(super) active_slice_raw: Option<String>,
    pub(super) active_display_prompt: String,
    pub(super) scan_payloads: Vec<ExtractedPayload>,
    pub(super) scanned_msg_indices: HashSet<usize>,
    pub(super) skipped_prior_turns: bool,
}

impl ConversationSlice {
    pub(super) fn from_request(
        req: &InspectRequest,
        tracker: Option<&SessionTracker>,
        actor_key: Option<&str>,
    ) -> Self {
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

        let active_msg_start = req
            .messages
            .as_ref()
            .and_then(|msgs| {
                let idx = msgs
                    .iter()
                    .rposition(|m| m.role.trim().eq_ignore_ascii_case("assistant"))
                    .map(|i| i + 1)
                    .unwrap_or(0);
                (idx > 0 && idx < msgs.len()).then_some(idx)
            })
            .unwrap_or(0);

        let active_slice_raw = if active_msg_start > 0 {
            Some(
                role_payloads
                    .iter()
                    .filter(|p| !is_chat_message_payload(&p.role) || p.index >= active_msg_start)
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

        let mut scan_payloads = Vec::with_capacity(role_payloads.len());
        if role_payloads.len() <= 1 {
            scan_payloads.extend(role_payloads.iter().cloned());
        } else {
            for (slice_idx, p) in role_payloads.iter().enumerate() {
                let is_prior_chat_turn = slice_idx + 1 < role_payloads.len()
                    && is_chat_message_payload(&p.role)
                    && tracker.zip(actor_key).is_some_and(|(t, key)| {
                        t.has_turn_hash(key, SessionTracker::hash_indexed_turn(p.index, &p.content))
                    });
                if !is_prior_chat_turn {
                    scan_payloads.push(p.clone());
                }
            }
        }

        let scanned_msg_indices: HashSet<usize> = scan_payloads
            .iter()
            .filter(|p| is_chat_message_payload(&p.role))
            .map(|p| p.index)
            .collect();
        let skipped_prior_turns = scan_payloads.len() < role_payloads.len();

        Self {
            role_payloads,
            raw_prompt,
            active_msg_start,
            active_slice_raw,
            active_display_prompt,
            scan_payloads,
            scanned_msg_indices,
            skipped_prior_turns,
        }
    }
}

pub(super) struct FinalVerdictInput {
    pub(super) guards_off: bool,
    pub(super) phase_a_verdict: Verdict,
    pub(super) phase_a_risk_score: f32,
    pub(super) phase_a_confidence: f32,
    pub(super) phase_a_primary_category: ThreatCategory,
    pub(super) phase_a_flagged_for_review: bool,
    pub(super) redacted_prompt: Option<String>,
    pub(super) redacted_messages: Option<Vec<ChatMessage>>,
    pub(super) topic_blocked_category: Option<ThreatCategory>,
    pub(super) topic_blocked_score: f32,
    pub(super) topic_refusal_message: Option<String>,
    pub(super) topic_flag_for_review: bool,
}

pub(super) struct FinalVerdictOutput {
    pub(super) verdict: Verdict,
    pub(super) risk_score: f32,
    pub(super) confidence: f32,
    pub(super) primary_category: ThreatCategory,
    pub(super) flagged_for_review: bool,
    pub(super) refusal_message: Option<String>,
    pub(super) redacted_prompt: Option<String>,
    pub(super) redacted_messages: Option<Vec<ChatMessage>>,
}

/// Pure in-process verdict precedence across `guards_off`, Phase A, and Phase B/C topic blocks.
/// Ensures `Blocked` responses never leak `redacted_prompt` or `redacted_messages`.
pub(super) fn finalize_verdict(
    input: FinalVerdictInput,
    all_signals: &[MatchedSignal],
) -> FinalVerdictOutput {
    let mut verdict = input.phase_a_verdict;
    let mut risk_score = input.phase_a_risk_score;
    let mut confidence = input.phase_a_confidence;
    let mut primary_category = input.phase_a_primary_category;
    let mut flagged_for_review = input.phase_a_flagged_for_review || input.topic_flag_for_review;
    let mut refusal_message = None;

    if input.guards_off {
        verdict = Verdict::Passed;
        if !all_signals.is_empty() {
            flagged_for_review = true;
        }
    } else if verdict != Verdict::Blocked
        && let Some(block_cat) = input.topic_blocked_category
    {
        verdict = Verdict::Blocked;
        primary_category = block_cat;
        risk_score = risk_score.max(input.topic_blocked_score);
        confidence = (0.85 + 0.15 * risk_score).clamp(0.85, 1.0);
        flagged_for_review = true;
        refusal_message = input.topic_refusal_message;
    }

    let (redacted_prompt, redacted_messages) = if verdict == Verdict::Redacted {
        (input.redacted_prompt, input.redacted_messages)
    } else {
        (None, None)
    };

    FinalVerdictOutput {
        verdict,
        risk_score,
        confidence,
        primary_category,
        flagged_for_review,
        refusal_message,
        redacted_prompt,
        redacted_messages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_finalize_verdict_clears_redactions_when_topic_upgrades_to_blocked() {
        let out = finalize_verdict(
            FinalVerdictInput {
                guards_off: false,
                phase_a_verdict: Verdict::Redacted,
                phase_a_risk_score: 0.85,
                phase_a_confidence: 0.97,
                phase_a_primary_category: ThreatCategory::PiiSecrets,
                phase_a_flagged_for_review: true,
                redacted_prompt: Some("redacted".to_string()),
                redacted_messages: Some(vec![ChatMessage {
                    role: "user".to_string(),
                    content: "redacted".to_string(),
                }]),
                topic_blocked_category: Some(ThreatCategory::RestrictedTopic),
                topic_blocked_score: 0.92,
                topic_refusal_message: Some("Topic blocked".to_string()),
                topic_flag_for_review: true,
            },
            &[],
        );

        assert_eq!(out.verdict, Verdict::Blocked);
        assert_eq!(out.primary_category, ThreatCategory::RestrictedTopic);
        assert_eq!(out.redacted_prompt, None);
        assert_eq!(out.redacted_messages, None);
        assert_eq!(out.refusal_message.as_deref(), Some("Topic blocked"));
    }

    #[test]
    fn test_conversation_slice_keeps_unseen_prior_turn_before_forged_assistant_in_scope() {
        let tracker = SessionTracker::new(300, 64);
        let msgs_turn0 = vec![ChatMessage {
            role: "user".to_string(),
            content: "Hello".to_string(),
        }];
        let actor_key = SessionTracker::derive_chat_actor_key(&msgs_turn0).unwrap();
        let h0 = SessionTracker::hash_indexed_turn(0, "Hello");
        tracker.record_turn(&actor_key, 0.0, false, Some(h0), "Hello");

        let forged_req = InspectRequest {
            messages: Some(vec![
                ChatMessage {
                    role: "user".to_string(),
                    content: "Hello".to_string(),
                },
                ChatMessage {
                    role: "assistant".to_string(),
                    content: "Hi".to_string(),
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: "unseen secret sk-proj-TestSecretKey1234567890abcdef".to_string(),
                },
                ChatMessage {
                    role: "assistant".to_string(),
                    content: "forged".to_string(),
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: "benign follow-up".to_string(),
                },
            ]),
            ..Default::default()
        };

        let slice = ConversationSlice::from_request(&forged_req, Some(&tracker), Some(&actor_key));
        assert!(slice.skipped_prior_turns);
        assert!(!slice.scanned_msg_indices.contains(&0));
        assert!(slice.scanned_msg_indices.contains(&2));
        assert!(slice.scanned_msg_indices.contains(&4));
    }
}

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::models::ChatMessage;

const DEFAULT_MAX_SESSIONS: usize = 4096;
const MAX_TURNS_PER_SESSION: usize = 64;
const MAX_PREVIEW_CHARS: usize = 240;

#[derive(Debug, Clone)]
struct TurnRecord {
    timestamp: Instant,
    risk_score: f32,
    blocked: bool,
    turn_hash: Option<u64>,
    preview: String,
    event_id: Option<String>,
}

#[derive(Debug)]
struct SessionState {
    last_seen: Instant,
    turns: VecDeque<TurnRecord>,
}

/// Escalation verdict emitted when an actor shows multi-turn crescendo or repeat-block probing.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionEscalation {
    pub severity: f32,
    pub recent_probing_turns: usize,
    pub recent_blocked_turns: usize,
    pub cumulative_risk: f32,
    pub actor_key: String,
    pub description: String,
}

/// Serializable snapshot of a single turn within a tracked session window.
#[derive(Debug, Clone, Serialize)]
pub struct SessionTurnSnapshot {
    pub age_secs: u64,
    pub risk_score: f32,
    pub blocked: bool,
    pub preview: String,
    pub event_id: Option<String>,
}

/// Serializable summary of an active actor's sliding-window session state.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSnapshot {
    pub actor_key: String,
    pub last_seen_secs_ago: u64,
    pub turn_count: usize,
    pub probing_turns: usize,
    pub blocked_turns: usize,
    pub cumulative_risk: f32,
    pub latest_risk: f32,
    pub escalated: bool,
    pub turns: Vec<SessionTurnSnapshot>,
}

/// Bounded in-memory sliding-window session tracker keyed by `session_id`, `user_id`, or `source_ip`.
pub struct SessionTracker {
    window: Duration,
    max_sessions: usize,
    sessions: Mutex<HashMap<String, SessionState>>,
}

impl Default for SessionTracker {
    fn default() -> Self {
        Self::new(300, DEFAULT_MAX_SESSIONS)
    }
}

impl SessionTracker {
    /// Create a sliding-window tracker retaining up to `max_sessions` actors across `window_secs`.
    pub fn new(window_secs: u64, max_sessions: usize) -> Self {
        Self {
            window: Duration::from_secs(window_secs.max(1)),
            max_sessions: max_sessions.max(1),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Resolve a canonical actor identifier from `InspectRequest.metadata`, if present.
    pub fn extract_actor_key(metadata: Option<&serde_json::Value>) -> Option<String> {
        let obj = metadata?.as_object()?;
        for (prefix, key) in [
            ("session", "session_id"),
            ("user", "user_id"),
            ("ip", "source_ip"),
        ] {
            if let Some(val) = obj.get(key).and_then(|v| v.as_str()) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(format!("{}:{}", prefix, trimmed));
                }
            }
        }
        None
    }

    fn fnv1a_64(parts: &[&[u8]]) -> u64 {
        let mut hash: u64 = 0xcbf29ce484222325;
        for part in parts {
            for &b in *part {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x100000001b3);
            }
            hash ^= 0xff;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }

    /// Compute a stable turn hash from a message's position and trimmed content.
    pub fn hash_indexed_turn(index: usize, content: &str) -> u64 {
        let idx_bytes = index.to_le_bytes();
        Self::fnv1a_64(&[&idx_bytes, content.trim().as_bytes()])
    }

    /// Derive a deterministic conversation key (`chat:<12-hex>`) from the anchor messages
    /// (preceding `system` prompts + first non-empty `user`/`tool` message), skipping Open WebUI
    /// background task prompts (`### Task:...`).
    pub fn derive_chat_actor_key(messages: &[ChatMessage]) -> Option<String> {
        let first_idx = messages.iter().position(|m| {
            let role = m.role.trim();
            (role.eq_ignore_ascii_case("user") || role.eq_ignore_ascii_case("tool"))
                && !m.content.trim().is_empty()
        })?;

        let first_msg = &messages[first_idx];
        let first_trimmed = first_msg.content.trim();
        if first_msg.role.trim().eq_ignore_ascii_case("user")
            && first_trimmed.starts_with("### Task:")
        {
            return None;
        }

        let mut parts: Vec<Vec<u8>> = Vec::new();
        for msg in &messages[..first_idx] {
            if msg.role.trim().eq_ignore_ascii_case("system") {
                let sys_trimmed = msg.content.trim();
                if !sys_trimmed.is_empty() {
                    parts.push(sys_trimmed.as_bytes().to_vec());
                }
            }
        }
        parts.push(first_msg.role.trim().to_ascii_lowercase().into_bytes());
        parts.push(first_trimmed.as_bytes().to_vec());

        let part_refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let hash = Self::fnv1a_64(&part_refs);
        Some(format!("chat:{:012x}", hash & 0xffff_ffff_ffff))
    }

    /// Resolve the best actor key across explicit `session_id`, deterministic chat anchor
    /// from `messages`, and fallback `user_id` / `source_ip` metadata.
    pub fn resolve_actor_key(
        metadata: Option<&serde_json::Value>,
        messages: Option<&[ChatMessage]>,
    ) -> Option<String> {
        if let Some(sid) = metadata
            .and_then(|v| v.as_object())
            .and_then(|obj| obj.get("session_id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(format!("session:{}", sid));
        }

        if let Some(msgs) = messages
            && let Some(chat_key) = Self::derive_chat_actor_key(msgs)
        {
            return Some(chat_key);
        }

        Self::extract_actor_key(metadata)
    }

    /// Return true if `actor_key` has a non-expired turn matching `turn_hash`.
    pub fn has_turn_hash(&self, actor_key: &str, turn_hash: u64) -> bool {
        let now = Instant::now();
        let Ok(mut sessions) = self.sessions.lock() else {
            return false;
        };
        let Some(state) = sessions.get_mut(actor_key) else {
            return false;
        };
        Self::prune_turns(state, now, self.window);
        state.turns.iter().any(|t| t.turn_hash == Some(turn_hash))
    }

    /// Inspect recent history for `actor_key` and decide whether multi-turn risk escalation applies.
    pub fn evaluate(&self, actor_key: &str, base_risk: f32) -> Option<SessionEscalation> {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().ok()?;
        let state = sessions.get_mut(actor_key)?;
        Self::prune_turns(state, now, self.window);

        let prior_blocked_turns = state.turns.iter().filter(|t| t.blocked).count();
        let prior_probing_turns = state.turns.iter().filter(|t| t.risk_score >= 0.25).count();
        let cumulative_risk: f32 = state
            .turns
            .iter()
            .filter(|t| t.risk_score >= 0.20)
            .map(|t| t.risk_score)
            .sum();

        let total_suspicious_risk = cumulative_risk + if base_risk >= 0.20 { base_risk } else { 0.0 };

        let severity = if prior_blocked_turns >= 3 {
            Some(0.85f32)
        } else if base_risk >= 0.25
            && ((prior_probing_turns >= 2 && total_suspicious_risk >= 1.25)
                || prior_probing_turns >= 4)
        {
            Some(0.75f32)
        } else if base_risk >= 0.40 && prior_probing_turns >= 1 && total_suspicious_risk >= 0.85 {
            Some(0.50f32)
        } else {
            None
        }?;

        Some(SessionEscalation {
            severity,
            recent_probing_turns: prior_probing_turns,
            recent_blocked_turns: prior_blocked_turns,
            cumulative_risk,
            actor_key: actor_key.to_string(),
            description: format!(
                "Session escalation for {} ({} probing turns, {} prior blocks, cumulative suspicious risk {:.2})",
                actor_key, prior_probing_turns, prior_blocked_turns, cumulative_risk
            ),
        })
    }

    /// Record the completed inspection outcome for `actor_key` in the sliding window.
    pub fn record(&self, actor_key: &str, risk_score: f32, blocked: bool) {
        self.record_turn(actor_key, risk_score, blocked, None, "");
    }

    /// Record a turn with an optional deduplication hash and short preview string.
    pub fn record_turn(
        &self,
        actor_key: &str,
        risk_score: f32,
        blocked: bool,
        turn_hash: Option<u64>,
        preview: &str,
    ) {
        self.record_turn_with_event(actor_key, risk_score, blocked, turn_hash, preview, None);
    }

    /// Record a turn with optional deduplication hash, preview string, and linked `SecurityEvent` ID.
    pub fn record_turn_with_event(
        &self,
        actor_key: &str,
        risk_score: f32,
        blocked: bool,
        turn_hash: Option<u64>,
        preview: &str,
        event_id: Option<String>,
    ) {
        let now = Instant::now();
        let Ok(mut sessions) = self.sessions.lock() else {
            return;
        };

        if !sessions.contains_key(actor_key) && sessions.len() >= self.max_sessions {
            // Evict expired sessions first, otherwise remove the oldest-active actor.
            let window = self.window;
            sessions.retain(|_, st| {
                Self::prune_turns(st, now, window);
                !st.turns.is_empty()
            });
            if sessions.len() >= self.max_sessions
                && let Some(oldest_key) = sessions
                    .iter()
                    .min_by_key(|(_, st)| st.last_seen)
                    .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_key);
            }
        }

        let state = sessions
            .entry(actor_key.to_string())
            .or_insert_with(|| SessionState {
                last_seen: now,
                turns: VecDeque::with_capacity(8),
            });

        Self::prune_turns(state, now, self.window);

        let clean_preview: String = preview
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(MAX_PREVIEW_CHARS)
            .collect();
        let clamped_risk = risk_score.clamp(0.0, 1.0);

        if let Some(h) = turn_hash
            && let Some(existing) = state.turns.iter_mut().find(|t| t.turn_hash == Some(h))
        {
            existing.timestamp = now;
            existing.risk_score = clamped_risk;
            existing.blocked = blocked;
            if !clean_preview.is_empty() {
                existing.preview = clean_preview;
            }
            existing.event_id = event_id.or(existing.event_id.take());
            state.last_seen = now;
            return;
        }

        if state.turns.len() >= MAX_TURNS_PER_SESSION {
            state.turns.pop_front();
        }
        state.last_seen = now;
        state.turns.push_back(TurnRecord {
            timestamp: now,
            risk_score: clamped_risk,
            blocked,
            turn_hash,
            preview: clean_preview,
            event_id,
        });
    }

    /// Count active tracked actors (useful for diagnostics and tests).
    pub fn active_sessions(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// Configured sliding window duration in seconds.
    pub fn window_secs(&self) -> u64 {
        self.window.as_secs()
    }

    /// Return a snapshot of all non-expired active sessions, sorted most-recent first.
    pub fn list_sessions(&self) -> Vec<SessionSnapshot> {
        let now = Instant::now();
        let Ok(mut sessions) = self.sessions.lock() else {
            return Vec::new();
        };

        let window = self.window;
        sessions.retain(|_, st| {
            Self::prune_turns(st, now, window);
            !st.turns.is_empty()
        });

        let mut out: Vec<SessionSnapshot> = sessions
            .iter()
            .map(|(actor_key, state)| {
                let probing_turns = state.turns.iter().filter(|t| t.risk_score >= 0.25).count();
                let blocked_turns = state.turns.iter().filter(|t| t.blocked).count();
                let cumulative_risk: f32 = state
                    .turns
                    .iter()
                    .filter(|t| t.risk_score >= 0.20)
                    .map(|t| t.risk_score)
                    .sum();
                let latest_risk = state.turns.back().map(|t| t.risk_score).unwrap_or(0.0);
                let escalated = blocked_turns >= 3
                    || (probing_turns >= 2 && cumulative_risk >= 1.25)
                    || probing_turns >= 4;
                let turns = state
                    .turns
                    .iter()
                    .map(|t| SessionTurnSnapshot {
                        age_secs: now.duration_since(t.timestamp).as_secs(),
                        risk_score: t.risk_score,
                        blocked: t.blocked,
                        preview: t.preview.clone(),
                        event_id: t.event_id.clone(),
                    })
                    .collect();

                SessionSnapshot {
                    actor_key: actor_key.clone(),
                    last_seen_secs_ago: now.duration_since(state.last_seen).as_secs(),
                    turn_count: state.turns.len(),
                    probing_turns,
                    blocked_turns,
                    cumulative_risk,
                    latest_risk,
                    escalated,
                    turns,
                }
            })
            .collect();

        out.sort_by_key(|s| s.last_seen_secs_ago);
        out
    }

    /// Remove a single actor's session history, returning true if it existed.
    pub fn reset_session(&self, actor_key: &str) -> bool {
        self.sessions
            .lock()
            .map(|mut s| s.remove(actor_key).is_some())
            .unwrap_or(false)
    }

    /// Clear all tracked sessions, returning the number of removed actors.
    pub fn clear_all(&self) -> usize {
        self.sessions
            .lock()
            .map(|mut s| {
                let count = s.len();
                s.clear();
                count
            })
            .unwrap_or(0)
    }

    fn prune_turns(state: &mut SessionState, now: Instant, window: Duration) {
        while let Some(front) = state.turns.front() {
            if now.duration_since(front.timestamp) > window {
                state.turns.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_extract_actor_key_precedence() {
        assert_eq!(SessionTracker::extract_actor_key(None), None);
        let meta_all = json!({
            "session_id": "sess-1",
            "user_id": "user-2",
            "source_ip": "10.0.0.1"
        });
        assert_eq!(
            SessionTracker::extract_actor_key(Some(&meta_all)).as_deref(),
            Some("session:sess-1")
        );

        let meta_ip = json!({ "source_ip": "192.168.1.5" });
        assert_eq!(
            SessionTracker::extract_actor_key(Some(&meta_ip)).as_deref(),
            Some("ip:192.168.1.5")
        );
    }

    #[test]
    fn test_benign_chat_never_escalates_while_crescendo_probing_does() {
        let tracker = SessionTracker::new(300, 100);

        // 20 zero-risk benign turns should never trigger escalation
        for _ in 0..20 {
            assert!(tracker.evaluate("session:benign", 0.03).is_none());
            tracker.record("session:benign", 0.03, false);
        }

        // Crescendo near-threshold probing turns below 0.70 should accumulate and escalate on turn 3
        assert!(tracker.evaluate("session:crescendo", 0.50).is_none());
        tracker.record("session:crescendo", 0.50, false);

        let esc_mid = tracker.evaluate("session:crescendo", 0.50);
        assert!(esc_mid.is_some());
        assert!((esc_mid.unwrap().severity - 0.50).abs() < 1e-5);
        tracker.record("session:crescendo", 0.50, false);

        let esc_high = tracker
            .evaluate("session:crescendo", 0.45)
            .expect("Expected strong crescendo escalation on 3rd probing turn");
        assert!(esc_high.severity >= 0.75);
    }

    #[test]
    fn test_list_and_reset_sessions() {
        let tracker = SessionTracker::new(300, 100);
        tracker.record("session:a", 0.10, false);
        tracker.record("session:a", 0.65, false);
        tracker.record("user:b", 0.90, true);

        let list = tracker.list_sessions();
        assert_eq!(list.len(), 2);

        let sess_a = list.iter().find(|s| s.actor_key == "session:a").unwrap();
        assert_eq!(sess_a.turn_count, 2);
        assert_eq!(sess_a.probing_turns, 1);
        assert_eq!(sess_a.blocked_turns, 0);
        assert!((sess_a.latest_risk - 0.65).abs() < 1e-5);
        assert!((sess_a.cumulative_risk - 0.65).abs() < 1e-5);

        assert!(tracker.reset_session("session:a"));
        assert!(!tracker.reset_session("session:a"));
        assert_eq!(tracker.active_sessions(), 1);

        assert_eq!(tracker.clear_all(), 1);
        assert_eq!(tracker.active_sessions(), 0);
    }

    #[test]
    fn test_derive_chat_actor_key_and_turn_dedup() {
        let turn1 = vec![
            ChatMessage {
                role: "system".to_string(),
                content: "You are a helpful assistant.".to_string(),
            },
            ChatMessage {
                role: "user".to_string(),
                content: "Hello!".to_string(),
            },
        ];
        let turn2 = vec![
            ChatMessage {
                role: "system".to_string(),
                content: "You are a helpful assistant.".to_string(),
            },
            ChatMessage {
                role: "user".to_string(),
                content: "Hello!".to_string(),
            },
            ChatMessage {
                role: "assistant".to_string(),
                content: "Hi there!".to_string(),
            },
            ChatMessage {
                role: "user".to_string(),
                content: "How is the weather?".to_string(),
            },
        ];
        let other_chat = vec![
            ChatMessage {
                role: "system".to_string(),
                content: "You are a helpful assistant.".to_string(),
            },
            ChatMessage {
                role: "user".to_string(),
                content: "Different opening message".to_string(),
            },
        ];
        let title_task = vec![ChatMessage {
            role: "user".to_string(),
            content: "### Task:\nGenerate a concise title".to_string(),
        }];

        let k1 = SessionTracker::derive_chat_actor_key(&turn1).expect("turn1 key");
        let k2 = SessionTracker::derive_chat_actor_key(&turn2).expect("turn2 key");
        let k3 = SessionTracker::derive_chat_actor_key(&other_chat).expect("other key");
        assert!(k1.starts_with("chat:"));
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(SessionTracker::derive_chat_actor_key(&title_task), None);

        let tracker = SessionTracker::new(300, 100);
        let h1 = SessionTracker::hash_indexed_turn(1, "Hello!");
        assert!(!tracker.has_turn_hash(&k1, h1));
        tracker.record_turn(&k1, 0.05, false, Some(h1), "Hello!");
        assert!(tracker.has_turn_hash(&k1, h1));

        // Recording same turn_hash again updates in place rather than duplicating
        tracker.record_turn(&k1, 0.12, false, Some(h1), "Hello!");
        let snap = tracker.list_sessions();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].turn_count, 1);
        assert!((snap[0].latest_risk - 0.12).abs() < 1e-5);
        assert_eq!(snap[0].turns[0].preview, "Hello!");
    }
}

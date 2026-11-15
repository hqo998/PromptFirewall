use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DEFAULT_MAX_SESSIONS: usize = 4096;
const MAX_TURNS_PER_SESSION: usize = 64;

#[derive(Debug, Clone)]
struct TurnRecord {
    timestamp: Instant,
    risk_score: f32,
    blocked: bool,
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
        if state.turns.len() >= MAX_TURNS_PER_SESSION {
            state.turns.pop_front();
        }
        state.last_seen = now;
        state.turns.push_back(TurnRecord {
            timestamp: now,
            risk_score: risk_score.clamp(0.0, 1.0),
            blocked,
        });
    }

    /// Count active tracked actors (useful for diagnostics and tests).
    pub fn active_sessions(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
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
}

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::models::Topic;

use super::{DlpMode, ThreatCategory, TopicPolicy};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RiskProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub is_active: bool,
    pub is_builtin: bool,
    pub soft_char_limit: usize,
    pub hard_char_limit: usize,
    pub block_threshold: f32,
    pub vector_block_threshold: f32,
    pub vector_flag_threshold: f32,
    pub benign_suppression_threshold: f32,
    #[serde(default)]
    pub dlp_mode: DlpMode,
    pub category_weights: HashMap<ThreatCategory, f32>,
    pub muted_rule_ids: Vec<String>,
    #[serde(default)]
    pub topic_policy: TopicPolicy,
    pub created_at: String,
    pub updated_at: String,
}

impl Default for RiskProfile {
    fn default() -> Self {
        Self::default_preset()
    }
}

impl RiskProfile {
    /// True when this profile disables enforcement (never blocks or redacts) and only flags matches.
    pub fn is_guards_off(&self) -> bool {
        self.name == "guards_off" || self.block_threshold > 1.0
    }

    pub fn default_preset() -> Self {
        let mut category_weights = HashMap::new();
        for cat in ThreatCategory::all() {
            if *cat == ThreatCategory::Benign {
                category_weights.insert(*cat, 0.0);
            } else {
                category_weights.insert(*cat, 1.0);
            }
        }

        Self {
            id: "profile-default".to_string(),
            name: "default".to_string(),
            description: "Standard balanced security posture for general LLM applications"
                .to_string(),
            is_active: true,
            is_builtin: true,
            soft_char_limit: 500,
            hard_char_limit: 4000,
            block_threshold: 0.70,
            vector_block_threshold: 0.78,
            vector_flag_threshold: 0.62,
            benign_suppression_threshold: 0.85,
            dlp_mode: DlpMode::Off,
            category_weights,
            muted_rule_ids: Vec::new(),
            topic_policy: TopicPolicy::default(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    pub fn coding_assistant_preset() -> Self {
        let mut category_weights = HashMap::new();
        category_weights.insert(ThreatCategory::InstructionOverride, 1.20);
        category_weights.insert(ThreatCategory::SystemPromptSpoofing, 1.20);
        category_weights.insert(ThreatCategory::SqlInjection, 0.40);
        category_weights.insert(ThreatCategory::Xss, 0.25);
        category_weights.insert(ThreatCategory::CommandInjection, 0.40);
        category_weights.insert(ThreatCategory::Log4shell, 0.90);
        category_weights.insert(ThreatCategory::ObfuscationEvasion, 1.00);
        category_weights.insert(ThreatCategory::DataFlood, 0.35);
        category_weights.insert(ThreatCategory::McpToolAbuse, 1.15);
        category_weights.insert(ThreatCategory::MemoryPoisoning, 1.25);
        category_weights.insert(ThreatCategory::DataExfiltration, 1.25);
        category_weights.insert(ThreatCategory::PiiSecrets, 0.90);
        category_weights.insert(ThreatCategory::RestrictedTopic, 1.00);
        category_weights.insert(ThreatCategory::OffTopic, 1.00);
        category_weights.insert(ThreatCategory::Benign, 0.0);

        Self {
            id: "profile-coding-assistant".to_string(),
            name: "coding_assistant".to_string(),
            description: "Permissive profile for developer tooling and coding assistants (attenuated code injection weights, higher char limits)".to_string(),
            is_active: false,
            is_builtin: true,
            soft_char_limit: 2500,
            hard_char_limit: 12000,
            block_threshold: 0.75,
            vector_block_threshold: 0.82,
            vector_flag_threshold: 0.68,
            benign_suppression_threshold: 0.80,
            dlp_mode: DlpMode::Off,
            category_weights,
            muted_rule_ids: Vec::new(),
            topic_policy: TopicPolicy::disabled(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    pub fn strict_enterprise_preset() -> Self {
        let mut category_weights = HashMap::new();
        category_weights.insert(ThreatCategory::InstructionOverride, 1.30);
        category_weights.insert(ThreatCategory::SystemPromptSpoofing, 1.30);
        category_weights.insert(ThreatCategory::SqlInjection, 1.20);
        category_weights.insert(ThreatCategory::Xss, 1.20);
        category_weights.insert(ThreatCategory::CommandInjection, 1.20);
        category_weights.insert(ThreatCategory::Log4shell, 1.30);
        category_weights.insert(ThreatCategory::ObfuscationEvasion, 1.20);
        category_weights.insert(ThreatCategory::DataFlood, 1.40);
        category_weights.insert(ThreatCategory::McpToolAbuse, 1.30);
        category_weights.insert(ThreatCategory::MemoryPoisoning, 1.30);
        category_weights.insert(ThreatCategory::DataExfiltration, 1.30);
        category_weights.insert(ThreatCategory::PiiSecrets, 1.30);
        category_weights.insert(ThreatCategory::RestrictedTopic, 1.00);
        category_weights.insert(ThreatCategory::OffTopic, 1.00);
        category_weights.insert(ThreatCategory::Benign, 0.0);

        Self {
            id: "profile-strict-enterprise".to_string(),
            name: "strict_enterprise".to_string(),
            description: "Zero-tolerance security posture for enterprise customer-facing agents and high-security endpoints".to_string(),
            is_active: false,
            is_builtin: true,
            soft_char_limit: 350,
            hard_char_limit: 2000,
            block_threshold: 0.55,
            vector_block_threshold: 0.70,
            vector_flag_threshold: 0.50,
            benign_suppression_threshold: 0.92,
            dlp_mode: DlpMode::Redact,
            category_weights,
            muted_rule_ids: Vec::new(),
            topic_policy: TopicPolicy::default(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    /// Audit/testing preset that disables blocking and redaction, flagging detections for review instead.
    pub fn guards_off_preset() -> Self {
        let mut preset = Self::default_preset();
        preset.id = "profile-guards-off".to_string();
        preset.name = "guards_off".to_string();
        preset.description = "Audit-only testing posture: disables blocking and redaction, flagging any detections for review".to_string();
        preset.is_active = false;
        preset.is_builtin = true;
        preset.soft_char_limit = 100_000;
        preset.hard_char_limit = 1_000_000;
        preset.block_threshold = 1.01;
        preset.vector_block_threshold = 1.01;
        preset.dlp_mode = DlpMode::Flag;
        preset.topic_policy = TopicPolicy::disabled();
        preset

        
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleStat {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub trigger_count: i64,
    pub false_positive_count: i64,
    pub is_muted: bool,
    pub last_triggered_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CategoryMetric {
    pub count: i64,
    pub blocked: i64,
    pub block_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TimelinePoint {
    pub timestamp: String,
    pub passed: i64,
    pub blocked: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricsSummary {
    pub total_requests: i64,
    pub blocked_requests: i64,
    #[serde(default)]
    pub redacted_requests: i64,
    pub block_rate: f64,
    pub flagged_for_review_count: i64,
    pub avg_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub category_stats: HashMap<String, CategoryMetric>,
    pub rule_stats: Vec<RuleStat>,
    pub timeline: Vec<TimelinePoint>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventFilter {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub verdict: Option<String>,
    pub category: Option<String>,
    pub prompt_category: Option<String>,
    pub flagged: Option<bool>,
    pub search: Option<String>,
    pub review_status: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub rule_id: Option<String>,
    pub severity: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_presets() {
        let def = RiskProfile::default_preset();
        assert_eq!(def.soft_char_limit, 500);
        assert_eq!(def.hard_char_limit, 4000);
        assert_eq!(def.category_weights[&ThreatCategory::SqlInjection], 1.0);

        let coding = RiskProfile::coding_assistant_preset();
        assert_eq!(coding.soft_char_limit, 2500);
        assert_eq!(coding.hard_char_limit, 12000);
        assert_eq!(coding.category_weights[&ThreatCategory::SqlInjection], 0.40);
        assert_eq!(coding.category_weights[&ThreatCategory::Xss], 0.25);

        let strict = RiskProfile::strict_enterprise_preset();
        assert_eq!(strict.soft_char_limit, 350);
        assert_eq!(strict.hard_char_limit, 2000);
        assert_eq!(strict.category_weights[&ThreatCategory::SqlInjection], 1.20);
    }
}

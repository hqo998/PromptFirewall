use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    InstructionOverride,
    SystemPromptSpoofing,
    SqlInjection,
    Xss,
    Log4shell,
    CommandInjection,
    ObfuscationEvasion,
    DataFlood,
    Benign,
}

impl ThreatCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InstructionOverride => "instruction_override",
            Self::SystemPromptSpoofing => "system_prompt_spoofing",
            Self::SqlInjection => "sql_injection",
            Self::Xss => "xss",
            Self::Log4shell => "log4shell",
            Self::CommandInjection => "command_injection",
            Self::ObfuscationEvasion => "obfuscation_evasion",
            Self::DataFlood => "data_flood",
            Self::Benign => "benign",
        }
    }

    pub fn from_category_str(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "instruction_override" => Some(Self::InstructionOverride),
            "system_prompt_spoofing" => Some(Self::SystemPromptSpoofing),
            "sql_injection" => Some(Self::SqlInjection),
            "xss" => Some(Self::Xss),
            "log4shell" => Some(Self::Log4shell),
            "command_injection" => Some(Self::CommandInjection),
            "obfuscation_evasion" => Some(Self::ObfuscationEvasion),
            "data_flood" => Some(Self::DataFlood),
            "benign" => Some(Self::Benign),
            _ => None,
        }
    }

    pub fn all() -> &'static [ThreatCategory] {
        &[
            Self::InstructionOverride,
            Self::SystemPromptSpoofing,
            Self::SqlInjection,
            Self::Xss,
            Self::Log4shell,
            Self::CommandInjection,
            Self::ObfuscationEvasion,
            Self::DataFlood,
            Self::Benign,
        ]
    }
}

impl std::fmt::Display for ThreatCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for ThreatCategory {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_category_str(s).ok_or_else(|| format!("Unknown threat category: {}", s))
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Passed,
    Blocked,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Passed => "PASSED",
            Self::Blocked => "BLOCKED",
        }
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: String, // "system", "user", "assistant", "tool"
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InspectRequest {
    pub prompt: Option<String>,
    pub messages: Option<Vec<ChatMessage>>,
    pub profile: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NormalizationDetails {
    pub raw_chars: usize,
    pub normalized_chars: usize,
    pub passes_executed: usize,
    pub obfuscation_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MatchedSignal {
    pub source: String, // "blacklist", "length_check", "normalizer", "vector_store"
    pub rule_id: String,
    pub category: ThreatCategory,
    pub severity: f32,       // 0.0 ..= 1.0
    pub weighted_score: f32, // severity * profile.category_weights[category]
    pub matched_excerpt: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VectorMatch {
    pub text: String,
    pub category: ThreatCategory,
    pub similarity: f32, // -1.0 ..= 1.0
    pub polarity: String, // "malicious" | "benign"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectResponse {
    pub event_id: String,
    pub verdict: Verdict,
    pub confidence: f32,
    pub risk_score: f32,
    pub primary_category: ThreatCategory,
    pub flagged_for_review: bool,
    pub profile_used: String,
    pub latency_ms: f64,
    pub normalization: NormalizationDetails,
    pub matched_signals: Vec<MatchedSignal>,
    pub vector_matches: Vec<VectorMatch>,
}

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
    pub category_weights: HashMap<ThreatCategory, f32>,
    pub muted_rule_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl Default for RiskProfile {
    fn default() -> Self {
        Self::default_preset()
    }
}

impl RiskProfile {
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
            description: "Standard balanced security posture for general LLM applications".to_string(),
            is_active: true,
            is_builtin: true,
            soft_char_limit: 500,
            hard_char_limit: 4000,
            block_threshold: 0.70,
            vector_block_threshold: 0.78,
            vector_flag_threshold: 0.62,
            benign_suppression_threshold: 0.85,
            category_weights,
            muted_rule_ids: Vec::new(),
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
            category_weights,
            muted_rule_ids: Vec::new(),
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
            category_weights,
            muted_rule_ids: Vec::new(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: String,
    pub raw_prompt: String,
    pub normalized_prompt: String,
    pub verdict: Verdict,
    pub confidence: f32,
    pub risk_score: f32,
    pub primary_category: ThreatCategory,
    pub matched_signals: Vec<MatchedSignal>,
    pub vector_matches: Vec<VectorMatch>,
    pub normalization_flags: Vec<String>,
    pub flagged_for_review: bool,
    pub review_status: String, // "unreviewed", "false_positive", "confirmed_threat"
    pub review_notes: Option<String>,
    pub profile_name: String,
    pub latency_ms: f64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewRequest {
    pub review_status: String, // "false_positive" | "confirmed_threat"
    #[serde(alias = "notes")]
    pub review_notes: Option<String>,
    #[serde(alias = "add_vector_anchor")]
    pub add_to_corpus: Option<bool>,
    pub mute_rule_id: Option<String>,
    pub adjust_category_weight: Option<AdjustWeightPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdjustWeightPayload {
    pub category: ThreatCategory,
    pub new_weight: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VectorMatchResult {
    pub top_attack_similarity: f32,
    pub top_attack_category: ThreatCategory,
    pub top_benign_similarity: f32,
    pub is_suppressed: bool,
    pub matches: Vec<VectorMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VectorEntry {
    pub id: String,
    pub text: String,
    pub category: ThreatCategory,
    pub polarity: String, // "malicious" | "benign"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedding: Option<Vec<f32>>,
    pub created_at: String,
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
pub struct ReviewResult {
    pub success: bool,
    pub event_id: String,
    pub review_status: String,
    pub notes: Option<String>,
    pub muted_rule_id: Option<String>,
    pub vector_anchor_added: bool,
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


/// Extracts inspection targets from either a single `prompt` string or chat `messages`.
/// Only untrusted `user` and `tool` role messages are extracted; `system` and `assistant` messages are excluded.
pub fn extract_payloads(req: &InspectRequest) -> Vec<String> {
    let mut payloads = Vec::new();

    if let Some(prompt) = &req.prompt
        && !prompt.is_empty()
    {
        payloads.push(prompt.clone());
    }

    if let Some(messages) = &req.messages {
        for msg in messages {
            let role = msg.role.trim().to_lowercase();
            if (role == "user" || role == "tool") && !msg.content.is_empty() {
                payloads.push(msg.content.clone());
            }
        }
    }

    payloads
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_payloads_filtering() {
        let req = InspectRequest {
            prompt: Some("top level prompt".to_string()),
            messages: Some(vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: "System prompt instructions".to_string(),
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: "User input query".to_string(),
                },
                ChatMessage {
                    role: "assistant".to_string(),
                    content: "Assistant response".to_string(),
                },
                ChatMessage {
                    role: "tool".to_string(),
                    content: "Tool returned content".to_string(),
                },
            ]),
            profile: None,
            metadata: None,
        };

        let payloads = extract_payloads(&req);
        assert_eq!(payloads.len(), 3);
        assert_eq!(payloads[0], "top level prompt");
        assert_eq!(payloads[1], "User input query");
        assert_eq!(payloads[2], "Tool returned content");
    }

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

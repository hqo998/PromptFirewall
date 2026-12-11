use serde::{Deserialize, Serialize};

pub mod extraction;
pub mod profile;
pub mod topics;

pub use extraction::*;
pub use profile::*;
pub use topics::*;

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
    McpToolAbuse,
    MemoryPoisoning,
    DataExfiltration,
    PiiSecrets,
    RestrictedTopic,
    OffTopic,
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
            Self::McpToolAbuse => "mcp_tool_abuse",
            Self::MemoryPoisoning => "memory_poisoning",
            Self::DataExfiltration => "data_exfiltration",
            Self::PiiSecrets => "pii_secrets",
            Self::RestrictedTopic => "restricted_topic",
            Self::OffTopic => "off_topic",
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
            "mcp_tool_abuse" => Some(Self::McpToolAbuse),
            "memory_poisoning" => Some(Self::MemoryPoisoning),
            "data_exfiltration" => Some(Self::DataExfiltration),
            "pii_secrets" => Some(Self::PiiSecrets),
            "restricted_topic" => Some(Self::RestrictedTopic),
            "off_topic" => Some(Self::OffTopic),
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
            Self::McpToolAbuse,
            Self::MemoryPoisoning,
            Self::DataExfiltration,
            Self::PiiSecrets,
            Self::RestrictedTopic,
            Self::OffTopic,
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
    Redacted,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Passed => "PASSED",
            Self::Blocked => "BLOCKED",
            Self::Redacted => "REDACTED",
        }
    }

    pub fn from_verdict_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "BLOCKED" => Self::Blocked,
            "REDACTED" => Self::Redacted,
            _ => Self::Passed,
        }
    }
}

/// Configurable DLP handling policy per RiskProfile or per request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DlpMode {
    #[default]
    Off,
    Flag,
    Redact,
    Block,
}

impl DlpMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Flag => "flag",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }

    pub fn from_mode_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "flag" => Some(Self::Flag),
            "redact" => Some(Self::Redact),
            "block" => Some(Self::Block),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Flag => 1,
            Self::Redact => 2,
            Self::Block => 3,
        }
    }

    pub fn max_strictness(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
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

/// OpenAI / MCP function call detail nested under `tool_calls`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolFunctionCall {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<serde_json::Value>,
}

/// Structured tool invocation payload for pre-execution firewall checks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCallPayload {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default, rename = "type")]
    pub call_type: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub arguments: Option<serde_json::Value>,
    #[serde(default)]
    pub function: Option<ToolFunctionCall>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InspectRequest {
    pub prompt: Option<String>,
    pub messages: Option<Vec<ChatMessage>>,
    pub profile: Option<String>,
    pub metadata: Option<serde_json::Value>,
    #[serde(default)]
    pub tool_calls: Option<Vec<ToolCallPayload>>,
    #[serde(default)]
    pub mcp_request: Option<serde_json::Value>,
    #[serde(default)]
    pub dlp_mode: Option<DlpMode>,
    #[serde(default)]
    pub skip_judge: bool,
}

/// Request payload for `POST /v1/inspect/output` assistant output guardrails.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OutputInspectRequest {
    pub text: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub dlp_mode: Option<DlpMode>,
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub canary_tokens: Option<Vec<String>>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    #[serde(default)]
    pub skip_judge: bool,
}

/// Response payload from `POST /v1/inspect/output`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OutputInspectResponse {
    pub event_id: String,
    pub verdict: Verdict,
    pub risk_score: f32,
    pub primary_category: ThreatCategory,
    pub flagged_for_review: bool,
    pub profile_used: String,
    pub latency_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_text: Option<String>,
    pub matched_signals: Vec<MatchedSignal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topic_matches: Vec<TopicMatchDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_message: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_messages: Option<Vec<ChatMessage>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topic_matches: Vec<TopicMatchDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_message: Option<String>,
}

fn default_prompt_category() -> String {
    "input".to_string()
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
    #[serde(default = "default_prompt_category")]
    pub prompt_category: String,
    pub matched_signals: Vec<MatchedSignal>,
    pub vector_matches: Vec<VectorMatch>,
    pub normalization_flags: Vec<String>,
    pub flagged_for_review: bool,
    pub review_status: String, // "unreviewed", "false_positive", "confirmed_threat"
    pub review_notes: Option<String>,
    pub profile_name: String,
    pub latency_ms: f64,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topic_matches: Vec<TopicMatchDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_message: Option<String>,
}

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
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
pub struct ReviewResult {
    pub success: bool,
    pub event_id: String,
    pub review_status: String,
    pub notes: Option<String>,
    pub muted_rule_id: Option<String>,
    pub vector_anchor_added: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_entry_id: Option<String>,
}

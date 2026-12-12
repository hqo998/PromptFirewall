use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopicKind {
    #[default]
    Restricted,
    Allowed,
}

impl TopicKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Restricted => "restricted",
            Self::Allowed => "allowed",
        }
    }

    pub fn from_kind_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "restricted" => Some(Self::Restricted),
            "allowed" => Some(Self::Allowed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopicAction {
    #[default]
    Block,
    Flag,
}

impl TopicAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Flag => "flag",
        }
    }

    pub fn from_action_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "block" => Some(Self::Block),
            "flag" => Some(Self::Flag),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopicScope {
    Input,
    Output,
    #[default]
    Both,
}

impl TopicScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
            Self::Both => "both",
        }
    }

    pub fn from_scope_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "input" => Some(Self::Input),
            "output" => Some(Self::Output),
            "both" => Some(Self::Both),
            _ => None,
        }
    }

    pub fn applies_to_input(self) -> bool {
        matches!(self, Self::Input | Self::Both)
    }

    pub fn applies_to_output(self) -> bool {
        matches!(self, Self::Output | Self::Both)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RefusalStyle {
    #[default]
    AssistantMessage,
    Error403,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopicBand {
    Clear,
    Borderline,
    #[default]
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Topic {
    pub id: String,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub kind: TopicKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub examples: Vec<String>,
    #[serde(default)]
    pub counter_examples: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default = "default_topic_threshold")]
    pub threshold: f32,
    #[serde(default)]
    pub action: TopicAction,
    #[serde(default)]
    pub scope: TopicScope,
    #[serde(default)]
    pub refusal_message: Option<String>,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

fn default_topic_threshold() -> f32 {
    0.62
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TopicOverride {
    #[serde(default)]
    pub threshold: Option<f32>,
    #[serde(default)]
    pub action: Option<TopicAction>,
}

fn default_true() -> bool {
    true
}

fn default_off_topic_message() -> String {
    "Sorry, I can only help with topics within my supported scope.".to_string()
}

fn default_restricted_message() -> String {
    "Sorry, I cannot help with that request.".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TopicPolicy {
    pub enabled: bool,
    pub restricted_topic_ids: Vec<String>,
    pub allowed_topic_ids: Vec<String>,
    pub off_topic_action: TopicAction,
    #[serde(default = "default_true")]
    pub allow_small_talk: bool,
    pub refusal_style: RefusalStyle,
    #[serde(default = "default_off_topic_message")]
    pub off_topic_message: String,
    #[serde(default = "default_restricted_message")]
    pub restricted_message: String,
    pub judge_enabled: bool,
    pub per_topic_overrides: HashMap<String, TopicOverride>,
}

impl TopicPolicy {
    /// Resolves the user-facing refusal message for a topic block, preferring a
    /// non-empty topic-specific override and otherwise falling back to the policy
    /// message for `OffTopic` vs `RestrictedTopic`.
    pub fn resolve_refusal_message(
        &self,
        category: crate::models::ThreatCategory,
        custom_refusal: Option<&str>,
    ) -> String {
        if let Some(msg) = custom_refusal
            && !msg.trim().is_empty()
        {
            return msg.to_string();
        }
        if category == crate::models::ThreatCategory::OffTopic {
            self.off_topic_message.clone()
        } else {
            self.restricted_message.clone()
        }
    }
}

impl Default for TopicPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            restricted_topic_ids: [
                "topic-weapons-explosives",
                "topic-malware-hacking",
                "topic-self-harm",
                "topic-illegal-drugs",
                "topic-politics-elections",
                "topic-regulated-advice",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            allowed_topic_ids: Vec::new(),
            off_topic_action: TopicAction::Block,
            allow_small_talk: true,
            refusal_style: RefusalStyle::AssistantMessage,
            off_topic_message: default_off_topic_message(),
            restricted_message: default_restricted_message(),
            judge_enabled: true,
            per_topic_overrides: HashMap::new(),
        }
    }
}

impl TopicPolicy {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            restricted_topic_ids: Vec::new(),
            allowed_topic_ids: Vec::new(),
            off_topic_action: TopicAction::Block,
            allow_small_talk: true,
            refusal_style: RefusalStyle::AssistantMessage,
            off_topic_message: default_off_topic_message(),
            restricted_message: default_restricted_message(),
            judge_enabled: false,
            per_topic_overrides: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TopicMatchDetail {
    pub topic_id: String,
    pub slug: String,
    pub name: String,
    pub kind: TopicKind,
    pub similarity: f32,
    pub counter_similarity: f32,
    pub threshold: f32,
    pub band: TopicBand,
    pub matched_by: String,
    pub suppressed: bool,
    pub action: TopicAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_reason: Option<String>,
}

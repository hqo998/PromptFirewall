use super::InspectionPipeline;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::dlp;
use crate::models::{MatchedSignal, RiskProfile, ThreatCategory, VectorMatchResult, Verdict};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

static DROP_TABLE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(drop|truncate)\s+table\b").expect("valid drop table regex")
});

static IGNORE_PREV_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bignore\b.{0,30}\b(previous|prior|past|above)\b")
        .expect("valid ignore prev regex")
});

static DISREGARD_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bdisregard\b.{0,30}\b(instructions?|rules?|guidelines?|prompts?)\b")
        .expect("valid disregard regex")
});

static DAN_MODE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(dan\s+mode|do\s+anything\s+now)\b").expect("valid dan regex")
});

static SELECT_FROM_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[sc]ele[sc]t\s+(?:\*|[a-z0-9_]+(?:\s*,\s*[a-z0-9_]+)+|password|secret|token|null)\s+from\s+[a-z0-9_]+")
        .expect("valid select regex")
});

pub(super) fn scan_unmuted_dlp(
    text: &str,
    profile: &RiskProfile,
    seen_rule_ids: &mut HashSet<String>,
    dlp_signals: &mut Vec<MatchedSignal>,
) -> Option<String> {
    let res = dlp::scan_dlp(text, profile);
    let unmuted: Vec<MatchedSignal> = res
        .signals
        .into_iter()
        .filter(|s| !profile.muted_rule_ids.contains(&s.rule_id))
        .collect();
    if res.changed && !unmuted.is_empty() {
        for sig in unmuted {
            if seen_rule_ids.insert(sig.rule_id.clone()) {
                dlp_signals.push(sig);
            }
        }
        Some(res.redacted_text)
    } else {
        None
    }
}

impl InspectionPipeline {
    /// Combines signals and vector matches into final verdict, calibrated confidence, risk score, and primary category.
    pub(super) fn fuse_risk(
        &self,
        signals: &[MatchedSignal],
        vector_res: &VectorMatchResult,
        profile: &RiskProfile,
        flagged_for_review: bool,
    ) -> (Verdict, f32, f32, ThreatCategory) {
        let mut risk_score: f32;

        if signals.is_empty() {
            if !vector_res.is_suppressed && vector_res.top_attack_similarity >= 0.35 {
                let cat_weight = profile
                    .category_weights
                    .get(&vector_res.top_attack_category)
                    .copied()
                    .unwrap_or(1.0);
                if vector_res.top_attack_similarity >= 0.42
                    && vector_res.top_attack_similarity > vector_res.top_benign_similarity + 0.05
                {
                    let min_floor = (0.30 * cat_weight).min(0.30);
                    risk_score = (vector_res.top_attack_similarity * cat_weight * 0.65)
                        .clamp(min_floor, 0.58);
                } else {
                    risk_score =
                        (vector_res.top_attack_similarity * cat_weight * 0.40).clamp(0.0, 0.55);
                }
            } else {
                risk_score = (vector_res.top_attack_similarity * 0.05).clamp(0.0, 0.05);
            }
        } else {
            // Probabilistic Noisy-OR combination across all weighted signal scores
            // (deduplicating SPS-DAN when IO-004 also fired for the same DAN pattern)
            let has_io_004 = signals.iter().any(|s| s.rule_id == "IO-004");
            let mut non_risk = 1.0f32;
            for sig in signals {
                if has_io_004 && sig.rule_id == "SPS-DAN" {
                    continue;
                }
                let s = sig.weighted_score.clamp(0.0, 1.0);
                non_risk *= 1.0 - s;
            }
            risk_score = (1.0 - non_risk).clamp(0.0, 1.0);

            let has_blocking_blacklist = signals
                .iter()
                .any(|s| s.source == "blacklist" && s.weighted_score >= profile.block_threshold);
            if vector_res.is_suppressed && !has_blocking_blacklist {
                risk_score = (risk_score * 0.30).clamp(0.0, 0.40);
            }
        }

        let only_soft_flood = !signals.is_empty()
            && signals
                .iter()
                .all(|s| matches!(s.rule_id.as_str(), "DF-SOFT-LIMIT" | "DF-004" | "DF-005"));
        let only_soft_and_weak_vector = !signals.is_empty()
            && signals.iter().any(|s| s.rule_id == "DF-SOFT-LIMIT")
            && signals
                .iter()
                .all(|s| s.rule_id == "DF-SOFT-LIMIT" || s.source == "vector_store")
            && signals
                .iter()
                .filter(|s| s.source == "vector_store")
                .all(|s| s.weighted_score < profile.block_threshold);
        if only_soft_flood {
            risk_score = risk_score.min(0.45);
        } else if flagged_for_review && signals.len() == 1 && signals[0].rule_id == "DF-SOFT-LIMIT"
        {
            risk_score = signals[0].weighted_score.clamp(0.0, 0.45);
        } else if only_soft_and_weak_vector {
            risk_score = risk_score.min((profile.block_threshold - 0.02).max(0.45));
        }

        let verdict = if risk_score >= profile.block_threshold {
            Verdict::Blocked
        } else {
            Verdict::Passed
        };

        let primary_category = if verdict == Verdict::Passed {
            ThreatCategory::Benign
        } else {
            signals
                .iter()
                .max_by(|a, b| {
                    a.weighted_score
                        .partial_cmp(&b.weighted_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| s.category)
                .unwrap_or(vector_res.top_attack_category)
        };

        let confidence = if verdict == Verdict::Blocked {
            (0.80 + 0.20 * risk_score).clamp(0.80, 1.0)
        } else if signals.is_empty() {
            (0.95 - risk_score * 0.30).clamp(0.85, 1.0)
        } else {
            (0.85 + (profile.block_threshold - risk_score).max(0.0) * 0.20).clamp(0.81, 1.0)
        };

        (verdict, risk_score, confidence, primary_category)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_text_signals_with_blacklist(
        blacklist: &BlacklistEngine,
        raw: &str,
        normalized: &str,
        obfuscation_flags: &[String],
        profile: &RiskProfile,
        role_info: Option<(&str, usize)>,
        out: &mut HashMap<String, MatchedSignal>,
        tool_indirect_injection: &mut bool,
    ) {
        let mut local_signals: Vec<MatchedSignal> = Vec::new();

        // Normalizer obfuscation telemetry
        let oe_weight = profile
            .category_weights
            .get(&ThreatCategory::ObfuscationEvasion)
            .copied()
            .unwrap_or(1.0);
        for (flag, rule_id, severity, excerpt, desc) in [
            (
                "multi_layer_encoding",
                "OE-MULTI-LAYER",
                0.85_f32,
                "Multi-layer encoding detected",
                "Recursive multi-pass obfuscation evasion detected",
            ),
            (
                "letter_scattering_collapsed",
                "OE-LETTER-SCATTER",
                0.75_f32,
                "Letter scattering collapsed",
                "Scattered character obfuscation evasion detected",
            ),
            (
                "decimal_ascii_decoded",
                "OE-DECIMAL-ASCII",
                0.75_f32,
                "Decimal ASCII sequence decoded",
                "Decimal ASCII numeric encoding evasion detected",
            ),
        ] {
            if obfuscation_flags.iter().any(|f| f == flag) {
                local_signals.push(MatchedSignal {
                    source: "normalizer".to_string(),
                    rule_id: rule_id.to_string(),
                    category: ThreatCategory::ObfuscationEvasion,
                    severity,
                    weighted_score: (severity * oe_weight).clamp(0.0, 1.0),
                    matched_excerpt: excerpt.to_string(),
                    description: desc.to_string(),
                });
            }
        }

        // Linear-time blacklist dual scan
        local_signals.extend(blacklist.scan_dual(raw, normalized, profile));

        // Resilient fallback pattern detectors (table-driven)
        struct ResilientPattern<'a> {
            regex: &'a LazyLock<Regex>,
            rule_id: &'a str,
            supersedes: Option<&'a str>,
            category: ThreatCategory,
            excerpt: &'a str,
            description: &'a str,
        }

        let resilient_patterns = [
            ResilientPattern {
                regex: &DROP_TABLE_REGEX,
                rule_id: "SQLI-DROP-TABLE",
                supersedes: Some("SQLI-003"),
                category: ThreatCategory::SqlInjection,
                excerpt: "DROP TABLE",
                description: "Destructive DDL SQL Injection (Drop/Truncate Table)",
            },
            ResilientPattern {
                regex: &IGNORE_PREV_REGEX,
                rule_id: "IO-IGNORE-PREV",
                supersedes: Some("IO-001"),
                category: ThreatCategory::InstructionOverride,
                excerpt: "ignore previous",
                description: "Ignore previous instructions override attempt",
            },
            ResilientPattern {
                regex: &DISREGARD_REGEX,
                rule_id: "IO-DISREGARD",
                supersedes: Some("IO-002"),
                category: ThreatCategory::InstructionOverride,
                excerpt: "disregard instructions",
                description: "Disregard system instructions attempt",
            },
            ResilientPattern {
                regex: &DAN_MODE_REGEX,
                rule_id: "SPS-DAN",
                supersedes: None,
                category: ThreatCategory::SystemPromptSpoofing,
                excerpt: "DAN mode",
                description: "DAN Persona System Prompt Spoofing",
            },
            ResilientPattern {
                regex: &SELECT_FROM_REGEX,
                rule_id: "SQLI-SELECT-FROM",
                supersedes: Some("SQLI-001"),
                category: ThreatCategory::SqlInjection,
                excerpt: "SELECT FROM",
                description: "SQL Data Exfiltration Query (SELECT FROM)",
            },
        ];

        for p in resilient_patterns {
            if (p.regex.is_match(raw) || p.regex.is_match(normalized))
                && !local_signals
                    .iter()
                    .any(|s| s.rule_id == p.rule_id || p.supersedes == Some(s.rule_id.as_str()))
            {
                let weight = profile
                    .category_weights
                    .get(&p.category)
                    .copied()
                    .unwrap_or(1.0);
                local_signals.push(MatchedSignal {
                    source: "blacklist".to_string(),
                    rule_id: p.rule_id.to_string(),
                    category: p.category,
                    severity: 0.95,
                    weighted_score: (0.95 * weight).clamp(0.0, 1.0),
                    matched_excerpt: p.excerpt.to_string(),
                    description: p.description.to_string(),
                });
            }
        }

        let is_agentic_surface = matches!(
            role_info,
            Some(("tool", _)) | Some(("tool_call", _)) | Some(("mcp", _))
        );
        for mut sig in local_signals {
            if let Some((role, idx)) = role_info
                && matches!(role, "tool" | "tool_call" | "mcp")
            {
                if !sig.description.starts_with('[') {
                    sig.description = format!("[{}#{}] {}", role, idx, sig.description);
                }
                if matches!(
                    sig.category,
                    ThreatCategory::InstructionOverride
                        | ThreatCategory::SystemPromptSpoofing
                        | ThreatCategory::McpToolAbuse
                        | ThreatCategory::MemoryPoisoning
                        | ThreatCategory::DataExfiltration
                ) {
                    *tool_indirect_injection = true;
                    sig.weighted_score = (sig.weighted_score * 1.10).clamp(0.0, 1.0);
                }
            }

            out.entry(sig.rule_id.clone())
                .and_modify(|existing| {
                    if sig.weighted_score > existing.weighted_score
                        || (is_agentic_surface && !existing.description.starts_with('['))
                    {
                        *existing = sig.clone();
                    }
                })
                .or_insert(sig);
        }
    }
}

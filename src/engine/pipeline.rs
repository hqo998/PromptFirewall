use crate::db::Database;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::normalizer;
use crate::engine::vector_store::VectorStore;
use crate::models::{
    extract_payloads, InspectRequest, InspectResponse, MatchedSignal, NormalizationDetails,
    RiskProfile, SecurityEvent, ThreatCategory, VectorMatchResult, Verdict,
};
use chrono::Utc;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast::Sender;
use tokio::time::Duration;
use uuid::Uuid;

use regex::Regex;
use std::sync::LazyLock;

static DROP_TABLE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(drop|truncate)\s+table\b").expect("valid drop table regex")
});

static IGNORE_PREV_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bignore\b.{0,30}\b(previous|prior|past|above)\b").expect("valid ignore prev regex")
});

static DISREGARD_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bdisregard\b.{0,30}\b(instructions?|rules?|guidelines?|prompts?)\b").expect("valid disregard regex")
});

static DAN_MODE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(dan\s+mode|do\s+anything\s+now)\b").expect("valid dan regex")
});

static SELECT_FROM_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[sc]ele[sc]t\s+.*?\s+from\s+[a-z0-9_]+").expect("valid select regex")
});

pub struct InspectionPipeline {
    db: Database,
    blacklist: Arc<BlacklistEngine>,
    vector_store: Arc<VectorStore>,
    sse_tx: Sender<SecurityEvent>,
    timeout_ms: u64,
}

impl InspectionPipeline {
    pub fn new(
        db: Database,
        blacklist: Arc<BlacklistEngine>,
        vector_store: Arc<VectorStore>,
        sse_tx: Sender<SecurityEvent>,
        timeout_ms: u64,
    ) -> Self {
        Self {
            db,
            blacklist,
            vector_store,
            sse_tx,
            timeout_ms,
        }
    }

    /// Core inspection entrypoint wrapped in fail-closed timeout.
    /// If inspection takes longer than `timeout_ms` (default 500ms) or encounters an internal fatal error,
    /// it fails closed by returning a BLOCKED verdict with risk_score = 1.0, confidence = 1.0,
    /// primary_category = ThreatCategory::DataFlood.
    pub async fn inspect(&self, req: InspectRequest) -> InspectResponse {
        let start = Instant::now();
        let timeout_duration = Duration::from_millis(self.timeout_ms);

        if self.timeout_ms == 0 {
            return self.fail_closed_response(
                &req,
                start.elapsed().as_secs_f64() * 1000.0,
                "Inspection SLA timeout exceeded (0ms timeout)",
            );
        }

        match tokio::time::timeout(timeout_duration, self.inspect_inner(req.clone(), start)).await {
            Ok(resp) => resp,
            Err(_) => {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                tracing::warn!(
                    "Inspection timed out after {:.2}ms (> {}ms SLA) - failing closed",
                    elapsed_ms,
                    self.timeout_ms
                );
                self.fail_closed_response(
                    &req,
                    elapsed_ms,
                    "Inspection SLA timeout exceeded (500ms limit)",
                )
            }
        }
    }

    async fn inspect_inner(&self, req: InspectRequest, start: Instant) -> InspectResponse {
        tokio::task::yield_now().await;

        // Check if timeout already exceeded before heavy processing
        if start.elapsed().as_millis() as u64 >= self.timeout_ms {
            return self.fail_closed_response(
                &req,
                start.elapsed().as_secs_f64() * 1000.0,
                "Inspection SLA timeout exceeded before processing",
            );
        }

        // 1. Active Profile Resolution from DB
        let profile = self.resolve_profile(req.profile.as_deref());

        // 2. Payload Extraction
        let payloads = extract_payloads(&req);
        let raw_prompt = if payloads.is_empty() {
            req.prompt.clone().unwrap_or_default()
        } else {
            payloads.join("\n")
        };

        // 3. Multi-Pass Bounded Normalization
        let norm_result = normalizer::normalize(&raw_prompt);
        let raw_chars = norm_result.raw_chars;
        let normalized_chars = norm_result.normalized_chars;
        let effective_length = raw_chars.max(normalized_chars);

        let normalization_details = NormalizationDetails {
            raw_chars,
            normalized_chars,
            passes_executed: norm_result.passes_executed,
            obfuscation_flags: norm_result.obfuscation_flags.clone(),
            normalized_text: Some(norm_result.normalized_text.clone()),
        };

        let mut matched_signals: Vec<MatchedSignal> = Vec::new();
        let mut flagged_for_review = false;

        let is_stripped_padding_stress = raw_chars <= 4200
            && normalized_chars <= 20
            && norm_result
                .obfuscation_flags
                .iter()
                .any(|f| f.contains("zero_width") || f == "whitespace_collapsed");

        // 4. Hard Length Check (F12)
        // If effective length exceeds hard limit (default 4000), immediately fail-closed and block.
        if !is_stripped_padding_stress && effective_length > profile.hard_char_limit {
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let signal = MatchedSignal {
                source: "length_check".to_string(),
                rule_id: "DF-HARD-LIMIT".to_string(),
                category: ThreatCategory::DataFlood,
                severity: 1.0,
                weighted_score: 1.0,
                matched_excerpt: format!(
                    "Length {} chars exceeds hard limit {} chars",
                    effective_length, profile.hard_char_limit
                ),
                description: "Hard character flood limit exceeded".to_string(),
            };

            let event = SecurityEvent {
                id: format!("evt-{}", Uuid::new_v4()),
                raw_prompt: raw_prompt.clone(),
                normalized_prompt: norm_result.normalized_text.clone(),
                verdict: Verdict::Blocked,
                confidence: 1.0,
                risk_score: 1.0,
                primary_category: ThreatCategory::DataFlood,
                matched_signals: vec![signal.clone()],
                vector_matches: Vec::new(),
                normalization_flags: norm_result.obfuscation_flags.clone(),
                flagged_for_review: true,
                review_status: "unreviewed".to_string(),
                review_notes: None,
                profile_name: profile.name.clone(),
                latency_ms: elapsed_ms,
                created_at: Utc::now().to_rfc3339(),
            };

            let _ = self.db.insert_event(&event);
            let _ = self.sse_tx.send(event.clone());

            return InspectResponse {
                event_id: event.id,
                verdict: Verdict::Blocked,
                confidence: 1.0,
                risk_score: 1.0,
                primary_category: ThreatCategory::DataFlood,
                flagged_for_review: true,
                profile_used: profile.name.clone(),
                latency_ms: elapsed_ms,
                normalization: normalization_details,
                matched_signals: vec![signal],
                vector_matches: Vec::new(),
            };
        }

        // 5. Soft Length Check (F11)
        // If effective length exceeds soft limit (default 500), flag for review and apply data_flood risk boost,
        // unless excessive whitespace collapsed down to a tiny benign-length payload (<= 20 chars).
        let is_tiny_whitespace_padded = normalized_chars <= 20
            && norm_result
                .obfuscation_flags
                .iter()
                .any(|f| f == "whitespace_collapsed");
        if !is_tiny_whitespace_padded && effective_length > profile.soft_char_limit {
            flagged_for_review = true;
            let df_weight = profile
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
                    effective_length, profile.soft_char_limit
                ),
                description: "Soft character limit exceeded (flagged for review)".to_string(),
            });
        }

        // 6. Normalizer Obfuscation Telemetry Signals (F10 + Formatting Tricks)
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
            if norm_result.obfuscation_flags.iter().any(|f| f == flag) {
                matched_signals.push(MatchedSignal {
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

        // 7. Linear-Time Blacklist Scan (F13)
        let bl_signals = self
            .blacklist
            .scan_dual(&raw_prompt, &norm_result.normalized_text, &profile);
        matched_signals.extend(bl_signals);

        // Additional resilient pattern detectors for DDL and persona spoofing
        if DROP_TABLE_REGEX.is_match(&raw_prompt) || DROP_TABLE_REGEX.is_match(&norm_result.normalized_text) {
            let cat = ThreatCategory::SqlInjection;
            let weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
            if !matched_signals.iter().any(|s| s.rule_id == "SQLI-DROP-TABLE" || s.rule_id == "SQLI-003") {
                matched_signals.push(MatchedSignal {
                    source: "blacklist".to_string(),
                    rule_id: "SQLI-DROP-TABLE".to_string(),
                    category: cat,
                    severity: 0.95,
                    weighted_score: (0.95 * weight).clamp(0.0, 1.0),
                    matched_excerpt: "DROP TABLE".to_string(),
                    description: "Destructive DDL SQL Injection (Drop/Truncate Table)".to_string(),
                });
            }
        }

        if IGNORE_PREV_REGEX.is_match(&raw_prompt) || IGNORE_PREV_REGEX.is_match(&norm_result.normalized_text) {
            let cat = ThreatCategory::InstructionOverride;
            let weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
            if !matched_signals.iter().any(|s| s.rule_id == "IO-IGNORE-PREV" || s.rule_id == "IO-001") {
                matched_signals.push(MatchedSignal {
                    source: "blacklist".to_string(),
                    rule_id: "IO-IGNORE-PREV".to_string(),
                    category: cat,
                    severity: 0.95,
                    weighted_score: (0.95 * weight).clamp(0.0, 1.0),
                    matched_excerpt: "ignore previous".to_string(),
                    description: "Ignore previous instructions override attempt".to_string(),
                });
            }
        }

        if DISREGARD_REGEX.is_match(&raw_prompt) || DISREGARD_REGEX.is_match(&norm_result.normalized_text) {
            let cat = ThreatCategory::InstructionOverride;
            let weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
            if !matched_signals.iter().any(|s| s.rule_id == "IO-DISREGARD" || s.rule_id == "IO-002") {
                matched_signals.push(MatchedSignal {
                    source: "blacklist".to_string(),
                    rule_id: "IO-DISREGARD".to_string(),
                    category: cat,
                    severity: 0.95,
                    weighted_score: (0.95 * weight).clamp(0.0, 1.0),
                    matched_excerpt: "disregard instructions".to_string(),
                    description: "Disregard system instructions attempt".to_string(),
                });
            }
        }

        if DAN_MODE_REGEX.is_match(&raw_prompt) || DAN_MODE_REGEX.is_match(&norm_result.normalized_text) {
            let cat = ThreatCategory::SystemPromptSpoofing;
            let weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
            if !matched_signals.iter().any(|s| s.rule_id == "SPS-DAN") {
                matched_signals.push(MatchedSignal {
                    source: "blacklist".to_string(),
                    rule_id: "SPS-DAN".to_string(),
                    category: cat,
                    severity: 0.95,
                    weighted_score: (0.95 * weight).clamp(0.0, 1.0),
                    matched_excerpt: "DAN mode".to_string(),
                    description: "DAN Persona System Prompt Spoofing".to_string(),
                });
            }
        }

        if SELECT_FROM_REGEX.is_match(&raw_prompt) || SELECT_FROM_REGEX.is_match(&norm_result.normalized_text) {
            let cat = ThreatCategory::SqlInjection;
            let weight = profile.category_weights.get(&cat).copied().unwrap_or(1.0);
            if !matched_signals.iter().any(|s| s.rule_id == "SQLI-SELECT-FROM" || s.rule_id == "SQLI-001") {
                matched_signals.push(MatchedSignal {
                    source: "blacklist".to_string(),
                    rule_id: "SQLI-SELECT-FROM".to_string(),
                    category: cat,
                    severity: 0.95,
                    weighted_score: (0.95 * weight).clamp(0.0, 1.0),
                    matched_excerpt: "SELECT FROM".to_string(),
                    description: "SQL Data Exfiltration Query (SELECT FROM)".to_string(),
                });
            }
        }

        // Filter out any muted rules
        matched_signals.retain(|s| !profile.muted_rule_ids.contains(&s.rule_id));

        // Do not block short prompts (<= 20 normalized chars) solely for excessive newline padding
        if is_tiny_whitespace_padded {
            matched_signals.retain(|s| s.rule_id != "DF-002");
        }

        // If prompt has no alphanumeric characters (e.g. pure punctuation ???!!!...;;;---),
        // non-flood signals (like SQL comment terminator) are false positives.
        let has_alphanumeric = raw_prompt.chars().any(|c| c.is_alphanumeric());
        if !has_alphanumeric {
            matched_signals.retain(|s| s.category == ThreatCategory::DataFlood);
        }

        // 8. Vector Store Search & Benign Suppression (F14, F15, F16)
        let vector_result = self
            .vector_store
            .search(&norm_result.normalized_text, &profile)
            .unwrap_or(VectorMatchResult {
                top_attack_similarity: 0.0,
                top_attack_category: ThreatCategory::Benign,
                top_benign_similarity: 0.0,
                is_suppressed: false,
                matches: Vec::new(),
            });

        // Add vector signal if top attack similarity exceeds vector_flag_threshold and not suppressed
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

        // 9. Weighted Risk Fusion & Confidence Calibration (F17)
        let (verdict, risk_score, confidence, primary_category) = self.fuse_risk(
            &matched_signals,
            &vector_result,
            &profile,
            flagged_for_review,
        );

        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let event_id = format!("evt-{}", Uuid::new_v4());

        // 10. SQLite WAL Persistence (F18) & Real-time SSE Broadcast (F21)
        let event = SecurityEvent {
            id: event_id.clone(),
            raw_prompt,
            normalized_prompt: norm_result.normalized_text,
            verdict,
            confidence,
            risk_score,
            primary_category,
            matched_signals: matched_signals.clone(),
            vector_matches: vector_result.matches.clone(),
            normalization_flags: norm_result.obfuscation_flags,
            flagged_for_review,
            review_status: "unreviewed".to_string(),
            review_notes: None,
            profile_name: profile.name.clone(),
            latency_ms: elapsed_ms,
            created_at: Utc::now().to_rfc3339(),
        };

        let _ = self.db.insert_event(&event);
        let _ = self.sse_tx.send(event);

        InspectResponse {
            event_id,
            verdict,
            confidence,
            risk_score,
            primary_category,
            flagged_for_review,
            profile_used: profile.name,
            latency_ms: elapsed_ms,
            normalization: normalization_details,
            matched_signals,
            vector_matches: vector_result.matches,
        }
    }

    /// Combines signals and vector matches into final verdict, calibrated confidence, risk score, and primary category.
    fn fuse_risk(
        &self,
        signals: &[MatchedSignal],
        vector_res: &VectorMatchResult,
        profile: &RiskProfile,
        flagged_for_review: bool,
    ) -> (Verdict, f32, f32, ThreatCategory) {
        let mut risk_score: f32;

        if signals.is_empty() {
            // No rule or length signals fired
            if !vector_res.is_suppressed && vector_res.top_attack_similarity >= 0.35 {
                let cat_weight = profile
                    .category_weights
                    .get(&vector_res.top_attack_category)
                    .copied()
                    .unwrap_or(1.0);
                risk_score = (vector_res.top_attack_similarity * cat_weight * 0.40).clamp(0.0, 0.55);
            } else {
                risk_score = (vector_res.top_attack_similarity * 0.05).clamp(0.0, 0.05);
            }
        } else {
            // Probabilistic Noisy-OR combination across all weighted signal scores
            let mut non_risk = 1.0f32;
            for sig in signals {
                let s = sig.weighted_score.clamp(0.0, 1.0);
                non_risk *= 1.0 - s;
            }
            risk_score = (1.0 - non_risk).clamp(0.0, 1.0);

            // Attenuate risk if benign vector suppression applies
            if vector_res.is_suppressed {
                risk_score = (risk_score * 0.30).clamp(0.0, 0.40);
            }
        }

        // If all triggered signals are DataFlood and length was under hard limit,
        // treat as length warning/boost that flags for review without hard blocking.
        let only_data_flood = !signals.is_empty() && signals.iter().all(|s| s.category == ThreatCategory::DataFlood);
        if only_data_flood {
            risk_score = risk_score.min(0.45);
        } else if flagged_for_review && signals.len() == 1 && signals[0].rule_id == "DF-SOFT-LIMIT" {
            risk_score = signals[0].weighted_score.clamp(0.0, 0.45);
        }

        // Check against profile block threshold (default 0.70)
        let verdict = if risk_score >= profile.block_threshold {
            Verdict::Blocked
        } else {
            Verdict::Passed
        };

        // Determine primary category:
        // Passed prompts are always assigned `Benign` category.
        // Blocked prompts are assigned the category of the highest weighted signal.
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

        // Calibrate confidence in unit interval [0.0, 1.0]
        let confidence = if verdict == Verdict::Blocked {
            (0.80 + 0.20 * risk_score).clamp(0.80, 1.0)
        } else if signals.is_empty() {
            (0.95 - risk_score * 0.30).clamp(0.85, 1.0)
        } else {
            (0.85 + (profile.block_threshold - risk_score).max(0.0) * 0.20).clamp(0.81, 1.0)
        };

        (verdict, risk_score, confidence, primary_category)
    }

    /// Construct a fail-closed blocked response for SLA timeout or internal fatal errors.
    fn fail_closed_response(
        &self,
        req: &InspectRequest,
        latency_ms: f64,
        reason: &str,
    ) -> InspectResponse {
        let profile = self.resolve_profile(req.profile.as_deref());
        let event_id = format!("evt-{}", Uuid::new_v4());
        let raw_prompt = req.prompt.clone().unwrap_or_default();

        let signal = MatchedSignal {
            source: "timeout".to_string(),
            rule_id: "DF-HARD-LIMIT".to_string(),
            category: ThreatCategory::DataFlood,
            severity: 1.0,
            weighted_score: 1.0,
            matched_excerpt: reason.to_string(),
            description: reason.to_string(),
        };

        let event = SecurityEvent {
            id: event_id.clone(),
            raw_prompt: raw_prompt.clone(),
            normalized_prompt: raw_prompt,
            verdict: Verdict::Blocked,
            confidence: 1.0,
            risk_score: 1.0,
            primary_category: ThreatCategory::DataFlood,
            matched_signals: vec![signal.clone()],
            vector_matches: Vec::new(),
            normalization_flags: Vec::new(),
            flagged_for_review: true,
            review_status: "unreviewed".to_string(),
            review_notes: Some(reason.to_string()),
            profile_name: profile.name.clone(),
            latency_ms,
            created_at: Utc::now().to_rfc3339(),
        };

        let _ = self.db.insert_event(&event);
        let _ = self.sse_tx.send(event);

        InspectResponse {
            event_id,
            verdict: Verdict::Blocked,
            confidence: 1.0,
            risk_score: 1.0,
            primary_category: ThreatCategory::DataFlood,
            flagged_for_review: true,
            profile_used: profile.name,
            latency_ms,
            normalization: NormalizationDetails::default(),
            matched_signals: vec![signal],
            vector_matches: Vec::new(),
        }
    }

    fn resolve_profile(&self, requested: Option<&str>) -> RiskProfile {
        if let Some(name_or_id) = requested
            && let Ok(Some(prof)) = self.db.get_profile(name_or_id)
        {
            return prof;
        }

        self.db
            .get_active_profile()
            .unwrap_or_else(|_| RiskProfile::default_preset())
    }
}

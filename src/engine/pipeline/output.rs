use super::InspectionPipeline;
use crate::engine::dlp;
use crate::models::{
    DlpMode, MatchedSignal, OutputInspectRequest, OutputInspectResponse, RiskProfile,
    ThreatCategory, Verdict,
};
use std::time::Instant;
use uuid::Uuid;

impl InspectionPipeline {
    /// Inspects LLM/assistant output text for DLP secrets/PII, canary or system-prompt leaks,
    /// dangerous XSS links/scripts, and secret-bearing exfiltration URLs.
    pub async fn inspect_output(&self, req: OutputInspectRequest) -> OutputInspectResponse {
        let start = Instant::now();
        let profile = RiskProfile::from_name(req.profile.as_deref());
        let guards_off = profile.is_guards_off();
        let effective_dlp_mode = req.dlp_mode.unwrap_or(profile.dlp_mode);
        let run_dlp = effective_dlp_mode != DlpMode::Off;

        let (dlp_res, mut guard_signals) = dlp::scan_output_guards(
            &req.text,
            &profile,
            run_dlp,
            req.system_prompt.as_deref(),
            req.canary_tokens.as_deref(),
        );
        guard_signals.retain(|s| !profile.muted_rule_ids.contains(&s.rule_id));

        let dlp_signals: Vec<MatchedSignal> = dlp_res
            .signals
            .into_iter()
            .filter(|s| !profile.muted_rule_ids.contains(&s.rule_id))
            .collect();

        let has_hard_output_threat = !guard_signals.is_empty();
        let has_dlp = dlp_res.changed && !dlp_signals.is_empty();

        let mut all_signals = guard_signals;
        all_signals.extend(dlp_signals);

        let max_severity = all_signals
            .iter()
            .map(|s| s.weighted_score)
            .fold(0.0_f32, f32::max);

        let flagged_for_review = !all_signals.is_empty();
        let mut redacted_text: Option<String> = None;

        let (verdict, primary_category) = if guards_off {
            (Verdict::Passed, ThreatCategory::Benign)
        } else if has_hard_output_threat {
            let top_cat = all_signals
                .iter()
                .max_by(|a, b| {
                    a.weighted_score
                        .partial_cmp(&b.weighted_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| s.category)
                .unwrap_or(ThreatCategory::DataExfiltration);
            (Verdict::Blocked, top_cat)
        } else if has_dlp {
            match effective_dlp_mode {
                DlpMode::Block => (Verdict::Blocked, ThreatCategory::PiiSecrets),
                DlpMode::Redact => {
                    redacted_text = Some(dlp_res.redacted_text);
                    (Verdict::Redacted, ThreatCategory::PiiSecrets)
                }
                DlpMode::Flag | DlpMode::Off => (Verdict::Passed, ThreatCategory::Benign),
            }
        } else {
            (Verdict::Passed, ThreatCategory::Benign)
        };

        OutputInspectResponse {
            event_id: format!("evt-{}", Uuid::new_v4()),
            verdict,
            risk_score: max_severity,
            primary_category,
            flagged_for_review,
            profile_used: profile.name,
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
            redacted_text,
            matched_signals: all_signals,
        }
    }
}

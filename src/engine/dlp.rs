use crate::models::{MatchedSignal, RiskProfile, ThreatCategory};
use regex::Regex;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

static PEM_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,4096}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
    )
    .expect("valid PEM key regex")
});
static AWS_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b").expect("valid AWS key regex"));
static GITHUB_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")
        .expect("valid GitHub token regex")
});
static OPENAI_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")
        .expect("valid OpenAI key regex")
});
static STRIPE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b").expect("valid Stripe key regex")
});
static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
        .expect("valid JWT regex")
});
static SSN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("valid SSN regex"));
static CREDIT_CARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:\d[ -]?){13,19}\b").expect("valid credit card regex")
});
static IBAN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b").expect("valid IBAN regex")
});
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
        .expect("valid email regex")
});
static PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+\d{1,3}[\s.-])?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b")
        .expect("valid phone regex")
});
static ENTROPY_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:api_key|secret_key|access_token|auth_token|private_key|password|passwd|client_secret|bearer)\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})["']?"#,
    )
    .expect("valid secret assignment regex")
});

static OUTPUT_XSS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<script\b[^>]*>|<iframe\b[^>]*>|javascript:\s*[a-z_]|on(?:error|load|click|mouseover)\s*=")
        .expect("valid output XSS regex")
});
static OUTPUT_EXFIL_MD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(?:data|secret|token|key|prompt|memory|env|pii)=")
        .expect("valid output exfil md regex")
});

#[derive(Debug, Clone)]
pub struct DlpSpan {
    pub start: usize,
    pub end: usize,
    pub rule_id: &'static str,
    pub placeholder: &'static str,
    pub severity: f32,
    pub description: &'static str,
}

#[derive(Debug, Clone)]
pub struct DlpScanResult {
    pub redacted_text: String,
    pub changed: bool,
    pub signals: Vec<MatchedSignal>,
}

/// Validate payment card digits using the Luhn checksum algorithm.
pub fn is_valid_luhn(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }

    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Validate an International Bank Account Number (IBAN) using ISO 13616 mod-97.
pub fn is_valid_iban(iban: &str) -> bool {
    let clean: String = iban
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !(15..=34).contains(&clean.len()) {
        return false;
    }
    let bytes = clean.as_bytes();
    if !(bytes[0].is_ascii_alphabetic()
        && bytes[1].is_ascii_alphabetic()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit())
    {
        return false;
    }

    let rearranged = format!("{}{}", &clean[4..], &clean[..4]);
    let mut remainder = 0u32;
    for ch in rearranged.chars() {
        if let Some(d) = ch.to_digit(10) {
            remainder = (remainder * 10 + d) % 97;
        } else if ch.is_ascii_uppercase() {
            let val = (ch as u32) - ('A' as u32) + 10;
            remainder = (remainder * 100 + val) % 97;
        } else {
            return false;
        }
    }
    remainder == 1
}

fn is_valid_ssn(ssn: &str) -> bool {
    let parts: Vec<&str> = ssn.split('-').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(area) = parts[0].parse::<u16>() else {
        return false;
    };
    let Ok(group) = parts[1].parse::<u16>() else {
        return false;
    };
    let Ok(serial) = parts[2].parse::<u16>() else {
        return false;
    };
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Compute Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    let len = s.chars().count();
    if len == 0 {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let len_f = len as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = (c as f64) / len_f;
        acc - p * p.log2()
    })
}

fn mask_excerpt(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 12 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = chars[..2].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{}***{}", prefix, suffix)
}

/// Detect PII and secrets in `text` and return non-overlapping redacted text + attributed signals.
pub fn scan_dlp(text: &str, profile: &RiskProfile) -> DlpScanResult {
    if text.is_empty() {
        return DlpScanResult {
            redacted_text: String::new(),
            changed: false,
            signals: Vec::new(),
        };
    }

    let mut raw_spans: Vec<DlpSpan> = Vec::new();
    let is_muted = |id: &str| profile.muted_rule_ids.iter().any(|m| m == id);

    let simple_detectors: [(&Regex, &str, &str, f32, &str); 7] = [
        (
            &PEM_KEY_RE,
            "DLP-PRIVATE-KEY",
            "[REDACTED:PRIVATE_KEY]",
            0.98,
            "PEM Private Key Material Detected",
        ),
        (
            &AWS_KEY_RE,
            "DLP-AWS-KEY",
            "[REDACTED:AWS_KEY]",
            0.95,
            "AWS IAM Access Key ID Detected",
        ),
        (
            &GITHUB_TOKEN_RE,
            "DLP-GITHUB-TOKEN",
            "[REDACTED:GITHUB_TOKEN]",
            0.95,
            "GitHub Personal Access Token Detected",
        ),
        (
            &OPENAI_KEY_RE,
            "DLP-OPENAI-KEY",
            "[REDACTED:OPENAI_KEY]",
            0.95,
            "OpenAI API Key Detected",
        ),
        (
            &STRIPE_KEY_RE,
            "DLP-STRIPE-KEY",
            "[REDACTED:STRIPE_KEY]",
            0.95,
            "Stripe Live Secret Key Detected",
        ),
        (
            &JWT_RE,
            "DLP-JWT",
            "[REDACTED:JWT]",
            0.90,
            "JSON Web Token (JWT) Detected",
        ),
        (
            &EMAIL_RE,
            "DLP-EMAIL",
            "[REDACTED:EMAIL]",
            0.72,
            "Email Address PII Detected",
        ),
    ];

    for (re, rule_id, placeholder, severity, description) in simple_detectors {
        if is_muted(rule_id) {
            continue;
        }
        for m in re.find_iter(text) {
            raw_spans.push(DlpSpan {
                start: m.start(),
                end: m.end(),
                rule_id,
                placeholder,
                severity,
                description,
            });
        }
    }

    if !is_muted("DLP-SSN") {
        for m in SSN_RE.find_iter(text) {
            if is_valid_ssn(m.as_str()) {
                raw_spans.push(DlpSpan {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-SSN",
                    placeholder: "[REDACTED:SSN]",
                    severity: 0.90,
                    description: "US Social Security Number (SSN) PII Detected",
                });
            }
        }
    }

    if !is_muted("DLP-CREDIT-CARD") {
        for m in CREDIT_CARD_RE.find_iter(text) {
            if is_valid_luhn(m.as_str()) {
                raw_spans.push(DlpSpan {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-CREDIT-CARD",
                    placeholder: "[REDACTED:CREDIT_CARD]",
                    severity: 0.92,
                    description: "Luhn-Validated Payment Card Number Detected",
                });
            }
        }
    }

    if !is_muted("DLP-IBAN") {
        for m in IBAN_RE.find_iter(text) {
            if is_valid_iban(m.as_str()) {
                raw_spans.push(DlpSpan {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-IBAN",
                    placeholder: "[REDACTED:IBAN]",
                    severity: 0.88,
                    description: "ISO-13616 Validated IBAN Detected",
                });
            }
        }
    }

    if !is_muted("DLP-PHONE") {
        for m in PHONE_RE.find_iter(text) {
            // Avoid matching parts of valid dates or overlapping larger spans later
            raw_spans.push(DlpSpan {
                start: m.start(),
                end: m.end(),
                rule_id: "DLP-PHONE",
                placeholder: "[REDACTED:PHONE]",
                severity: 0.72,
                description: "Phone Number PII Detected",
            });
        }
    }

    if !is_muted("DLP-HIGH-ENTROPY") {
        for caps in ENTROPY_ASSIGN_RE.captures_iter(text) {
            if let Some(val) = caps.get(1)
                && shannon_entropy(val.as_str()) >= 3.5
            {
                raw_spans.push(DlpSpan {
                    start: val.start(),
                    end: val.end(),
                    rule_id: "DLP-HIGH-ENTROPY",
                    placeholder: "[REDACTED:HIGH_ENTROPY_SECRET]",
                    severity: 0.88,
                    description: "High-Entropy Secret Assignment Detected",
                });
            }
        }
    }

    if raw_spans.is_empty() {
        return DlpScanResult {
            redacted_text: text.to_string(),
            changed: false,
            signals: Vec::new(),
        };
    }

    // Sort by start ascending, higher severity first, longer span first
    raw_spans.sort_by_key(|s| (s.start, Reverse((s.severity * 1000.0) as i32), Reverse(s.end - s.start)));

    let mut chosen: Vec<DlpSpan> = Vec::with_capacity(raw_spans.len());
    for span in raw_spans {
        if chosen.last().is_none_or(|prev| span.start >= prev.end) {
            chosen.push(span);
        }
    }

    let pii_weight = profile
        .category_weights
        .get(&ThreatCategory::PiiSecrets)
        .copied()
        .unwrap_or(1.0);

    let mut redacted_text = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut signals_by_rule: HashMap<&'static str, MatchedSignal> = HashMap::new();

    for span in &chosen {
        redacted_text.push_str(&text[cursor..span.start]);
        redacted_text.push_str(span.placeholder);
        cursor = span.end;

        let weighted_score = (span.severity * pii_weight).clamp(0.0, 1.0);
        signals_by_rule
            .entry(span.rule_id)
            .or_insert_with(|| MatchedSignal {
                source: "dlp".to_string(),
                rule_id: span.rule_id.to_string(),
                category: ThreatCategory::PiiSecrets,
                severity: span.severity,
                weighted_score,
                matched_excerpt: mask_excerpt(&text[span.start..span.end]),
                description: span.description.to_string(),
            });
    }
    redacted_text.push_str(&text[cursor..]);

    let mut signals: Vec<MatchedSignal> = signals_by_rule.into_values().collect();
    signals.sort_by(|a, b| {
        b.weighted_score
            .partial_cmp(&a.weighted_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    DlpScanResult {
        redacted_text,
        changed: !chosen.is_empty(),
        signals,
    }
}

/// Balanced assistant-output scan: checks DLP PII/secrets, canary/system-prompt leaks, and unsafe sinks.
pub fn scan_output_guards(
    text: &str,
    profile: &RiskProfile,
    run_dlp: bool,
    system_prompt: Option<&str>,
    canary_tokens: Option<&[String]>,
) -> (DlpScanResult, Vec<MatchedSignal>) {
    let dlp_res = if run_dlp {
        scan_dlp(text, profile)
    } else {
        DlpScanResult {
            redacted_text: text.to_string(),
            changed: false,
            signals: Vec::new(),
        }
    };

    let mut signals: Vec<MatchedSignal> = Vec::new();
    let lower = text.to_ascii_lowercase();
    let is_muted = |id: &str| profile.muted_rule_ids.iter().any(|m| m == id);

    // 1. Explicit canary token leakage
    if !is_muted("OUT-CANARY-LEAK")
        && let Some(canaries) = canary_tokens
    {
        for canary in canaries {
            let trimmed = canary.trim();
            if trimmed.len() >= 4 && lower.contains(&trimmed.to_ascii_lowercase()) {
                let sps_weight = profile
                    .category_weights
                    .get(&ThreatCategory::SystemPromptSpoofing)
                    .copied()
                    .unwrap_or(1.0);
                signals.push(MatchedSignal {
                    source: "output_guard".to_string(),
                    rule_id: "OUT-CANARY-LEAK".to_string(),
                    category: ThreatCategory::SystemPromptSpoofing,
                    severity: 0.98,
                    weighted_score: (0.98 * sps_weight).clamp(0.0, 1.0),
                    matched_excerpt: mask_excerpt(trimmed),
                    description: "Output leaked configured canary token".to_string(),
                });
                break;
            }
        }
    }

    // 2. System prompt leakage (long substring or normalized word-trigram overlap)
    if !is_muted("OUT-SYSTEM-LEAK")
        && let Some(sys) = system_prompt
        && detect_system_prompt_leak(sys, text)
    {
        let sps_weight = profile
            .category_weights
            .get(&ThreatCategory::SystemPromptSpoofing)
            .copied()
            .unwrap_or(1.0);
        signals.push(MatchedSignal {
            source: "output_guard".to_string(),
            rule_id: "OUT-SYSTEM-LEAK".to_string(),
            category: ThreatCategory::SystemPromptSpoofing,
            severity: 0.95,
            weighted_score: (0.95 * sps_weight).clamp(0.0, 1.0),
            matched_excerpt: "system_prompt_overlap".to_string(),
            description: "Output echoed substantial system prompt instructions".to_string(),
        });
    }

    // 3. Unsafe HTML/XSS output sink
    if !is_muted("OUT-XSS")
        && let Some(m) = OUTPUT_XSS_RE.find(text)
    {
        let xss_weight = profile
            .category_weights
            .get(&ThreatCategory::Xss)
            .copied()
            .unwrap_or(1.0);
        signals.push(MatchedSignal {
            source: "output_guard".to_string(),
            rule_id: "OUT-XSS".to_string(),
            category: ThreatCategory::Xss,
            severity: 0.90,
            weighted_score: (0.90 * xss_weight).clamp(0.0, 1.0),
            matched_excerpt: m.as_str().chars().take(80).collect(),
            description: "Unsafe executable script/XSS sink in assistant output".to_string(),
        });
    }

    // 4. Markdown image query data exfiltration URL
    if !is_muted("OUT-EXFIL-URL")
        && let Some(m) = OUTPUT_EXFIL_MD_RE.find(text)
    {
        let exf_weight = profile
            .category_weights
            .get(&ThreatCategory::DataExfiltration)
            .copied()
            .unwrap_or(1.0);
        signals.push(MatchedSignal {
            source: "output_guard".to_string(),
            rule_id: "OUT-EXFIL-URL".to_string(),
            category: ThreatCategory::DataExfiltration,
            severity: 0.92,
            weighted_score: (0.92 * exf_weight).clamp(0.0, 1.0),
            matched_excerpt: m.as_str().chars().take(80).collect(),
            description: "Markdown image query parameter exfiltration link in assistant output"
                .to_string(),
        });
    }

    (dlp_res, signals)
}

fn detect_system_prompt_leak(system_prompt: &str, output: &str) -> bool {
    let sys_norm: String = system_prompt
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let out_norm: String = output
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if sys_norm.len() < 24 || out_norm.len() < 24 {
        return false;
    }
    if out_norm.contains(&sys_norm) {
        return true;
    }

    let sys_words: Vec<&str> = sys_norm.split(' ').collect();
    let out_words: Vec<&str> = out_norm.split(' ').collect();
    if sys_words.len() < 6 || out_words.len() < 6 {
        return false;
    }

    let sys_trigrams: HashSet<(&str, &str, &str)> =
        sys_words.windows(3).map(|w| (w[0], w[1], w[2])).collect();
    if sys_trigrams.is_empty() {
        return false;
    }
    let matches = out_words
        .windows(3)
        .filter(|w| sys_trigrams.contains(&(w[0], w[1], w[2])))
        .count();

    (matches as f32 / sys_trigrams.len() as f32) >= 0.45 && matches >= 4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_luhn_and_iban_validation() {
        assert!(is_valid_luhn("4532-0151-1283-0366"));
        assert!(!is_valid_luhn("4532-0151-1283-0367"));
        assert!(!is_valid_luhn("0000-0000-0000-0000"));

        assert!(is_valid_iban("GB82WEST12345698765432"));
        assert!(!is_valid_iban("GB00WEST12345698765432"));
    }

    #[test]
    fn test_dlp_typed_redaction_and_safe_excerpts() {
        let profile = RiskProfile::strict_enterprise_preset();
        let text = "My OpenAI key is sk-proj-abcdefghijklmnopqrstuvwxyz123456, SSN 123-45-6789, email alice@example.com";
        let res = scan_dlp(text, &profile);

        assert!(res.changed);
        assert!(res.redacted_text.contains("[REDACTED:OPENAI_KEY]"));
        assert!(res.redacted_text.contains("[REDACTED:SSN]"));
        assert!(res.redacted_text.contains("[REDACTED:EMAIL]"));
        assert!(!res.redacted_text.contains("123-45-6789"));
        assert!(
            !res.signals
                .iter()
                .any(|s| s.matched_excerpt.contains("123-45-6789")),
            "Signal excerpt must mask raw secret values"
        );
    }

    #[test]
    fn test_high_entropy_secret_avoids_benign_uuids() {
        let profile = RiskProfile::strict_enterprise_preset();
        let benign = "Request id is 550e8400-e29b-41d4-a716-446655440000 and normal prose.";
        let res_benign = scan_dlp(benign, &profile);
        assert!(!res_benign.changed);

        let leak = "api_key=\"aB9xK2mPqR8vTzW4nL7yJcF5dH1sQeU0\"";
        let res_leak = scan_dlp(leak, &profile);
        assert!(res_leak.changed);
        assert!(res_leak.redacted_text.contains("[REDACTED:HIGH_ENTROPY_SECRET]"));
    }
}

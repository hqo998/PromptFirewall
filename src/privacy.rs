use crate::config::PromptStorageMode;
use crate::crypto::sha256_hex;
use crate::engine::dlp;
use crate::models::RiskProfile;

/// Format `(raw, normalized)` prompt strings for audit storage according to `PromptStorageMode`.
/// Guards against re-scanning already-hashed `sha256:` strings.
pub fn format_stored_prompt_pair(
    mode: PromptStorageMode,
    raw: &str,
    normalized: &str,
    profile: &RiskProfile,
    force_dlp_scrub: bool,
    dlp_already_clean: bool,
) -> (String, String) {
    match mode {
        PromptStorageMode::HashOnly => {
            let raw_hash = if raw.starts_with("sha256:") {
                raw.to_string()
            } else {
                format!("sha256:{}", sha256_hex(raw))
            };
            let norm_hash = if raw == normalized {
                raw_hash.clone()
            } else if normalized.starts_with("sha256:") {
                normalized.to_string()
            } else {
                format!("sha256:{}", sha256_hex(normalized))
            };
            (raw_hash, norm_hash)
        }
        PromptStorageMode::Redacted => {
            let has_muted_dlp = profile.muted_rule_ids.iter().any(|r| r.starts_with("DLP-"));
            if dlp_already_clean && !force_dlp_scrub && !has_muted_dlp && raw == normalized {
                return (raw.to_string(), normalized.to_string());
            }
            let scrub_prof = RiskProfile::strict_enterprise_preset();
            let scrub = |text: &str| {
                if text.starts_with("sha256:") {
                    text.to_string()
                } else {
                    dlp::scan_dlp(text, &scrub_prof).redacted_text
                }
            };
            if raw == normalized {
                let scrubbed = if dlp_already_clean && !force_dlp_scrub && !has_muted_dlp {
                    raw.to_string()
                } else {
                    scrub(raw)
                };
                (scrubbed.clone(), scrubbed)
            } else {
                let scrubbed_raw = if dlp_already_clean && !force_dlp_scrub && !has_muted_dlp {
                    raw.to_string()
                } else {
                    scrub(raw)
                };
                (scrubbed_raw, scrub(normalized))
            }
        }
        PromptStorageMode::Full => {
            if force_dlp_scrub {
                let scrub = |text: &str| {
                    if text.starts_with("sha256:") {
                        text.to_string()
                    } else {
                        dlp::scan_dlp(text, profile).redacted_text
                    }
                };
                let scrubbed_raw = scrub(raw);
                let scrubbed_norm = if raw == normalized {
                    scrubbed_raw.clone()
                } else {
                    scrub(normalized)
                };
                (scrubbed_raw, scrubbed_norm)
            } else {
                (raw.to_string(), normalized.to_string())
            }
        }
    }
}

/// Defense-in-depth persistence scrubber for `Verdict::Redacted` events.
/// Preserves `sha256:` hashes untouched while scrubbing any unredacted secrets.
pub fn scrub_redacted_prompt_pair(raw: &str, normalized: &str) -> (String, String) {
    let scrub_prof = RiskProfile::strict_enterprise_preset();
    let scrub = |text: &str| {
        if text.starts_with("sha256:") {
            text.to_string()
        } else {
            dlp::scan_dlp(text, &scrub_prof).redacted_text
        }
    };
    let scrubbed_raw = scrub(raw);
    let scrubbed_norm = if raw == normalized {
        scrubbed_raw.clone()
    } else {
        scrub(normalized)
    };
    (scrubbed_raw, scrubbed_norm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_redacted_prompt_pair_preserves_hashes_and_scrubs_secrets() {
        let (h_raw, h_norm) = scrub_redacted_prompt_pair("sha256:deadbeef", "sha256:deadbeef");
        assert_eq!(h_raw, "sha256:deadbeef");
        assert_eq!(h_norm, "sha256:deadbeef");

        let secret = "sk-proj-TestSecretKey1234567890abcdef1234";
        let (s_raw, s_norm) = scrub_redacted_prompt_pair(secret, secret);
        assert!(!s_raw.contains(secret));
        assert!(s_raw.contains("[REDACTED:OPENAI_KEY]"));
        assert_eq!(s_raw, s_norm);
    }
}

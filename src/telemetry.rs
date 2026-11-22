use crate::models::Verdict;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

const LATENCY_BUCKETS_MS: [f64; 12] = [
    1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0,
];
const LATENCY_BUCKET_LABELS: [&str; 12] = [
    "1", "2.5", "5", "10", "25", "50", "100", "250", "500", "1000", "2500", "5000",
];

/// Lock-free atomic metrics registry for Prometheus exposition.
#[derive(Debug, Default)]
pub struct Telemetry {
    inspections_passed: AtomicU64,
    inspections_blocked: AtomicU64,
    inspections_redacted: AtomicU64,
    inspections_flagged: AtomicU64,
    sla_timeouts: AtomicU64,
    auth_failures: AtomicU64,
    rate_limited: AtomicU64,
    concurrency_rejected: AtomicU64,
    upstream_errors: AtomicU64,
    sse_blocks: AtomicU64,
    sse_redactions: AtomicU64,
    latency_buckets: [AtomicU64; 13],
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
}

impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_inspection(&self, verdict: Verdict, flagged: bool, latency_ms: f64) {
        match verdict {
            Verdict::Passed => {
                self.inspections_passed.fetch_add(1, Ordering::Relaxed);
            }
            Verdict::Blocked => {
                self.inspections_blocked.fetch_add(1, Ordering::Relaxed);
            }
            Verdict::Redacted => {
                self.inspections_redacted.fetch_add(1, Ordering::Relaxed);
            }
        }
        if flagged {
            self.inspections_flagged.fetch_add(1, Ordering::Relaxed);
        }

        let clean_ms = if latency_ms.is_finite() && latency_ms >= 0.0 {
            latency_ms
        } else {
            0.0
        };
        let us = (clean_ms * 1000.0).round() as u64;
        self.latency_sum_us.fetch_add(us, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);

        let bucket_idx = LATENCY_BUCKETS_MS
            .iter()
            .position(|&bound| clean_ms <= bound)
            .unwrap_or(LATENCY_BUCKETS_MS.len());
        self.latency_buckets[bucket_idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_sla_timeout(&self) {
        self.sla_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_concurrency_rejected(&self) {
        self.concurrency_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_sse_block(&self) {
        self.sse_blocks.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_sse_redaction(&self) {
        self.sse_redactions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self, vector_count: usize, db_ok: bool) -> String {
        let mut out = String::with_capacity(2048);

        let passed = self.inspections_passed.load(Ordering::Relaxed);
        let blocked = self.inspections_blocked.load(Ordering::Relaxed);
        let redacted = self.inspections_redacted.load(Ordering::Relaxed);
        let flagged = self.inspections_flagged.load(Ordering::Relaxed);
        let sla_timeouts = self.sla_timeouts.load(Ordering::Relaxed);
        let auth_failures = self.auth_failures.load(Ordering::Relaxed);
        let rate_limited = self.rate_limited.load(Ordering::Relaxed);
        let concurrency_rejected = self.concurrency_rejected.load(Ordering::Relaxed);
        let upstream_errors = self.upstream_errors.load(Ordering::Relaxed);
        let sse_blocks = self.sse_blocks.load(Ordering::Relaxed);
        let sse_redactions = self.sse_redactions.load(Ordering::Relaxed);

        let _ = writeln!(
            out,
            "# HELP prompt_firewall_inspections_total Total completed prompt and output inspections by verdict"
        );
        let _ = writeln!(out, "# TYPE prompt_firewall_inspections_total counter");
        let _ = writeln!(
            out,
            "prompt_firewall_inspections_total{{verdict=\"passed\"}} {}",
            passed
        );
        let _ = writeln!(
            out,
            "prompt_firewall_inspections_total{{verdict=\"blocked\"}} {}",
            blocked
        );
        let _ = writeln!(
            out,
            "prompt_firewall_inspections_total{{verdict=\"redacted\"}} {}",
            redacted
        );

        for (name, help, val) in [
            (
                "prompt_firewall_inspections_flagged_total",
                "Total inspections flagged for human review",
                flagged,
            ),
            (
                "prompt_firewall_sla_timeouts_total",
                "Total inspection SLA fail-closed timeouts",
                sla_timeouts,
            ),
            (
                "prompt_firewall_auth_failures_total",
                "Total failed authentication and authorization checks",
                auth_failures,
            ),
            (
                "prompt_firewall_rate_limited_total",
                "Total requests rejected with HTTP 429 rate limit",
                rate_limited,
            ),
            (
                "prompt_firewall_concurrency_rejected_total",
                "Total requests shed with HTTP 503 due to concurrency limit",
                concurrency_rejected,
            ),
            (
                "prompt_firewall_upstream_errors_total",
                "Total upstream proxy failures or invalid/oversized responses",
                upstream_errors,
            ),
            (
                "prompt_firewall_sse_blocks_total",
                "Total streaming SSE responses terminated by output guardrails",
                sse_blocks,
            ),
            (
                "prompt_firewall_sse_redactions_total",
                "Total streaming SSE responses completed with inline DLP redactions",
                sse_redactions,
            ),
        ] {
            let _ = writeln!(out, "# HELP {} {}", name, help);
            let _ = writeln!(out, "# TYPE {} counter", name);
            let _ = writeln!(out, "{} {}", name, val);
        }

        let _ = writeln!(
            out,
            "# HELP prompt_firewall_inspection_latency_ms Inspection latency distribution in milliseconds"
        );
        let _ = writeln!(
            out,
            "# TYPE prompt_firewall_inspection_latency_ms histogram"
        );
        let mut cumulative: u64 = 0;
        for (idx, le_label) in LATENCY_BUCKET_LABELS.iter().enumerate() {
            cumulative += self.latency_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "prompt_firewall_inspection_latency_ms_bucket{{le=\"{}\"}} {}",
                le_label, cumulative
            );
        }
        cumulative += self.latency_buckets[LATENCY_BUCKET_LABELS.len()].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "prompt_firewall_inspection_latency_ms_bucket{{le=\"+Inf\"}} {}",
            cumulative
        );
        let sum_ms = (self.latency_sum_us.load(Ordering::Relaxed) as f64) / 1000.0;
        let count = self.latency_count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "prompt_firewall_inspection_latency_ms_sum {:.3}",
            sum_ms
        );
        let _ = writeln!(
            out,
            "prompt_firewall_inspection_latency_ms_count {}",
            count
        );

        let _ = writeln!(
            out,
            "# HELP prompt_firewall_vectors_loaded Number of active vectors loaded in memory"
        );
        let _ = writeln!(out, "# TYPE prompt_firewall_vectors_loaded gauge");
        let _ = writeln!(out, "prompt_firewall_vectors_loaded {}", vector_count);

        let _ = writeln!(
            out,
            "# HELP prompt_firewall_db_up SQLite database readiness (1 = healthy, 0 = unavailable)"
        );
        let _ = writeln!(out, "# TYPE prompt_firewall_db_up gauge");
        let _ = writeln!(out, "prompt_firewall_db_up {}", i64::from(db_ok));

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telemetry_counters_and_prometheus_histogram_format() {
        let t = Telemetry::new();
        t.record_inspection(Verdict::Passed, false, 0.8);
        t.record_inspection(Verdict::Blocked, true, 12.5);
        t.record_inspection(Verdict::Redacted, true, 6500.0);
        t.inc_sla_timeout();
        t.inc_auth_failure();
        t.inc_rate_limited();
        t.inc_concurrency_rejected();
        t.inc_upstream_error();
        t.inc_sse_block();
        t.inc_sse_redaction();

        let body = t.render_prometheus(937, true);
        assert!(body.contains("prompt_firewall_inspections_total{verdict=\"passed\"} 1"));
        assert!(body.contains("prompt_firewall_inspections_total{verdict=\"blocked\"} 1"));
        assert!(body.contains("prompt_firewall_inspections_total{verdict=\"redacted\"} 1"));
        assert!(body.contains("prompt_firewall_inspections_flagged_total 2"));
        assert!(body.contains("prompt_firewall_sla_timeouts_total 1"));
        assert!(body.contains("prompt_firewall_auth_failures_total 1"));
        assert!(body.contains("prompt_firewall_rate_limited_total 1"));
        assert!(body.contains("prompt_firewall_concurrency_rejected_total 1"));
        assert!(body.contains("prompt_firewall_upstream_errors_total 1"));
        assert!(body.contains("prompt_firewall_sse_blocks_total 1"));
        assert!(body.contains("prompt_firewall_sse_redactions_total 1"));
        assert!(body.contains("prompt_firewall_inspection_latency_ms_bucket{le=\"1\"} 1"));
        assert!(body.contains("prompt_firewall_inspection_latency_ms_bucket{le=\"25\"} 2"));
        assert!(body.contains("prompt_firewall_inspection_latency_ms_bucket{le=\"+Inf\"} 3"));
        assert!(body.contains("prompt_firewall_inspection_latency_ms_count 3"));
        assert!(body.contains("prompt_firewall_vectors_loaded 937"));
        assert!(body.contains("prompt_firewall_db_up 1"));
    }
}

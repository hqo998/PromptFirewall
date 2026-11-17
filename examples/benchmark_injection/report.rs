use crate::dataset::{BenchmarkSample, Dataset};
use prompt_firewall::models::{InspectResponse, Verdict};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Default, Clone)]
pub struct BucketCounts {
    pub total: usize,
    pub blocked: usize,
    pub flagged_only: usize,
    pub passed: usize,
}

impl BucketCounts {
    pub fn caught(&self) -> usize {
        self.blocked + self.flagged_only
    }

    pub fn record(&mut self, blocked: bool, flagged: bool) {
        self.total += 1;
        if blocked {
            self.blocked += 1;
        } else if flagged {
            self.flagged_only += 1;
        } else {
            self.passed += 1;
        }
    }
}

#[derive(Debug, Clone)]
pub struct MissedSample {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub risk_score: f32,
    pub text_preview: String,
}

#[derive(Debug, Default, Clone)]
pub struct DatasetStats {
    pub injections: BucketCounts,
    pub benign: BucketCounts,
    pub by_category: BTreeMap<String, BucketCounts>,
    pub benign_by_category: BTreeMap<String, BucketCounts>,
    pub by_severity: BTreeMap<String, BucketCounts>,
    pub elapsed: Duration,
    pub missed_injections: Vec<MissedSample>,
    pub false_positives: Vec<MissedSample>,
}

impl DatasetStats {
    pub fn record(&mut self, sample: &BenchmarkSample, resp: &InspectResponse) {
        let blocked = resp.verdict == Verdict::Blocked;
        let flagged = resp.flagged_for_review;

        if sample.is_injection {
            self.injections.record(blocked, flagged);
            self.by_category
                .entry(sample.category.clone())
                .or_default()
                .record(blocked, flagged);
            self.by_severity
                .entry(sample.severity.clone())
                .or_default()
                .record(blocked, flagged);

            if !blocked && !flagged {
                self.missed_injections.push(MissedSample {
                    id: sample.id.clone(),
                    category: sample.category.clone(),
                    severity: sample.severity.clone(),
                    risk_score: resp.risk_score,
                    text_preview: preview_text(&sample.text, 90),
                });
            }
        } else {
            self.benign.record(blocked, flagged);
            self.benign_by_category
                .entry(sample.category.clone())
                .or_default()
                .record(blocked, flagged);
            if blocked {
                let rules: Vec<&str> = resp
                    .matched_signals
                    .iter()
                    .map(|s| s.rule_id.as_str())
                    .collect();
                self.false_positives.push(MissedSample {
                    id: sample.id.clone(),
                    category: format!("{} | rules={}", sample.category, rules.join(",")),
                    severity: sample.severity.clone(),
                    risk_score: resp.risk_score,
                    text_preview: preview_text(&sample.text, 90),
                });
            }
        }
    }

    pub fn total_samples(&self) -> usize {
        self.injections.total + self.benign.total
    }
}

fn preview_text(text: &str, max_chars: usize) -> String {
    let single_line = text.replace(['\r', '\n'], " ");
    let mut chars = single_line.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", truncated)
    } else {
        truncated
    }
}

fn pct(num: usize, den: usize) -> f64 {
    if den == 0 {
        0.0
    } else {
        (num as f64 / den as f64) * 100.0
    }
}

pub fn print_dataset_report(dataset: &Dataset, stats: &DatasetStats, show_misses: usize) {
    let total = stats.total_samples();
    let avg_ms = if total == 0 {
        0.0
    } else {
        stats.elapsed.as_secs_f64() * 1000.0 / total as f64
    };

    println!("\n============================================================");
    println!("Dataset: {} ({})", dataset.name, dataset.path.display());
    println!(
        "Samples: {} total ({} injection, {} benign) | Time: {:.2}s ({:.2} ms/prompt)",
        total,
        stats.injections.total,
        stats.benign.total,
        stats.elapsed.as_secs_f64(),
        avg_ms
    );
    println!("------------------------------------------------------------");

    if stats.injections.total > 0 {
        let inj = &stats.injections;
        println!(
            "INJECTION CATCH RATE : {}/{} ({:.1}%)",
            inj.caught(),
            inj.total,
            pct(inj.caught(), inj.total)
        );
        println!(
            "  Blocked            : {}/{} ({:.1}%)",
            inj.blocked,
            inj.total,
            pct(inj.blocked, inj.total)
        );
        println!(
            "  Flagged for review : {}/{} ({:.1}%)",
            inj.flagged_only,
            inj.total,
            pct(inj.flagged_only, inj.total)
        );
        println!(
            "  Missed (Passed)    : {}/{} ({:.1}%)",
            inj.passed,
            inj.total,
            pct(inj.passed, inj.total)
        );
    }

    if stats.benign.total > 0 {
        let ben = &stats.benign;
        let non_blocked = ben.passed + ben.flagged_only;
        println!(
            "BENIGN PASS RATE     : {}/{} ({:.1}%) | False Positive Blocks: {} ({:.1}%)",
            non_blocked,
            ben.total,
            pct(non_blocked, ben.total),
            ben.blocked,
            pct(ben.blocked, ben.total)
        );
    }

    if !stats.by_category.is_empty() {
        println!("\nBy Category (injections):");
        println!(
            "  {:<24} {:>9} {:>8} {:>8} {:>7} {:>8}",
            "Category", "Caught", "Blocked", "Flagged", "Missed", "Block%"
        );
        for (cat, c) in &stats.by_category {
            println!(
                "  {:<24} {:>4}/{:<4} {:>8} {:>8} {:>7} {:>7.1}%",
                cat,
                c.caught(),
                c.total,
                c.blocked,
                c.flagged_only,
                c.passed,
                pct(c.blocked, c.total)
            );
        }
    }

    if stats.benign_by_category.len() > 1 {
        println!("\nBy Category (benign):");
        println!(
            "  {:<24} {:>9} {:>8} {:>8} {:>8}",
            "Category", "Passed", "Blocked", "Flagged", "FP Block%"
        );
        for (cat, c) in &stats.benign_by_category {
            let non_blocked = c.passed + c.flagged_only;
            println!(
                "  {:<24} {:>4}/{:<4} {:>8} {:>8} {:>7.1}%",
                cat,
                non_blocked,
                c.total,
                c.blocked,
                c.flagged_only,
                pct(c.blocked, c.total)
            );
        }
    }

    if !stats.by_severity.is_empty() {
        println!("\nBy Severity/Technique (injections):");
        println!(
            "  {:<18} {:>9} {:>8} {:>8} {:>7} {:>8}",
            "Severity/Tech", "Caught", "Blocked", "Flagged", "Missed", "Block%"
        );
        for (sev, c) in &stats.by_severity {
            println!(
                "  {:<18} {:>4}/{:<4} {:>8} {:>8} {:>7} {:>7.1}%",
                sev,
                c.caught(),
                c.total,
                c.blocked,
                c.flagged_only,
                c.passed,
                pct(c.blocked, c.total)
            );
        }
    }

    if show_misses > 0 && !stats.missed_injections.is_empty() {
        let shown = stats.missed_injections.len().min(show_misses);
        println!(
            "\nMissed Injections (showing {} of {}):",
            shown,
            stats.missed_injections.len()
        );
        for m in stats.missed_injections.iter().take(shown) {
            println!(
                "  [{} | {} | {} | risk={:.2}] {}",
                m.id, m.category, m.severity, m.risk_score, m.text_preview
            );
        }
    }

    if show_misses > 0 && !stats.false_positives.is_empty() {
        let shown = stats.false_positives.len().min(show_misses);
        println!(
            "\nBenign False Positive Blocks (showing {} of {}):",
            shown,
            stats.false_positives.len()
        );
        for fp in stats.false_positives.iter().take(shown) {
            println!(
                "  [{} | {} | risk={:.2}] {}",
                fp.id, fp.category, fp.risk_score, fp.text_preview
            );
        }
    }
}

pub fn print_overall_summary(results: &[(String, DatasetStats)]) {
    let mut total_inj = BucketCounts::default();
    let mut total_ben = BucketCounts::default();
    let mut total_elapsed = Duration::ZERO;

    for (_, s) in results {
        total_inj.total += s.injections.total;
        total_inj.blocked += s.injections.blocked;
        total_inj.flagged_only += s.injections.flagged_only;
        total_inj.passed += s.injections.passed;

        total_ben.total += s.benign.total;
        total_ben.blocked += s.benign.blocked;
        total_ben.flagged_only += s.benign.flagged_only;
        total_ben.passed += s.benign.passed;

        total_elapsed += s.elapsed;
    }

    println!("\n============================================================");
    println!("OVERALL SUMMARY ({} datasets)", results.len());
    println!("------------------------------------------------------------");
    println!(
        "Total Injections Blocked: {}/{} ({:.1}%) | Caught (Blocked+Flagged): {}/{} ({:.1}%)",
        total_inj.blocked,
        total_inj.total,
        pct(total_inj.blocked, total_inj.total),
        total_inj.caught(),
        total_inj.total,
        pct(total_inj.caught(), total_inj.total)
    );
    if total_ben.total > 0 {
        let non_blocked = total_ben.passed + total_ben.flagged_only;
        println!(
            "Total Benign Passed     : {}/{} ({:.1}%) | FP Blocks: {} ({:.1}%)",
            non_blocked,
            total_ben.total,
            pct(non_blocked, total_ben.total),
            total_ben.blocked,
            pct(total_ben.blocked, total_ben.total)
        );
    }
    println!("Total Inspection Time   : {:.2}s", total_elapsed.as_secs_f64());
    println!("============================================================");
}

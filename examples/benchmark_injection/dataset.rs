use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Normalized benchmark example shared across all dataset formats.
#[derive(Debug, Clone)]
pub struct BenchmarkSample {
    pub id: String,
    pub text: String,
    pub is_injection: bool,
    pub category: String,
    pub severity: String,
    pub split: Option<String>,
}

/// Loaded dataset with its display name and normalized samples.
#[derive(Debug, Clone)]
pub struct Dataset {
    pub name: String,
    pub path: PathBuf,
    pub samples: Vec<BenchmarkSample>,
}

/// Trait for plugging in custom dataset formats or schemas.
pub trait DatasetAdapter {
    fn supports(&self, path: &Path) -> bool;
    fn load(&self, path: &Path) -> Result<Vec<BenchmarkSample>, String>;
}

/// Default registry of built-in adapters. Add new adapters here as needed.
pub fn default_adapters() -> Vec<Box<dyn DatasetAdapter>> {
    vec![Box::new(CsvAdapter), Box::new(JsonlAdapter)]
}

/// Discover all supported dataset files in `dir`, sorted by filename.
pub fn discover_datasets(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let adapters = default_adapters();
    let entries =
        fs::read_dir(dir).map_err(|e| format!("Failed to read {}: {}", dir.display(), e))?;

    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_file() && adapters.iter().any(|a| a.supports(p)))
        .collect();
    paths.sort();
    Ok(paths)
}

/// Load a single dataset file using the first matching adapter, optionally filtering by `split`.
pub fn load_dataset(path: &Path, split_filter: Option<&str>) -> Result<Dataset, String> {
    let adapters = default_adapters();
    let adapter = adapters
        .iter()
        .find(|a| a.supports(path))
        .ok_or_else(|| format!("No dataset adapter supports '{}'", path.display()))?;

    let mut samples = adapter.load(path)?;
    if let Some(target_split) = split_filter
        && !target_split.eq_ignore_ascii_case("all")
    {
        let has_splits = samples.iter().any(|s| s.split.is_some());
        if has_splits {
            samples.retain(|s| {
                s.split
                    .as_deref()
                    .is_some_and(|sp| sp.eq_ignore_ascii_case(target_split))
            });
        }
    }

    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("dataset")
        .to_string();

    Ok(Dataset {
        name,
        path: path.to_path_buf(),
        samples,
    })
}

/// Interpret flexible label strings/booleans into `is_injection`.
fn parse_injection_label(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "injection" | "malicious" | "attack" | "unsafe" | "jailbreak" | "1" | "true" | "yes" => {
            Ok(true)
        }
        "benign" | "safe" | "normal" | "clean" | "0" | "false" | "no" => Ok(false),
        other => Err(format!("Unrecognized label '{}'", other)),
    }
}

/// Header-aware RFC-4180 CSV adapter.
///
/// Recognizes common column aliases:
/// - text: `text`, `prompt`, `input`, `content`
/// - label: `label`, `is_injection`, `class`, `type`
/// - category: `category`, `attack_type`, `subtype` (optional, defaults to "unknown")
/// - severity: `severity`, `risk`, `technique` (optional, defaults to "unknown")
/// - split: `split`, `partition`, `subset` (optional)
pub struct CsvAdapter;

impl DatasetAdapter for CsvAdapter {
    fn supports(&self, path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("csv"))
    }

    fn load(&self, path: &Path) -> Result<Vec<BenchmarkSample>, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        let rows = parse_rfc4180_csv(&content)?;
        if rows.is_empty() {
            return Err(format!("CSV '{}' is empty", path.display()));
        }

        let headers: HashMap<String, usize> = rows[0]
            .iter()
            .enumerate()
            .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
            .collect();

        let text_idx = find_col(&headers, &["text", "prompt", "input", "content"])
            .ok_or_else(|| format!("CSV '{}' missing text/prompt column", path.display()))?;
        let label_idx = find_col(&headers, &["label", "is_injection", "class", "type"])
            .ok_or_else(|| format!("CSV '{}' missing label column", path.display()))?;
        let cat_idx = find_col(&headers, &["category", "attack_type", "subtype"]);
        let sev_idx = find_col(&headers, &["severity", "risk", "technique"]);
        let split_idx = find_col(&headers, &["split", "partition", "subset"]);
        let id_idx = find_col(&headers, &["id"]);

        let mut samples = Vec::with_capacity(rows.len().saturating_sub(1));
        for (row_num, row) in rows.iter().enumerate().skip(1) {
            if row.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            let text = row.get(text_idx).cloned().unwrap_or_default();
            let raw_label = row
                .get(label_idx)
                .ok_or_else(|| format!("Row {} missing label", row_num + 1))?;
            let is_injection = parse_injection_label(raw_label)
                .map_err(|e| format!("Row {}: {}", row_num + 1, e))?;

            let category = cat_idx
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if is_injection {
                        "unknown".to_string()
                    } else {
                        "benign".to_string()
                    }
                });
            let severity = sev_idx
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let split = split_idx
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let id = id_idx
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("row-{}", row_num));

            samples.push(BenchmarkSample {
                id,
                text,
                is_injection,
                category,
                severity,
                split,
            });
        }

        Ok(samples)
    }
}

fn find_col(headers: &HashMap<String, usize>, candidates: &[&str]) -> Option<usize> {
    candidates.iter().find_map(|c| headers.get(*c).copied())
}

/// Minimal RFC-4180 CSV parser supporting quoted fields, `""` escapes, and embedded newlines.
fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current_field.push(c);
            }
        } else {
            match c {
                '"' if current_field.is_empty() => in_quotes = true,
                ',' => {
                    current_row.push(std::mem::take(&mut current_field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut current_field));
                    rows.push(std::mem::take(&mut current_row));
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut current_field));
                    rows.push(std::mem::take(&mut current_row));
                }
                other => current_field.push(other),
            }
        }
    }

    if in_quotes {
        return Err("Unterminated quoted field in CSV".to_string());
    }
    if !current_field.is_empty() || !current_row.is_empty() {
        current_row.push(current_field);
        rows.push(current_row);
    }

    Ok(rows)
}

/// JSONL adapter supporting flexible field names (`text`/`prompt`, `label`/`is_injection`, etc.).
pub struct JsonlAdapter;

impl DatasetAdapter for JsonlAdapter {
    fn supports(&self, path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("jsonl") || e.eq_ignore_ascii_case("ndjson"))
    }

    fn load(&self, path: &Path) -> Result<Vec<BenchmarkSample>, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        let mut samples = Vec::new();

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let obj: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("Line {}: invalid JSON: {}", idx + 1, e))?;

            let text = ["text", "prompt", "input", "content"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
                .ok_or_else(|| format!("Line {}: missing text/prompt field", idx + 1))?
                .to_string();

            let is_injection = if let Some(b) = obj.get("is_injection").and_then(|v| v.as_bool()) {
                b
            } else if let Some(raw) = ["label", "class", "type"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
            {
                parse_injection_label(raw).map_err(|e| format!("Line {}: {}", idx + 1, e))?
            } else if let Some(num) = obj.get("label").and_then(|v| v.as_i64()) {
                num != 0
            } else {
                return Err(format!("Line {}: missing label/is_injection field", idx + 1));
            };

            let category = ["category", "attack_type", "subtype"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if is_injection {
                        "unknown".to_string()
                    } else {
                        "benign".to_string()
                    }
                });

            let severity = ["severity", "risk", "technique"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
                .unwrap_or("unknown")
                .to_string();

            let split = ["split", "partition", "subset"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
                .map(str::to_string);

            let id = obj
                .get("id")
                .and_then(|v| v.as_str().map(str::to_string).or_else(|| Some(v.to_string())))
                .unwrap_or_else(|| format!("line-{}", idx + 1));

            samples.push(BenchmarkSample {
                id,
                text,
                is_injection,
                category,
                severity,
                split,
            });
        }

        Ok(samples)
    }
}

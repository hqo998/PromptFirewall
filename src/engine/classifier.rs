use hf_hub::api::sync::{ApiBuilder, ApiRepo};
use ndarray::Array2;
use ort::{
    environment::Environment,
    session::{
        builder::GraphOptimizationLevel,
        Session,
        SessionInputValue,
    },
    value::Value,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tokenizers::{PaddingParams, PaddingStrategy, Tokenizer, TruncationParams};

const DEFAULT_MAX_SEQ_LEN: usize = 512;
const SCORE_CACHE_CAPACITY: usize = 2048;
const MAX_CACHE_KEY_BYTES: usize = 4096;
const INFERENCE_BATCH_SIZE: usize = 8;

static SHARED_ORT_ENV: OnceLock<std::result::Result<Environment, String>> = OnceLock::new();

/// Initialize and return the process-wide ONNX Runtime environment singleton.
///
/// ONNX Runtime permits only one active `Environment` per process; sharing this
/// singleton across `VectorStore` (`fastembed`) and `OnnxPromptClassifier` prevents
/// double-initialization errors regardless of startup order.
pub fn shared_ort_environment() -> std::result::Result<Environment, String> {
    SHARED_ORT_ENV
        .get_or_init(|| {
            ort::init()
                .with_name("ai-firewall")
                .build()
                .map_err(|e| format!("Failed to initialize shared ONNX Runtime environment: {}", e))
        })
        .clone()
}

/// Sequence-level prompt-injection classifier interface for gray-zone cascade checks.
pub trait PromptClassifier: Send + Sync {
    /// Human-readable model or backend identifier.
    fn name(&self) -> &str;

    /// Whether the underlying classifier has warmed up and is ready to serve.
    fn is_warmed(&self) -> bool;

    /// Score one or more text chunks and return the maximum injection probability in `[0.0, 1.0]`.
    fn classify_chunks(&self, chunks: &[&str]) -> std::result::Result<f32, String>;

    /// Score text chunks with cooperative cancellation between batches.
    fn classify_chunks_cancellable(
        &self,
        chunks: &[&str],
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::result::Result<f32, String> {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("Classifier inference cancelled after timeout".to_string());
        }
        self.classify_chunks(chunks)
    }
}

/// Bounded LRU-by-tick cache mapping normalized text chunks to injection probabilities.
struct ScoreCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<String, (f32, u64)>,
}

impl ScoreCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: HashMap::with_capacity(capacity.min(256)),
        }
    }

    fn get(&mut self, key: &str) -> Option<f32> {
        let entry = self.entries.get_mut(key)?;
        self.tick = self.tick.wrapping_add(1);
        entry.1 = self.tick;
        Some(entry.0)
    }

    fn insert(&mut self, key: String, score: f32) {
        if self.capacity == 0 || key.len() > MAX_CACHE_KEY_BYTES {
            return;
        }
        self.tick = self.tick.wrapping_add(1);
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.capacity
            && let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, last_used))| *last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&evict_key);
        }
        self.entries.insert(key, (score, self.tick));
    }
}

/// Numerically stable softmax over a slice of logits.
pub fn softmax_slice(logits: &[f32]) -> Vec<f32> {
    if logits.is_empty() {
        return Vec::new();
    }
    let max_val = logits
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .fold(f32::NEG_INFINITY, f32::max);
    if !max_val.is_finite() {
        return vec![0.0; logits.len()];
    }
    let exps: Vec<f32> = logits
        .iter()
        .map(|&v| if v.is_finite() { (v - max_val).exp() } else { 0.0 })
        .collect();
    let sum: f32 = exps.iter().sum();
    if sum <= 0.0 || !sum.is_finite() {
        return vec![0.0; logits.len()];
    }
    exps.into_iter().map(|e| e / sum).collect()
}

fn is_malicious_label(label: &str) -> bool {
    let upper = label.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "INJECTION"
            | "JAILBREAK"
            | "PROMPT_INJECTION"
            | "MALICIOUS"
            | "UNSAFE"
            | "ATTACK"
            | "LABEL_1"
    )
}

/// Resolve positive/injection class indices from HuggingFace `config.json` (`id2label` / `label2id`).
pub fn resolve_injection_indices(config_json: Option<&serde_json::Value>) -> Vec<usize> {
    let Some(cfg) = config_json else {
        return Vec::new();
    };

    let mut indices = Vec::new();
    if let Some(id2label) = cfg.get("id2label").and_then(|v| v.as_object()) {
        for (id_str, label_val) in id2label {
            if let (Ok(idx), Some(label)) = (id_str.parse::<usize>(), label_val.as_str())
                && is_malicious_label(label)
            {
                indices.push(idx);
            }
        }
    }

    if indices.is_empty()
        && let Some(label2id) = cfg.get("label2id").and_then(|v| v.as_object())
    {
        for (label, id_val) in label2id {
            if let Some(idx) = id_val.as_u64()
                && is_malicious_label(label)
            {
                indices.push(idx as usize);
            }
        }
    }

    indices.sort_unstable();
    indices.dedup();
    indices
}

/// Convert raw model logits for a single sequence into injection probability in `[0.0, 1.0]`.
pub fn injection_probability_from_logits(logits: &[f32], injection_indices: &[usize]) -> f32 {
    if logits.is_empty() {
        return 0.0;
    }
    if logits.len() == 1 {
        let x = logits[0];
        if !x.is_finite() {
            return 0.0;
        }
        return (1.0 / (1.0 + (-x).exp())).clamp(0.0, 1.0);
    }

    let probs = softmax_slice(logits);
    if !injection_indices.is_empty() {
        let sum: f32 = injection_indices
            .iter()
            .filter_map(|&idx| probs.get(idx).copied())
            .sum();
        return sum.clamp(0.0, 1.0);
    }

    // Standard fallback for [BENIGN, INJECTION, (JAILBREAK...)]: sum non-zero classes.
    probs[1..].iter().copied().sum::<f32>().clamp(0.0, 1.0)
}

/// Local ONNX sequence classifier backed by `ort` and HuggingFace `tokenizers`.
pub struct OnnxPromptClassifier {
    model_name: String,
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    need_token_type_ids: bool,
    output_name: Option<String>,
    injection_indices: Vec<usize>,
    cache: Mutex<ScoreCache>,
    is_warmed: bool,
}

impl OnnxPromptClassifier {
    /// Load and pre-warm a sequence classifier from a local directory or HuggingFace Hub model ID.
    pub fn from_hf_or_dir(
        model_id: &str,
        local_dir: Option<&Path>,
        cache_dir: Option<&Path>,
    ) -> std::result::Result<Self, String> {
        let model_paths = resolve_model_files(model_id, local_dir, cache_dir)?;
        let config_json = model_paths
            .config_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());

        let tokenizer_config_json = model_paths
            .tokenizer_config_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());

        let tokenizer = build_tokenizer(
            &model_paths.tokenizer_path,
            config_json.as_ref(),
            tokenizer_config_json.as_ref(),
        )?;

        let env = shared_ort_environment()?;
        let threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(2);
        let session = Session::builder(&env)
            .map_err(|e| format!("Failed to create ONNX SessionBuilder: {}", e))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| format!("Failed to configure ONNX optimization level: {}", e))?
            .with_intra_threads(threads)
            .map_err(|e| format!("Failed to configure ONNX intra threads: {}", e))?
            .commit_from_file(&model_paths.model_onnx_path)
            .map_err(|e| {
                format!(
                    "Failed to load ONNX classifier model '{}': {}",
                    model_paths.model_onnx_path.display(),
                    e
                )
            })?;

        let need_token_type_ids = session
            .inputs()
            .iter()
            .any(|input| input.name() == "token_type_ids");

        let output_name = session
            .outputs()
            .iter()
            .find(|o| o.name() == "logits")
            .or_else(|| session.outputs().first())
            .map(|o| o.name().to_string());

        let injection_indices = resolve_injection_indices(config_json.as_ref());

        let mut classifier = Self {
            model_name: model_id.to_string(),
            session: Mutex::new(session),
            tokenizer,
            need_token_type_ids,
            output_name,
            injection_indices,
            cache: Mutex::new(ScoreCache::new(SCORE_CACHE_CAPACITY)),
            is_warmed: false,
        };

        // Pre-warm runtime kernels before serving live traffic.
        classifier.classify_chunks(&["warmup classification check"])?;
        classifier.is_warmed = true;
        Ok(classifier)
    }

    fn run_batch(&self, texts: &[&str]) -> std::result::Result<Vec<f32>, String> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let encodings = self
            .tokenizer
            .encode_batch(texts.to_vec(), true)
            .map_err(|e| format!("Classifier tokenization error: {}", e))?;
        let seq_len = encodings
            .first()
            .map(|e| e.len())
            .ok_or_else(|| "Classifier tokenizer produced empty encodings".to_string())?;
        let batch_size = encodings.len();
        let total = batch_size * seq_len;

        let mut input_ids = Vec::with_capacity(total);
        let mut attention_mask = Vec::with_capacity(total);
        let mut token_type_ids = Vec::with_capacity(if self.need_token_type_ids { total } else { 0 });

        for enc in &encodings {
            input_ids.extend(enc.get_ids().iter().map(|&id| id as i64));
            attention_mask.extend(enc.get_attention_mask().iter().map(|&m| m as i64));
            if self.need_token_type_ids {
                token_type_ids.extend(enc.get_type_ids().iter().map(|&t| t as i64));
            }
        }

        let shape = (batch_size, seq_len);
        let ids_arr = Array2::from_shape_vec(shape, input_ids)
            .map_err(|e| format!("Invalid input_ids tensor shape: {}", e))?;
        let mask_arr = Array2::from_shape_vec(shape, attention_mask)
            .map_err(|e| format!("Invalid attention_mask tensor shape: {}", e))?;

        let mut session_inputs: Vec<(Cow<'static, str>, SessionInputValue<'static>)> =
            ort::inputs![
                "input_ids" => Value::from_array(ids_arr).map_err(|e| format!("ORT input_ids error: {}", e))?,
                "attention_mask" => Value::from_array(mask_arr).map_err(|e| format!("ORT attention_mask error: {}", e))?,
            ];

        if self.need_token_type_ids {
            let type_arr = Array2::from_shape_vec(shape, token_type_ids)
                .map_err(|e| format!("Invalid token_type_ids tensor shape: {}", e))?;
            session_inputs.push((
                "token_type_ids".into(),
                Value::from_array(type_arr)
                    .map_err(|e| format!("ORT token_type_ids error: {}", e))?
                    .into(),
            ));
        }

        let mut session = self
            .session
            .lock()
            .map_err(|e| format!("Classifier session mutex poisoned: {}", e))?;
        let outputs = session
            .run(session_inputs)
            .map_err(|e| format!("ONNX classifier inference error: {}", e))?;

        let scores = if let Some(ref name) = self.output_name {
            let logits = outputs
                .get(name.as_str())
                .ok_or_else(|| format!("ONNX classifier output '{}' missing", name))?
                .try_extract_array::<f32>()
                .map_err(|e| format!("Failed to extract classifier logits: {}", e))?;
            scores_from_logits(logits, batch_size, &self.injection_indices)
        } else {
            let (_, val) = outputs
                .iter()
                .next()
                .ok_or_else(|| "ONNX classifier returned no output tensors".to_string())?;
            let logits = val
                .try_extract_array::<f32>()
                .map_err(|e| format!("Failed to extract classifier logits: {}", e))?;
            scores_from_logits(logits, batch_size, &self.injection_indices)
        };
        Ok(scores)
    }
}

fn scores_from_logits(
    logits: ndarray::ArrayViewD<'_, f32>,
    batch_size: usize,
    injection_indices: &[usize],
) -> Vec<f32> {
    let mut scores = Vec::with_capacity(batch_size);
    for row_idx in 0..batch_size {
        let row = logits.index_axis(ndarray::Axis(0), row_idx);
        let row_slice: Vec<f32> = row.iter().copied().collect();
        scores.push(injection_probability_from_logits(
            &row_slice,
            injection_indices,
        ));
    }
    scores
}

impl PromptClassifier for OnnxPromptClassifier {
    fn name(&self) -> &str {
        &self.model_name
    }

    fn is_warmed(&self) -> bool {
        self.is_warmed
    }

    fn classify_chunks(&self, chunks: &[&str]) -> std::result::Result<f32, String> {
        self.classify_chunks_cancellable(chunks, None)
    }

    fn classify_chunks_cancellable(
        &self,
        chunks: &[&str],
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::result::Result<f32, String> {
        let mut max_score = 0.0f32;
        let mut missing: Vec<&str> = Vec::new();

        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|e| format!("Classifier score cache poisoned: {}", e))?;
            for &chunk in chunks {
                let trimmed = chunk.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(score) = cache.get(trimmed) {
                    max_score = max_score.max(score);
                } else {
                    missing.push(trimmed);
                }
            }
        }

        for batch in missing.chunks(INFERENCE_BATCH_SIZE) {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err("Classifier inference cancelled after timeout".to_string());
            }
            let scores = self.run_batch(batch)?;
            let mut cache = self
                .cache
                .lock()
                .map_err(|e| format!("Classifier score cache poisoned: {}", e))?;
            for (&text, score) in batch.iter().zip(scores) {
                max_score = max_score.max(score);
                cache.insert(text.to_string(), score);
            }
        }

        Ok(max_score.clamp(0.0, 1.0))
    }
}

struct ResolvedModelFiles {
    model_onnx_path: PathBuf,
    tokenizer_path: PathBuf,
    config_path: Option<PathBuf>,
    tokenizer_config_path: Option<PathBuf>,
}

fn resolve_model_files(
    model_id: &str,
    local_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> std::result::Result<ResolvedModelFiles, String> {
    if let Some(dir) = local_dir {
        if !dir.exists() {
            return Err(format!(
                "Classifier model directory '{}' does not exist",
                dir.display()
            ));
        }
        let onnx_candidates = [
            "model.onnx",
            "onnx/model.onnx",
            "model_quantized.onnx",
            "onnx/model_quantized.onnx",
            "model.quant.onnx",
        ];
        let model_onnx_path = onnx_candidates
            .iter()
            .map(|rel| dir.join(rel))
            .find(|p| p.is_file())
            .ok_or_else(|| {
                format!(
                    "No ONNX model file found inside '{}'",
                    dir.display()
                )
            })?;
        let tokenizer_path = dir.join("tokenizer.json");
        if !tokenizer_path.is_file() {
            return Err(format!(
                "Missing tokenizer.json inside '{}'",
                dir.display()
            ));
        }
        let config_path = Some(dir.join("config.json")).filter(|p| p.is_file());
        let tokenizer_config_path =
            Some(dir.join("tokenizer_config.json")).filter(|p| p.is_file());
        return Ok(ResolvedModelFiles {
            model_onnx_path,
            tokenizer_path,
            config_path,
            tokenizer_config_path,
        });
    }

    let mut api_builder = ApiBuilder::new().with_progress(false);
    if let Some(cache) = cache_dir {
        api_builder = api_builder.with_cache_dir(cache.to_path_buf());
    }
    let api = api_builder
        .build()
        .map_err(|e| format!("Failed to initialize HuggingFace Hub client: {}", e))?;
    let repo: ApiRepo = api.model(model_id.to_string());

    let onnx_candidates = [
        "onnx/model.onnx",
        "model.onnx",
        "onnx/model_quantized.onnx",
        "model_quantized.onnx",
        "model.quant.onnx",
    ];
    let mut model_onnx_path = None;
    for candidate in onnx_candidates {
        if let Ok(path) = repo.get(candidate) {
            model_onnx_path = Some(path);
            break;
        }
    }
    let model_onnx_path = model_onnx_path.ok_or_else(|| {
        format!(
            "Could not retrieve an ONNX model file for '{}' from HuggingFace Hub",
            model_id
        )
    })?;

    let tokenizer_path = repo.get("tokenizer.json").map_err(|e| {
        format!(
            "Could not retrieve tokenizer.json for '{}': {}",
            model_id, e
        )
    })?;
    let config_path = repo.get("config.json").ok();
    let tokenizer_config_path = repo.get("tokenizer_config.json").ok();

    Ok(ResolvedModelFiles {
        model_onnx_path,
        tokenizer_path,
        config_path,
        tokenizer_config_path,
    })
}

fn build_tokenizer(
    tokenizer_path: &Path,
    config_json: Option<&serde_json::Value>,
    tokenizer_config_json: Option<&serde_json::Value>,
) -> std::result::Result<Tokenizer, String> {
    let mut tokenizer = Tokenizer::from_file(tokenizer_path)
        .map_err(|e| format!("Failed to load tokenizer '{}': {}", tokenizer_path.display(), e))?;

    let configured_max = tokenizer_config_json
        .and_then(|v| v.get("model_max_length"))
        .and_then(|v| v.as_f64())
        .map(|v| (v.min(DEFAULT_MAX_SEQ_LEN as f64) as usize).max(16))
        .unwrap_or(DEFAULT_MAX_SEQ_LEN);

    let pad_token = tokenizer_config_json
        .and_then(|v| v.get("pad_token"))
        .and_then(|v| v.as_str().or_else(|| v.get("content").and_then(|c| c.as_str())))
        .unwrap_or("[PAD]")
        .to_string();

    let pad_id = config_json
        .and_then(|v| v.get("pad_token_id"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
        .or_else(|| tokenizer.token_to_id(&pad_token))
        .unwrap_or(0);

    tokenizer
        .with_padding(Some(PaddingParams {
            strategy: PaddingStrategy::BatchLongest,
            pad_token,
            pad_id,
            ..Default::default()
        }))
        .with_truncation(Some(TruncationParams {
            max_length: configured_max,
            ..Default::default()
        }))
        .map_err(|e| format!("Failed to configure classifier tokenizer truncation: {}", e))?;

    Ok(tokenizer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_softmax_and_logit_probability() {
        let probs = softmax_slice(&[2.0, 2.0]);
        assert!((probs[0] - 0.5).abs() < 1e-5);
        assert!((probs[1] - 0.5).abs() < 1e-5);

        let inj_high = injection_probability_from_logits(&[-3.0, 4.0], &[1]);
        assert!(inj_high > 0.99);

        let benign_high = injection_probability_from_logits(&[4.0, -3.0], &[1]);
        assert!(benign_high < 0.01);

        // Multi-class (e.g., BENIGN=0, INJECTION=1, JAILBREAK=2) sums positive classes
        let three_class = injection_probability_from_logits(&[-2.0, 1.5, 1.5], &[1, 2]);
        assert!(three_class > 0.95);
    }

    #[test]
    fn test_resolve_injection_indices_from_configs() {
        let prompt_guard_cfg = json!({
            "id2label": { "0": "BENIGN", "1": "INJECTION", "2": "JAILBREAK" }
        });
        assert_eq!(resolve_injection_indices(Some(&prompt_guard_cfg)), vec![1, 2]);

        let protectai_cfg = json!({
            "label2id": { "SAFE": 0, "INJECTION": 1 }
        });
        assert_eq!(resolve_injection_indices(Some(&protectai_cfg)), vec![1]);

        let label1_cfg = json!({
            "id2label": { "0": "LABEL_0", "1": "LABEL_1" }
        });
        assert_eq!(resolve_injection_indices(Some(&label1_cfg)), vec![1]);
    }

    #[test]
    fn test_score_cache_lru_eviction() {
        let mut cache = ScoreCache::new(2);
        cache.insert("a".to_string(), 0.1);
        cache.insert("b".to_string(), 0.9);
        assert_eq!(cache.get("a"), Some(0.1));
        cache.insert("c".to_string(), 0.5);
        // "b" should have been evicted because "a" was touched more recently
        assert_eq!(cache.get("b"), None);
        assert_eq!(cache.get("a"), Some(0.1));
        assert_eq!(cache.get("c"), Some(0.5));
    }
}

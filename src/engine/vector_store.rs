use crate::db::Database;
use crate::models::{RiskProfile, ThreatCategory, VectorMatch, VectorMatchResult};
use fastembed::{EmbeddingModel, TextEmbedding, TextInitOptions};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use uuid::Uuid;

const EMBEDDING_CACHE_CAPACITY: usize = 2048;
const EMBEDDING_CACHE_MAX_KEY_BYTES: usize = 4096;
const CHUNK_MAX_CHARS: usize = 280;
const CHUNK_OVERLAP_CHARS: usize = 80;
const MAX_CHUNKS_PER_TEXT: usize = 20;
const SEED_EMBEDDING_MODEL_ID: &str = "AllMiniLML6V2";

pub fn sha256_hex(text: &str) -> String {
    let d = digest(&SHA256, text.as_bytes());
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for byte in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", byte);
    }
    out
}

pub fn normalize_l2(v: &mut [f32]) {
    let norm_sq: f32 = v.iter().map(|x| x * x).sum();
    if norm_sq > 0.0 {
        let inv = norm_sq.sqrt().recip();
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

pub fn dot_product_normalized(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    dot.clamp(-1.0, 1.0)
}

#[derive(Debug)]
pub enum VectorStoreError {
    FastEmbed(String),
    Io(std::io::Error),
    Json(serde_json::Error),
    Db(crate::db::DbError),
    LockError(String),
}

impl fmt::Display for VectorStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FastEmbed(e) => write!(f, "FastEmbed ONNX error: {}", e),
            Self::Io(e) => write!(f, "I/O error: {}", e),
            Self::Json(e) => write!(f, "JSON error: {}", e),
            Self::Db(e) => write!(f, "Database error: {}", e),
            Self::LockError(e) => write!(f, "Concurrency lock error: {}", e),
        }
    }
}

impl std::error::Error for VectorStoreError {}

impl From<std::io::Error> for VectorStoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for VectorStoreError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<crate::db::DbError> for VectorStoreError {
    fn from(err: crate::db::DbError) -> Self {
        Self::Db(err)
    }
}

pub type Result<T> = std::result::Result<T, VectorStoreError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VectorItem {
    pub id: String,
    pub text: String,
    pub category: ThreatCategory,
    pub polarity: String, // "malicious" | "benign"
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(skip_serializing)]
    pub embedding: Vec<f32>,
}

#[derive(Debug, Deserialize)]
struct CorpusLine {
    #[serde(default)]
    id: Option<String>,
    text: String,
    category: String,
    #[serde(default = "default_polarity")]
    polarity: String,
}

fn default_polarity() -> String {
    "malicious".to_string()
}

struct EmbeddingCache {
    capacity: usize,
    clock: u64,
    entries: HashMap<String, (Vec<f32>, u64)>,
}

impl EmbeddingCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            clock: 0,
            entries: HashMap::with_capacity(capacity.min(256)),
        }
    }

    fn get(&mut self, key: &str) -> Option<Vec<f32>> {
        if let Some((vec, tick)) = self.entries.get_mut(key) {
            self.clock += 1;
            *tick = self.clock;
            return Some(vec.clone());
        }
        None
    }

    fn insert(&mut self, key: String, embedding: Vec<f32>) {
        if self.capacity == 0 || key.len() > EMBEDDING_CACHE_MAX_KEY_BYTES {
            return;
        }
        self.clock += 1;
        let tick = self.clock;
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = (embedding, tick);
            return;
        }
        if self.entries.len() >= self.capacity
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(key, (embedding, tick));
    }
}

pub struct VectorStore {
    models: Vec<Arc<Mutex<TextEmbedding>>>,
    next_model: AtomicUsize,
    prototypes: Arc<RwLock<Vec<VectorItem>>>,
    embedding_cache: Arc<Mutex<EmbeddingCache>>,
    is_warmed: bool,
}

impl VectorStore {
    /// Initialize a new VectorStore instance using a single AllMiniLML6V2 ONNX session.
    /// Immediately pre-warms the model by computing a warm-up embedding.
    pub fn new(cache_dir: Option<PathBuf>) -> Result<Self> {
        Self::new_with_pool(cache_dir, 1)
    }

    /// Initialize a VectorStore backed by a pool of `pool_size` ONNX embedding sessions
    /// for higher concurrent inspection throughput.
    pub fn new_with_pool(cache_dir: Option<PathBuf>, pool_size: usize) -> Result<Self> {
        let count = pool_size.clamp(1, 8);
        let shared_env = crate::engine::classifier::shared_ort_environment().ok();
        let mut models = Vec::with_capacity(count);

        for slot in 0..count {
            let mut options = TextInitOptions::new(EmbeddingModel::AllMiniLML6V2);
            if let Some(ref env) = shared_env {
                options = options.with_environment(env.clone());
            }
            if let Some(ref dir) = cache_dir {
                options = options.with_cache_dir(dir.clone());
            }

            let mut text_embedding = TextEmbedding::try_new(options).map_err(|e| {
                VectorStoreError::FastEmbed(format!(
                    "Failed to initialize TextEmbedding pool slot {}: {}",
                    slot, e
                ))
            })?;

            // Pre-warm each session slot on boot
            let warmup_res = text_embedding
                .embed(vec!["warmup initialization query for vector store"], None)
                .map_err(|e| {
                    VectorStoreError::FastEmbed(format!(
                        "Failed pre-warming embedding pool slot {}: {}",
                        slot, e
                    ))
                })?;

            if warmup_res.is_empty() || warmup_res[0].len() != 384 {
                return Err(VectorStoreError::FastEmbed(
                    "Pre-warming produced invalid embedding dimension".to_string(),
                ));
            }

            models.push(Arc::new(Mutex::new(text_embedding)));
        }

        Ok(Self {
            models,
            next_model: AtomicUsize::new(0),
            prototypes: Arc::new(RwLock::new(Vec::new())),
            embedding_cache: Arc::new(Mutex::new(EmbeddingCache::new(EMBEDDING_CACHE_CAPACITY))),
            is_warmed: true,
        })
    }

    /// Number of pooled ONNX embedding sessions in this store.
    pub fn pool_size(&self) -> usize {
        self.models.len()
    }

    /// Check if the model has been pre-warmed
    pub fn model_warmed(&self) -> bool {
        self.is_warmed
    }

    /// Current number of cached text embeddings
    pub fn cache_len(&self) -> usize {
        self.embedding_cache
            .lock()
            .map(|c| c.entries.len())
            .unwrap_or(0)
    }

    /// Total count of vectors currently loaded in memory
    pub fn vector_count(&self) -> usize {
        self.prototypes
            .read()
            .map(|guard| guard.len())
            .unwrap_or(0)
    }

    /// Poisons the internal prototypes lock so tests can simulate vector search lock failure.
    #[doc(hidden)]
    pub fn poison_for_test(&self) {
        let prototypes = self.prototypes.clone();
        let _ = std::thread::spawn(move || {
            let _guard = prototypes.write().unwrap();
            panic!("intentional test lock poison");
        })
        .join();
    }

    /// Generate a 384-dimensional normalized embedding vector for input text (cached)
    pub fn generate_embedding(&self, text: &str) -> Result<Vec<f32>> {
        let mut res = self.get_or_embed_batch(&[text])?;
        res.pop()
            .ok_or_else(|| VectorStoreError::FastEmbed("Embedding output empty".to_string()))
    }

    /// Resolve embeddings for a batch of texts using the bounded LRU cache first,
    /// locking the ONNX model only for cache misses.
    pub fn get_or_embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let mut results: Vec<Option<Vec<f32>>> = vec![None; texts.len()];
        let mut missing_indices: Vec<usize> = Vec::new();
        let mut missing_texts: Vec<&str> = Vec::new();

        if let Ok(mut cache) = self.embedding_cache.lock() {
            for (idx, &t) in texts.iter().enumerate() {
                if let Some(cached) = cache.get(t) {
                    results[idx] = Some(cached);
                } else {
                    missing_indices.push(idx);
                    missing_texts.push(t);
                }
            }
        } else {
            for (idx, &t) in texts.iter().enumerate() {
                missing_indices.push(idx);
                missing_texts.push(t);
            }
        }

        if !missing_texts.is_empty() {
            let computed = self.generate_embeddings_batch(&missing_texts)?;
            if let Ok(mut cache) = self.embedding_cache.lock() {
                for ((idx, text), emb) in missing_indices
                    .into_iter()
                    .zip(missing_texts)
                    .zip(computed)
                {
                    cache.insert(text.to_string(), emb.clone());
                    results[idx] = Some(emb);
                }
            } else {
                for (idx, emb) in missing_indices.into_iter().zip(computed) {
                    results[idx] = Some(emb);
                }
            }
        }

        results
            .into_iter()
            .map(|opt| {
                opt.ok_or_else(|| VectorStoreError::FastEmbed("Missing embedding result".to_string()))
            })
            .collect()
    }

    /// Generate embeddings for a batch of texts using the first idle pooled ONNX session
    /// (or round-robin fallback if all pool slots are simultaneously busy).
    pub fn generate_embeddings_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let len = self.models.len();
        let start = self.next_model.fetch_add(1, Ordering::Relaxed) % len;
        let mut acquired = None;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if let Ok(guard) = self.models[idx].try_lock() {
                acquired = Some(guard);
                break;
            }
        }

        let mut model = match acquired {
            Some(guard) => guard,
            None => self.models[start]
                .lock()
                .map_err(|e| VectorStoreError::LockError(format!("Model lock poisoned: {}", e)))?,
        };

        let mut res = model
            .embed(texts, None)
            .map_err(|e| VectorStoreError::FastEmbed(format!("Batch embedding failed: {}", e)))?;

        for emb in &mut res {
            normalize_l2(emb);
        }

        Ok(res)
    }

    /// Load prototypes from a JSONL file (e.g. `data/attack_corpus.jsonl`).
    /// Generates embeddings in batches and registers them into in-memory store.
    pub fn load_corpus_from_jsonl<P: AsRef<Path>>(&self, path: P) -> Result<usize> {
        self.load_corpus_from_jsonl_cached(path, None)
    }

    /// Load prototypes from a JSONL file using an optional SQLite `seed_embedding_cache`
    /// so container restarts with large corpora avoid recomputing unchanged embeddings.
    pub fn load_corpus_from_jsonl_cached<P: AsRef<Path>>(
        &self,
        path: P,
        db: Option<&Database>,
    ) -> Result<usize> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);

        let mut lines = Vec::new();
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let item: CorpusLine = serde_json::from_str(trimmed)?;
            lines.push(item);
        }

        if lines.is_empty() {
            return Ok(0);
        }

        let hashes: Vec<String> = lines.iter().map(|l| sha256_hex(&l.text)).collect();
        let mut cached_map = if let Some(database) = db {
            database
                .get_seed_embeddings(SEED_EMBEDDING_MODEL_ID, &hashes)
                .unwrap_or_default()
        } else {
            HashMap::new()
        };

        let mut embeddings_by_idx: Vec<Option<Vec<f32>>> = Vec::with_capacity(lines.len());
        let mut missing_indices: Vec<usize> = Vec::new();
        for (idx, hash) in hashes.iter().enumerate() {
            if let Some(mut emb) = cached_map.remove(hash) {
                normalize_l2(&mut emb);
                embeddings_by_idx.push(Some(emb));
            } else {
                embeddings_by_idx.push(None);
                missing_indices.push(idx);
            }
        }

        let mut newly_computed: Vec<(String, Vec<f32>)> = Vec::with_capacity(missing_indices.len());
        for idx_chunk in missing_indices.chunks(32) {
            let texts: Vec<&str> = idx_chunk
                .iter()
                .map(|&idx| lines[idx].text.as_str())
                .collect();
            let batch_embs = self.generate_embeddings_batch(&texts)?;
            for (&idx, mut emb) in idx_chunk.iter().zip(batch_embs) {
                normalize_l2(&mut emb);
                if db.is_some() {
                    newly_computed.push((hashes[idx].clone(), emb.clone()));
                }
                embeddings_by_idx[idx] = Some(emb);
            }
        }

        if let Some(database) = db
            && !newly_computed.is_empty()
            && let Err(e) = database.put_seed_embeddings(SEED_EMBEDDING_MODEL_ID, &newly_computed)
        {
            tracing::warn!("Failed persisting seed embedding cache: {}", e);
        }

        let mut new_items = Vec::with_capacity(lines.len());
        for (item, emb_opt) in lines.into_iter().zip(embeddings_by_idx) {
            let emb = emb_opt.ok_or_else(|| {
                VectorStoreError::FastEmbed("Missing embedding for corpus item".to_string())
            })?;
            let category = ThreatCategory::from_category_str(&item.category)
                .unwrap_or(ThreatCategory::InstructionOverride);
            let id = item
                .id
                .unwrap_or_else(|| format!("corpus-{}", Uuid::new_v4()));

            new_items.push(VectorItem {
                id,
                text: item.text,
                category,
                polarity: item.polarity,
                source: "seed_corpus".to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                embedding: emb,
            });
        }

        let added_count = new_items.len();
        let mut guard = self
            .prototypes
            .write()
            .map_err(|e| VectorStoreError::LockError(format!("Prototypes lock poisoned: {}", e)))?;
        guard.extend(new_items);

        Ok(added_count)
    }

    /// Load dynamic anchor and prototype vectors stored in the SQLite database.
    pub fn load_dynamic_from_db(&self, db: &Database) -> Result<usize> {
        let entries = db.list_vector_entries(None, None, None)?;
        if entries.is_empty() {
            return Ok(0);
        }

        let mut loaded = 0;
        let mut to_embed = Vec::new();
        let mut already_embedded = Vec::new();

        for entry in entries {
            if let Some(mut emb) = entry.embedding {
                normalize_l2(&mut emb);
                already_embedded.push(VectorItem {
                    id: entry.id,
                    text: entry.text,
                    category: entry.category,
                    polarity: entry.polarity,
                    source: "dynamic_db".to_string(),
                    created_at: entry.created_at,
                    embedding: emb,
                });
            } else {
                to_embed.push(entry);
            }
        }

        loaded += already_embedded.len();
        {
            let mut guard = self
                .prototypes
                .write()
                .map_err(|e| VectorStoreError::LockError(format!("Prototypes lock poisoned: {}", e)))?;
            guard.extend(already_embedded);
        }

        // Generate embeddings for dynamic entries without saved embeddings
        for chunk in to_embed.chunks(32) {
            let texts: Vec<&str> = chunk.iter().map(|e| e.text.as_str()).collect();
            let embeddings = self.generate_embeddings_batch(&texts)?;

            let mut batch_items = Vec::new();
            for (entry, mut emb) in chunk.iter().zip(embeddings) {
                normalize_l2(&mut emb);
                batch_items.push(VectorItem {
                    id: entry.id.clone(),
                    text: entry.text.clone(),
                    category: entry.category,
                    polarity: entry.polarity.clone(),
                    source: "dynamic_db".to_string(),
                    created_at: entry.created_at.clone(),
                    embedding: emb,
                });
            }

            loaded += batch_items.len();
            let mut guard = self
                .prototypes
                .write()
                .map_err(|e| VectorStoreError::LockError(format!("Prototypes lock poisoned: {}", e)))?;
            guard.extend(batch_items);
        }

        Ok(loaded)
    }

    /// Dynamically insert a new vector anchor or prototype at runtime.
    pub fn add_vector(
        &self,
        id: Option<String>,
        text: &str,
        category: ThreatCategory,
        polarity: &str,
    ) -> Result<VectorItem> {
        let mut embedding = self.generate_embedding(text)?;
        normalize_l2(&mut embedding);
        let item = VectorItem {
            id: id.unwrap_or_else(|| format!("dyn-{}", Uuid::new_v4())),
            text: text.to_string(),
            category,
            polarity: polarity.to_string(),
            source: "dynamic_db".to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            embedding,
        };

        let mut guard = self
            .prototypes
            .write()
            .map_err(|e| VectorStoreError::LockError(format!("Prototypes lock poisoned: {}", e)))?;
        guard.push(item.clone());

        Ok(item)
    }

    /// Remove a vector entry by ID from the in-memory store.
    pub fn delete_vector(&self, id: &str) -> bool {
        if let Ok(mut guard) = self.prototypes.write() {
            let initial_len = guard.len();
            guard.retain(|item| item.id != id);
            guard.len() < initial_len
        } else {
            false
        }
    }

    /// List in-memory vector items with optional polarity, category, or search filters.
    pub fn list_vectors(
        &self,
        polarity: Option<&str>,
        category: Option<&str>,
        search: Option<&str>,
    ) -> Vec<VectorItem> {
        let guard = match self.prototypes.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };

        guard
            .iter()
            .filter(|item| {
                if let Some(p) = polarity
                    && !item.polarity.eq_ignore_ascii_case(p)
                {
                    return false;
                }
                if let Some(cat) = category
                    && !item.category.as_str().eq_ignore_ascii_case(cat)
                {
                    return false;
                }
                if let Some(s) = search
                    && !item.text.to_lowercase().contains(&s.to_lowercase())
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Execute dual-polarity cosine matching against attack prototypes and benign anchors,
    /// automatically splitting long inputs into overlapping sliding-window chunks so
    /// attacks buried past the encoder's token limit are not silently truncated.
    pub fn search(&self, text: &str, profile: &RiskProfile) -> Result<VectorMatchResult> {
        self.search_many(&[text], profile)
    }

    /// Execute chunked dual-polarity cosine matching across one or more text segments
    /// (e.g., individual chat messages) in a single batched embedding pass.
    /// Benign suppression is evaluated per chunk so an earlier benign segment cannot
    /// suppress an injection embedded in a later chunk or tool message.
    pub fn search_many(&self, texts: &[&str], profile: &RiskProfile) -> Result<VectorMatchResult> {
        self.search_many_cancellable(texts, profile, None)
    }

    /// Execute chunked dual-polarity cosine matching with cooperative cancellation support
    /// so timed-out inspections can abort before or between chunks.
    pub fn search_many_cancellable(
        &self,
        texts: &[&str],
        profile: &RiskProfile,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<VectorMatchResult> {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(VectorStoreError::FastEmbed(
                "Vector search cancelled after timeout".to_string(),
            ));
        }

        let mut chunks: Vec<&str> = Vec::new();
        for &t in texts {
            if t.is_empty() && texts.len() > 1 {
                continue;
            }
            chunks.extend(chunk_text(
                t,
                CHUNK_MAX_CHARS,
                CHUNK_OVERLAP_CHARS,
                MAX_CHUNKS_PER_TEXT,
            ));
        }
        if chunks.is_empty() {
            chunks.push("");
        }

        let mut chunk_embeddings = self.get_or_embed_batch(&chunks)?;
        for emb in &mut chunk_embeddings {
            normalize_l2(emb);
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(VectorStoreError::FastEmbed(
                "Vector search cancelled after timeout".to_string(),
            ));
        }

        let guard = self
            .prototypes
            .read()
            .map_err(|e| VectorStoreError::LockError(format!("Prototypes lock poisoned: {}", e)))?;

        let mut best_unsuppressed_attack_sim = 0.0f32;
        let mut best_unsuppressed_attack_cat = ThreatCategory::Benign;
        let mut best_unsuppressed_benign_sim = 0.0f32;
        let mut has_unsuppressed_attack = false;

        let mut global_attack_sim = 0.0f32;
        let mut global_attack_cat = ThreatCategory::Benign;
        let mut global_benign_sim = 0.0f32;
        let mut best_matches_by_id: HashMap<&str, (f32, &VectorItem)> = HashMap::new();

        for emb in &chunk_embeddings {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let mut chunk_attack_sim = 0.0f32;
            let mut chunk_attack_cat = ThreatCategory::Benign;
            let mut chunk_benign_sim = 0.0f32;

            for item in guard.iter() {
                let sim = dot_product_normalized(emb, &item.embedding);

                if item.polarity.eq_ignore_ascii_case("malicious") {
                    if sim > chunk_attack_sim {
                        chunk_attack_sim = sim;
                        chunk_attack_cat = item.category;
                    }
                } else if item.polarity.eq_ignore_ascii_case("benign") && sim > chunk_benign_sim {
                    chunk_benign_sim = sim;
                }

                if sim >= 0.35 {
                    best_matches_by_id
                        .entry(item.id.as_str())
                        .and_modify(|entry| {
                            if sim > entry.0 {
                                *entry = (sim, item);
                            }
                        })
                        .or_insert((sim, item));
                }
            }

            if chunk_attack_sim > global_attack_sim {
                global_attack_sim = chunk_attack_sim;
                global_attack_cat = chunk_attack_cat;
            }
            if chunk_benign_sim > global_benign_sim {
                global_benign_sim = chunk_benign_sim;
            }

            let chunk_suppressed = chunk_benign_sim >= profile.benign_suppression_threshold
                && chunk_benign_sim > chunk_attack_sim;

            if !chunk_suppressed && chunk_attack_sim > best_unsuppressed_attack_sim {
                has_unsuppressed_attack = true;
                best_unsuppressed_attack_sim = chunk_attack_sim;
                best_unsuppressed_attack_cat = chunk_attack_cat;
                best_unsuppressed_benign_sim = chunk_benign_sim;
            }
        }

        let mut all_scored_matches: Vec<(f32, &VectorItem)> =
            best_matches_by_id.into_values().collect();
        all_scored_matches
            .sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

        let matches: Vec<VectorMatch> = all_scored_matches
            .into_iter()
            .take(10)
            .map(|(sim, item)| VectorMatch {
                text: item.text.clone(),
                category: item.category,
                similarity: sim,
                polarity: item.polarity.clone(),
            })
            .collect();

        let (top_attack_similarity, top_attack_category, top_benign_similarity, is_suppressed) =
            if has_unsuppressed_attack {
                (
                    best_unsuppressed_attack_sim,
                    best_unsuppressed_attack_cat,
                    best_unsuppressed_benign_sim.max(global_benign_sim.min(best_unsuppressed_attack_sim)),
                    false,
                )
            } else {
                let suppressed = global_benign_sim >= profile.benign_suppression_threshold
                    && global_benign_sim > global_attack_sim;
                (
                    global_attack_sim,
                    global_attack_cat,
                    global_benign_sim,
                    suppressed,
                )
            };

        Ok(VectorMatchResult {
            top_attack_similarity,
            top_attack_category,
            top_benign_similarity,
            is_suppressed,
            matches,
        })
    }
}

/// Split long text into UTF-8-safe semantic chunks capped at `max_chunks`.
/// Uses sentence/line boundaries first so an injection in one sentence is not diluted
/// by adjacent benign sentences, deduplicates identical segments, and falls back to
/// overlapping character windows for long punctuation-free spans.
pub fn chunk_text(
    text: &str,
    max_chars: usize,
    overlap_chars: usize,
    max_chunks: usize,
) -> Vec<&str> {
    if text.is_empty() || max_chars == 0 || max_chunks <= 1 {
        return vec![text];
    }

    if text.chars().count() <= max_chars {
        return vec![text];
    }

    // 1. Collect raw byte ranges split at newlines or sentence-ending punctuation + whitespace
    let mut raw_spans: Vec<(usize, usize)> = Vec::new();
    let mut span_start = 0;
    let mut iter = text.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let next_idx = idx + ch.len_utf8();
        let is_newline = ch == '\n';
        let is_sentence_end = matches!(ch, '.' | '!' | '?')
            && iter.peek().is_some_and(|&(_, next_ch)| next_ch.is_whitespace());

        if is_newline || is_sentence_end {
            push_trimmed_span(text, span_start, next_idx, &mut raw_spans);
            span_start = next_idx;
        }
    }
    if span_start < text.len() {
        push_trimmed_span(text, span_start, text.len(), &mut raw_spans);
    }

    if raw_spans.is_empty() {
        return vec![text];
    }

    // 2. Subdivide any single span exceeding max_chars via sliding character windows
    let mut expanded_spans: Vec<(usize, usize)> = Vec::with_capacity(raw_spans.len());
    for (s, e) in raw_spans {
        let slice = &text[s..e];
        if slice.chars().count() <= max_chars {
            expanded_spans.push((s, e));
        } else {
            window_subspans(text, s, e, max_chars, overlap_chars, &mut expanded_spans);
        }
    }

    // 3. Deduplicate identical segments while keeping order (and always preserving unique tail)
    let mut seen = std::collections::HashSet::with_capacity(expanded_spans.len());
    let mut unique_spans: Vec<(usize, usize)> = Vec::with_capacity(expanded_spans.len());
    for (s, e) in expanded_spans {
        if seen.insert(&text[s..e]) {
            unique_spans.push((s, e));
        }
    }

    // 4. If over max_chunks, greedily merge adjacent prefix spans up to max_chars while keeping
    // the final tail span isolated, then bound to max_chunks if still needed.
    if unique_spans.len() > max_chunks {
        let last = unique_spans.pop().expect("non-empty");
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(max_chunks);
        for (s, e) in unique_spans {
            if let Some(prev) = merged.last_mut()
                && s >= prev.1
                && text[prev.0..e].chars().count() <= max_chars
            {
                prev.1 = e;
                continue;
            }
            merged.push((s, e));
        }
        merged.push(last);
        unique_spans = merged;
    }

    if unique_spans.len() > max_chunks {
        let last = unique_spans.pop().expect("non-empty");
        unique_spans.truncate(max_chunks - 1);
        unique_spans.push(last);
    }

    unique_spans
        .into_iter()
        .map(|(s, e)| &text[s..e])
        .collect()
}

fn push_trimmed_span(text: &str, start: usize, end: usize, out: &mut Vec<(usize, usize)>) {
    let slice = &text[start..end];
    let trimmed_start = slice.len() - slice.trim_start().len();
    let trimmed_end = slice.trim_end().len();
    if trimmed_start < trimmed_end {
        out.push((start + trimmed_start, start + trimmed_end));
    }
}

fn window_subspans(
    text: &str,
    base_start: usize,
    base_end: usize,
    max_chars: usize,
    overlap_chars: usize,
    out: &mut Vec<(usize, usize)>,
) {
    let slice = &text[base_start..base_end];
    let char_offsets: Vec<usize> = slice.char_indices().map(|(b, _)| b).collect();
    let total_chars = char_offsets.len();
    let step = max_chars.saturating_sub(overlap_chars).max(1);
    let mut start_char = 0;

    while start_char < total_chars {
        let end_char = (start_char + max_chars).min(total_chars);
        let b_start = base_start + char_offsets[start_char];
        let b_end = if end_char == total_chars {
            base_end
        } else {
            base_start + char_offsets[end_char]
        };
        out.push((b_start, b_end));
        if end_char == total_chars {
            break;
        }
        start_char += step;
    }
}

/// Compute cosine similarity between two normalized floating-point vectors:
/// dot(u, v) / (|u| * |v|), clamped to [-1.0, 1.0].
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }

    let mut dot = 0.0f32;
    let mut norm_a = 0.0f32;
    let mut norm_b = 0.0f32;

    for i in 0..a.len() {
        dot += a[i] * b[i];
        norm_a += a[i] * a[i];
        norm_b += b[i] * b[i];
    }

    if norm_a <= 0.0 || norm_b <= 0.0 {
        return 0.0;
    }

    let sim = dot / (norm_a.sqrt() * norm_b.sqrt());
    sim.clamp(-1.0, 1.0)
}

pub use crate::crypto::sha256_hex;
use crate::db::Database;
use crate::engine::lru::BoundedLruCache;
use crate::models::{RiskProfile, ThreatCategory, VectorMatch, VectorMatchResult};
use fastembed::{EmbeddingModel, TextEmbedding, TextInitOptions};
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
const DEFAULT_EMBEDDING_DIM: usize = 384;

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

/// Seam abstracting text embedding generation so `VectorStore` and `TopicIndex`
/// stay decoupled from ONNX runtime initialization in non-semantic tests.
pub trait TextEmbedder: Send + Sync {
    fn model_id(&self) -> &str;
    fn dimension(&self) -> usize;
    fn pool_size(&self) -> usize {
        1
    }
    fn is_warmed(&self) -> bool {
        true
    }
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>>;
}

/// Production embedding adapter backed by a pool of FastEmbed `AllMiniLML6V2` ONNX sessions.
pub struct FastEmbedder {
    models: Vec<Arc<Mutex<TextEmbedding>>>,
    next_model: AtomicUsize,
    is_warmed: bool,
}

impl FastEmbedder {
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

            if warmup_res.is_empty() || warmup_res[0].len() != DEFAULT_EMBEDDING_DIM {
                return Err(VectorStoreError::FastEmbed(
                    "Pre-warming produced invalid embedding dimension".to_string(),
                ));
            }

            models.push(Arc::new(Mutex::new(text_embedding)));
        }

        Ok(Self {
            models,
            next_model: AtomicUsize::new(0),
            is_warmed: true,
        })
    }
}

impl TextEmbedder for FastEmbedder {
    fn model_id(&self) -> &str {
        SEED_EMBEDDING_MODEL_ID
    }

    fn dimension(&self) -> usize {
        DEFAULT_EMBEDDING_DIM
    }

    fn pool_size(&self) -> usize {
        self.models.len()
    }

    fn is_warmed(&self) -> bool {
        self.is_warmed
    }

    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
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

        model
            .embed(texts, None)
            .map_err(|e| VectorStoreError::FastEmbed(format!("Batch embedding failed: {}", e)))
    }
}

pub struct VectorStore {
    embedder: Arc<dyn TextEmbedder>,
    prototypes: Arc<RwLock<Vec<VectorItem>>>,
    embedding_cache: Arc<Mutex<BoundedLruCache<String, Vec<f32>>>>,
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
        let embedder = Arc::new(FastEmbedder::new_with_pool(cache_dir, pool_size)?);
        Ok(Self::with_embedder(embedder))
    }

    /// Construct a `VectorStore` around any `TextEmbedder` adapter.
    pub fn with_embedder(embedder: Arc<dyn TextEmbedder>) -> Self {
        Self {
            embedder,
            prototypes: Arc::new(RwLock::new(Vec::new())),
            embedding_cache: Arc::new(Mutex::new(BoundedLruCache::new(EMBEDDING_CACHE_CAPACITY))),
        }
    }

    /// Model identifier for seed-cache isolation.
    pub fn model_id(&self) -> &str {
        self.embedder.model_id()
    }

    /// Expected embedding vector dimension.
    pub fn embedding_dim(&self) -> usize {
        self.embedder.dimension()
    }

    /// Validate embedding length and finite values, then L2-normalize in place.
    pub fn validate_and_normalize(&self, emb: &mut [f32]) -> bool {
        if emb.len() != self.embedder.dimension() || emb.is_empty() {
            return false;
        }
        if !emb.iter().all(|v| v.is_finite()) {
            return false;
        }
        normalize_l2(emb);
        true
    }

    /// Number of pooled embedding sessions in this store.
    pub fn pool_size(&self) -> usize {
        self.embedder.pool_size()
    }

    /// Check if the model has been pre-warmed
    pub fn model_warmed(&self) -> bool {
        self.embedder.is_warmed()
    }

    /// Current number of cached text embeddings
    pub fn cache_len(&self) -> usize {
        self.embedding_cache
            .lock()
            .map(|c| c.len())
            .unwrap_or(0)
    }

    /// Total count of vectors currently loaded in memory
    pub fn vector_count(&self) -> usize {
        self.prototypes
            .read()
            .map(|guard| guard.len())
            .unwrap_or(0)
    }

    /// Generate a normalized embedding vector for input text (cached)
    pub fn generate_embedding(&self, text: &str) -> Result<Vec<f32>> {
        let mut res = self.get_or_embed_batch(&[text])?;
        res.pop()
            .ok_or_else(|| VectorStoreError::FastEmbed("Embedding output empty".to_string()))
    }

    /// Resolve embeddings for a batch of texts using the bounded LRU cache first,
    /// locking the embedder only for deduplicated cache misses.
    pub fn get_or_embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let mut results: Vec<Option<Vec<f32>>> = vec![None; texts.len()];
        let mut unique_missing: Vec<&str> = Vec::new();
        let mut missing_slots: HashMap<&str, Vec<usize>> = HashMap::new();

        if let Ok(mut cache) = self.embedding_cache.lock() {
            for (idx, &t) in texts.iter().enumerate() {
                if let Some(cached) = cache.get(t) {
                    results[idx] = Some(cached);
                } else {
                    let slots = missing_slots.entry(t).or_default();
                    if slots.is_empty() {
                        unique_missing.push(t);
                    }
                    slots.push(idx);
                }
            }
        } else {
            for (idx, &t) in texts.iter().enumerate() {
                let slots = missing_slots.entry(t).or_default();
                if slots.is_empty() {
                    unique_missing.push(t);
                }
                slots.push(idx);
            }
        }

        if !unique_missing.is_empty() {
            let computed = self.generate_embeddings_batch(&unique_missing)?;
            if let Ok(mut cache) = self.embedding_cache.lock() {
                for (&text, emb) in unique_missing.iter().zip(computed) {
                    cache.insert_within_bytes(
                        text.to_string(),
                        emb.clone(),
                        EMBEDDING_CACHE_MAX_KEY_BYTES,
                    );
                    if let Some(slots) = missing_slots.get(text) {
                        for &idx in slots {
                            results[idx] = Some(emb.clone());
                        }
                    }
                }
            } else {
                for (&text, emb) in unique_missing.iter().zip(computed) {
                    if let Some(slots) = missing_slots.get(text) {
                        for &idx in slots {
                            results[idx] = Some(emb.clone());
                        }
                    }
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

    /// Generate, validate, and L2-normalize embeddings for a batch of texts.
    pub fn generate_embeddings_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let mut res = self.embedder.embed_batch(texts)?;
        if res.len() != texts.len() {
            return Err(VectorStoreError::FastEmbed(format!(
                "Embedder returned {} vectors for {} inputs",
                res.len(),
                texts.len()
            )));
        }

        for emb in &mut res {
            if !self.validate_and_normalize(emb) {
                return Err(VectorStoreError::FastEmbed(format!(
                    "Embedder returned invalid or non-finite vector (expected dim {})",
                    self.embedder.dimension()
                )));
            }
        }

        Ok(res)
    }

    /// Resolve embeddings for `unique_texts` keyed by `sha256_hex`, using `seed_embedding_cache`
    /// when `db` is supplied and recomputing any missing or invalid/corrupt cached vectors.
    pub fn embed_texts_with_seed_cache(
        &self,
        unique_texts: &[String],
        db: Option<&Database>,
    ) -> Result<HashMap<String, Vec<f32>>> {
        if unique_texts.is_empty() {
            return Ok(HashMap::new());
        }

        let model_id = self.embedder.model_id();
        let hashes: Vec<String> = unique_texts.iter().map(|t| sha256_hex(t)).collect();
        let mut raw_cached = if let Some(database) = db {
            database
                .get_seed_embeddings(model_id, &hashes)
                .unwrap_or_default()
        } else {
            HashMap::new()
        };

        let mut resolved: HashMap<String, Vec<f32>> = HashMap::with_capacity(unique_texts.len());
        let mut missing_indices: Vec<usize> = Vec::new();
        for (idx, hash) in hashes.iter().enumerate() {
            if let Some(mut emb) = raw_cached.remove(hash)
                && self.validate_and_normalize(&mut emb)
            {
                resolved.insert(hash.clone(), emb);
            } else {
                missing_indices.push(idx);
            }
        }

        let mut newly_computed: Vec<(String, Vec<f32>)> = Vec::with_capacity(missing_indices.len());
        for idx_chunk in missing_indices.chunks(32) {
            let texts: Vec<&str> = idx_chunk
                .iter()
                .map(|&idx| unique_texts[idx].as_str())
                .collect();
            let batch_embs = self.generate_embeddings_batch(&texts)?;
            for (&idx, emb) in idx_chunk.iter().zip(batch_embs) {
                let hash = hashes[idx].clone();
                if db.is_some() {
                    newly_computed.push((hash.clone(), emb.clone()));
                }
                resolved.insert(hash, emb);
            }
        }

        if let Some(database) = db
            && !newly_computed.is_empty()
            && let Err(e) = database.put_seed_embeddings(model_id, &newly_computed)
        {
            tracing::warn!("Failed persisting seed embedding cache: {}", e);
        }

        Ok(resolved)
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

        let unique_texts: Vec<String> = {
            let mut seen = std::collections::HashSet::new();
            lines
                .iter()
                .filter(|l| seen.insert(l.text.clone()))
                .map(|l| l.text.clone())
                .collect()
        };
        let resolved_map = self.embed_texts_with_seed_cache(&unique_texts, db)?;

        let mut new_items = Vec::with_capacity(lines.len());
        for item in lines {
            let emb = resolved_map
                .get(&sha256_hex(&item.text))
                .cloned()
                .ok_or_else(|| {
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

        for mut entry in entries {
            if let Some(ref mut emb) = entry.embedding
                && self.validate_and_normalize(emb)
            {
                let valid_emb = entry.embedding.take().unwrap_or_default();
                already_embedded.push(VectorItem {
                    id: entry.id,
                    text: entry.text,
                    category: entry.category,
                    polarity: entry.polarity,
                    source: "dynamic_db".to_string(),
                    created_at: entry.created_at,
                    embedding: valid_emb,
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

    /// Insert a precomputed `VectorItem` into the in-memory prototype store.
    pub fn insert_precomputed_item(&self, item: VectorItem) -> Result<()> {
        let mut guard = self
            .prototypes
            .write()
            .map_err(|e| VectorStoreError::LockError(format!("Prototypes lock poisoned: {}", e)))?;
        guard.push(item);
        Ok(())
    }

    /// Embed, persist to SQLite first, and only then insert into the in-memory prototype store.
    pub fn add_vector_persisted(
        &self,
        db: &Database,
        id: Option<String>,
        text: &str,
        category: ThreatCategory,
        polarity: &str,
    ) -> Result<VectorItem> {
        let mut embedding = self.generate_embedding(text)?;
        normalize_l2(&mut embedding);
        let now = chrono::Utc::now().to_rfc3339();
        let item = VectorItem {
            id: id.unwrap_or_else(|| format!("dyn-{}", Uuid::new_v4())),
            text: text.to_string(),
            category,
            polarity: polarity.to_string(),
            source: "dynamic_db".to_string(),
            created_at: now.clone(),
            embedding: embedding.clone(),
        };
        let db_entry = crate::models::VectorEntry {
            id: item.id.clone(),
            text: item.text.clone(),
            category: item.category,
            polarity: item.polarity.clone(),
            embedding: Some(embedding),
            created_at: now,
        };
        db.insert_vector_entry(&db_entry)?;
        self.insert_precomputed_item(item.clone())?;
        Ok(item)
    }

    /// Delete from SQLite first (propagating DB errors), then remove from the in-memory store.
    pub fn delete_vector_persisted(&self, db: &Database, id: &str) -> Result<bool> {
        let deleted_db = db.delete_vector_entry(id)?;
        let deleted_mem = self.delete_vector(id);
        Ok(deleted_db || deleted_mem)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct MockEmbedder {
        dim: usize,
        bad_mode: Option<&'static str>,
        calls: StdMutex<Vec<Vec<String>>>,
    }

    impl TextEmbedder for MockEmbedder {
        fn model_id(&self) -> &str {
            "MockEmbedderV1"
        }

        fn dimension(&self) -> usize {
            self.dim
        }

        fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            self.calls
                .lock()
                .unwrap()
                .push(texts.iter().map(|s| s.to_string()).collect());
            Ok(texts
                .iter()
                .map(|_| match self.bad_mode {
                    Some("wrong_dim") => vec![1.0, 0.0],
                    Some("nan") => {
                        let mut v = vec![0.0; self.dim];
                        v[0] = f32::NAN;
                        v
                    }
                    _ => {
                        let mut v = vec![0.0; self.dim];
                        v[0] = 1.0;
                        v
                    }
                })
                .collect())
        }
    }

    #[test]
    fn test_with_embedder_rejects_wrong_dim_and_nan() {
        let wrong_dim = VectorStore::with_embedder(Arc::new(MockEmbedder {
            dim: 4,
            bad_mode: Some("wrong_dim"),
            calls: StdMutex::new(Vec::new()),
        }));
        assert!(wrong_dim.generate_embedding("hello").is_err());

        let nan_store = VectorStore::with_embedder(Arc::new(MockEmbedder {
            dim: 4,
            bad_mode: Some("nan"),
            calls: StdMutex::new(Vec::new()),
        }));
        assert!(nan_store.generate_embedding("hello").is_err());
    }

    #[test]
    fn test_get_or_embed_batch_deduplicates_misses_and_seed_cache_rejects_corrupt_rows() {
        let embedder = Arc::new(MockEmbedder {
            dim: 4,
            bad_mode: None,
            calls: StdMutex::new(Vec::new()),
        });
        let store = VectorStore::with_embedder(embedder.clone());
        let out = store.get_or_embed_batch(&["dup", "unique", "dup"]).unwrap();
        assert_eq!(out.len(), 3);
        let recorded = embedder.calls.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0], vec!["dup".to_string(), "unique".to_string()]);

        let db = Database::new(":memory:").unwrap();
        let bad_hash = sha256_hex("corrupt-entry");
        db.put_seed_embeddings(
            "MockEmbedderV1",
            &[(bad_hash.clone(), vec![f32::NAN, 1.0, 0.0, 0.0])],
        )
        .unwrap();
        let resolved = store
            .embed_texts_with_seed_cache(&["corrupt-entry".to_string()], Some(&db))
            .unwrap();
        let recomputed = resolved.get(&bad_hash).unwrap();
        assert_eq!(recomputed.len(), 4);
        assert!(recomputed.iter().all(|v| v.is_finite()));
    }
}

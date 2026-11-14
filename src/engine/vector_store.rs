use crate::db::Database;
use crate::models::{RiskProfile, ThreatCategory, VectorMatch, VectorMatchResult};
use fastembed::{EmbeddingModel, TextEmbedding, TextInitOptions};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use uuid::Uuid;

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

pub struct VectorStore {
    model: Arc<Mutex<TextEmbedding>>,
    prototypes: Arc<RwLock<Vec<VectorItem>>>,
    is_warmed: bool,
}

impl VectorStore {
    /// Initialize a new VectorStore instance using AllMiniLML6V2 ONNX model.
    /// Immediately pre-warms the model by computing a warm-up embedding.
    pub fn new(cache_dir: Option<PathBuf>) -> Result<Self> {
        let mut options = TextInitOptions::new(EmbeddingModel::AllMiniLML6V2);
        if let Some(dir) = cache_dir {
            options = options.with_cache_dir(dir);
        }

        let mut text_embedding = TextEmbedding::try_new(options)
            .map_err(|e| VectorStoreError::FastEmbed(format!("Failed to initialize TextEmbedding: {}", e)))?;

        // Pre-warming on boot
        let warmup_res = text_embedding
            .embed(vec!["warmup initialization query for vector store"], None)
            .map_err(|e| VectorStoreError::FastEmbed(format!("Failed pre-warming embedding: {}", e)))?;

        if warmup_res.is_empty() || warmup_res[0].len() != 384 {
            return Err(VectorStoreError::FastEmbed(
                "Pre-warming produced invalid embedding dimension".to_string(),
            ));
        }

        Ok(Self {
            model: Arc::new(Mutex::new(text_embedding)),
            prototypes: Arc::new(RwLock::new(Vec::new())),
            is_warmed: true,
        })
    }

    /// Check if the model has been pre-warmed
    pub fn model_warmed(&self) -> bool {
        self.is_warmed
    }

    /// Total count of vectors currently loaded in memory
    pub fn vector_count(&self) -> usize {
        self.prototypes
            .read()
            .map(|guard| guard.len())
            .unwrap_or(0)
    }

    /// Generate a 384-dimensional normalized embedding vector for input text
    pub fn generate_embedding(&self, text: &str) -> Result<Vec<f32>> {
        let mut model = self
            .model
            .lock()
            .map_err(|e| VectorStoreError::LockError(format!("Model lock poisoned: {}", e)))?;

        let res = model
            .embed(vec![text], None)
            .map_err(|e| VectorStoreError::FastEmbed(format!("Embedding generation failed: {}", e)))?;

        res.into_iter()
            .next()
            .ok_or_else(|| VectorStoreError::FastEmbed("Embedding output empty".to_string()))
    }

    /// Generate embeddings for a batch of texts
    pub fn generate_embeddings_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let mut model = self
            .model
            .lock()
            .map_err(|e| VectorStoreError::LockError(format!("Model lock poisoned: {}", e)))?;

        let res = model
            .embed(texts, None)
            .map_err(|e| VectorStoreError::FastEmbed(format!("Batch embedding failed: {}", e)))?;

        Ok(res)
    }

    /// Load prototypes from a JSONL file (e.g. `data/attack_corpus.jsonl`).
    /// Generates embeddings in batches and registers them into in-memory store.
    pub fn load_corpus_from_jsonl<P: AsRef<Path>>(&self, path: P) -> Result<usize> {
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

        let mut new_items = Vec::with_capacity(lines.len());
        // Batch embeddings in chunks of 32
        for chunk in lines.chunks(32) {
            let texts: Vec<&str> = chunk.iter().map(|item| item.text.as_str()).collect();
            let embeddings = self.generate_embeddings_batch(&texts)?;

            for (item, emb) in chunk.iter().zip(embeddings) {
                let category = ThreatCategory::from_category_str(&item.category)
                    .unwrap_or(ThreatCategory::InstructionOverride);
                let id = item
                    .id
                    .clone()
                    .unwrap_or_else(|| format!("corpus-{}", Uuid::new_v4()));

                new_items.push(VectorItem {
                    id,
                    text: item.text.clone(),
                    category,
                    polarity: item.polarity.clone(),
                    embedding: emb,
                });
            }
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
            if let Some(emb) = entry.embedding {
                already_embedded.push(VectorItem {
                    id: entry.id,
                    text: entry.text,
                    category: entry.category,
                    polarity: entry.polarity,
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
            for (entry, emb) in chunk.iter().zip(embeddings) {
                batch_items.push(VectorItem {
                    id: entry.id.clone(),
                    text: entry.text.clone(),
                    category: entry.category,
                    polarity: entry.polarity.clone(),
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
        let embedding = self.generate_embedding(text)?;
        let item = VectorItem {
            id: id.unwrap_or_else(|| format!("dyn-{}", Uuid::new_v4())),
            text: text.to_string(),
            category,
            polarity: polarity.to_string(),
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

    /// Execute dual-polarity cosine matching against attack prototypes and benign anchors.
    /// When `max_benign_sim >= profile.benign_suppression_threshold` and `max_benign_sim > top_attack_sim`,
    /// `is_suppressed` is set to true.
    pub fn search(&self, text: &str, profile: &RiskProfile) -> Result<VectorMatchResult> {
        let input_embedding = self.generate_embedding(text)?;

        let guard = self
            .prototypes
            .read()
            .map_err(|e| VectorStoreError::LockError(format!("Prototypes lock poisoned: {}", e)))?;

        let mut top_attack_similarity = 0.0f32;
        let mut top_attack_category = ThreatCategory::Benign;
        let mut top_benign_similarity = 0.0f32;
        let mut all_scored_matches: Vec<(f32, &VectorItem)> = Vec::new();

        for item in guard.iter() {
            let sim = cosine_similarity(&input_embedding, &item.embedding);

            if item.polarity.eq_ignore_ascii_case("malicious") {
                if sim > top_attack_similarity {
                    top_attack_similarity = sim;
                    top_attack_category = item.category;
                }
            } else if item.polarity.eq_ignore_ascii_case("benign") && sim > top_benign_similarity {
                top_benign_similarity = sim;
            }

            // Keep matches above 0.35 similarity for response inspection
            if sim >= 0.35 {
                all_scored_matches.push((sim, item));
            }
        }

        // Sort matches descending by similarity
        all_scored_matches.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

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

        // Benign vector suppression rule:
        // Attenuates vector risk when max_benign_sim >= suppression_threshold (default 0.85) AND max_benign_sim > top_attack_sim
        let is_suppressed = top_benign_similarity >= profile.benign_suppression_threshold
            && top_benign_similarity > top_attack_similarity;

        Ok(VectorMatchResult {
            top_attack_similarity,
            top_attack_category,
            top_benign_similarity,
            is_suppressed,
            matches,
        })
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

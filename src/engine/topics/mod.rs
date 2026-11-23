use crate::db::{Database, StoredTopicRecord};
use crate::engine::vector_store::{VectorStore, sha256_hex};
use crate::models::{Topic, TopicAction, TopicKind, TopicMatchDetail, TopicScope};
use chrono::Utc;
use regex::RegexSet;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::RwLock;

mod eval;

pub(super) const TOPIC_CHUNK_MAX_CHARS: usize = 280;
pub(super) const TOPIC_CHUNK_OVERLAP_CHARS: usize = 80;
pub(super) const TOPIC_MAX_CHUNKS: usize = 20;
pub(super) const COUNTER_SUPPRESSION_MIN_SIM: f32 = 0.80;
const SEED_MODEL_ID: &str = "AllMiniLML6V2";

#[derive(Debug, Clone)]
pub struct CompiledTopic {
    pub topic: Topic,
    pub example_embeddings: Vec<Vec<f32>>,
    pub counter_embeddings: Vec<Vec<f32>>,
    pub keyword_regex_set: Option<RegexSet>,
}

#[derive(Debug, Clone)]
pub struct BorderlineTopicCandidate {
    pub topic: Topic,
    pub detail: TopicMatchDetail,
    pub target_text: String,
    pub is_allowlist_scope: bool,
    pub allowed_topic_names: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TopicEvalResult {
    pub matches: Vec<TopicMatchDetail>,
    pub triggered_restricted: Vec<TopicMatchDetail>,
    pub off_topic_detail: Option<TopicMatchDetail>,
    pub borderline_candidates: Vec<BorderlineTopicCandidate>,
}

impl TopicEvalResult {
    pub fn has_borderline(&self) -> bool {
        !self.borderline_candidates.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct StreamingTopicHit {
    pub blocked: bool,
    pub borderline: bool,
    pub detail: Option<TopicMatchDetail>,
    pub refusal_message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TopicPackLine {
    id: String,
    slug: String,
    name: String,
    kind: TopicKind,
    #[serde(default)]
    description: String,
    #[serde(default)]
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default = "default_threshold")]
    threshold: f32,
    #[serde(default)]
    action: TopicAction,
    #[serde(default)]
    scope: TopicScope,
    #[serde(default)]
    refusal_message: Option<String>,
    #[serde(default = "default_true")]
    is_builtin: bool,
}

fn default_threshold() -> f32 {
    0.62
}

fn default_true() -> bool {
    true
}

fn build_keyword_regex_set(keywords: &[String]) -> Option<RegexSet> {
    let patterns: Vec<String> = keywords
        .iter()
        .map(|k| k.trim())
        .filter(|k| !k.is_empty())
        .map(|k| {
            if k.starts_with("(?") {
                k.to_string()
            } else {
                format!("(?i){}", k)
            }
        })
        .collect();
    if patterns.is_empty() {
        return None;
    }
    match RegexSet::new(&patterns) {
        Ok(set) => Some(set),
        Err(e) => {
            tracing::warn!("Invalid topic keyword regex pattern skipped: {}", e);
            let escaped: Vec<String> = patterns
                .iter()
                .map(|p| format!("(?i){}", regex::escape(p.trim_start_matches("(?i)"))))
                .collect();
            RegexSet::new(&escaped).ok()
        }
    }
}

type TopicEmbeddingPair = (Vec<Vec<f32>>, Vec<Vec<f32>>);

fn compute_topic_embeddings(
    topic: &Topic,
    vector_store: &VectorStore,
) -> Result<TopicEmbeddingPair, String> {
    let mut pos_texts: Vec<&str> = Vec::with_capacity(topic.examples.len() + 1);
    if !topic.description.trim().is_empty() {
        pos_texts.push(topic.description.trim());
    }
    for ex in &topic.examples {
        if !ex.trim().is_empty() {
            pos_texts.push(ex.trim());
        }
    }
    let pos_embs = if pos_texts.is_empty() {
        Vec::new()
    } else {
        vector_store
            .get_or_embed_batch(&pos_texts)
            .map_err(|e| format!("Failed embedding topic examples: {}", e))?
    };

    let neg_texts: Vec<&str> = topic
        .counter_examples
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let neg_embs = if neg_texts.is_empty() {
        Vec::new()
    } else {
        vector_store
            .get_or_embed_batch(&neg_texts)
            .map_err(|e| format!("Failed embedding topic counter-examples: {}", e))?
    };

    Ok((pos_embs, neg_embs))
}

fn compile_topic(
    topic: Topic,
    example_embeddings: Vec<Vec<f32>>,
    counter_embeddings: Vec<Vec<f32>>,
) -> CompiledTopic {
    let keyword_regex_set = build_keyword_regex_set(&topic.keywords);
    CompiledTopic {
        topic,
        example_embeddings,
        counter_embeddings,
        keyword_regex_set,
    }
}

pub fn normalize_topic_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "CUSTOM".to_string()
    } else {
        trimmed
    }
}

pub fn restricted_rule_id(slug: &str) -> String {
    format!("TOP-RES-{}", normalize_topic_slug(slug))
}

pub fn is_small_talk_fallback(text: &str) -> bool {
    let normalized = text
        .trim()
        .trim_matches(|c: char| !c.is_alphanumeric() && !c.is_whitespace())
        .to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "hi" | "hello"
            | "hey"
            | "good morning"
            | "good afternoon"
            | "good evening"
            | "thanks"
            | "thank you"
            | "bye"
            | "goodbye"
            | "who are you"
            | "how are you"
            | "what can you do"
    )
}

pub struct TopicIndex {
    pub(super) topics: RwLock<HashMap<String, CompiledTopic>>,
}

impl Default for TopicIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl TopicIndex {
    pub fn new() -> Self {
        Self {
            topics: RwLock::new(HashMap::new()),
        }
    }

    pub fn topic_count(&self) -> usize {
        self.topics.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn list_compiled_topics(&self) -> Vec<Topic> {
        self.topics
            .read()
            .map(|g| g.values().map(|c| c.topic.clone()).collect())
            .unwrap_or_default()
    }

    pub fn get_topic(&self, id: &str) -> Option<Topic> {
        self.topics
            .read()
            .ok()
            .and_then(|g| g.get(id).map(|c| c.topic.clone()))
    }

    pub fn remove_topic(&self, id: &str) {
        if let Ok(mut guard) = self.topics.write() {
            guard.remove(id);
        }
    }

    pub fn load_from_db(
        &self,
        db: &Database,
        vector_store: &VectorStore,
    ) -> Result<usize, String> {
        let records = db
            .list_stored_topics()
            .map_err(|e| format!("Failed listing stored topics: {}", e))?;
        let mut compiled_map = HashMap::with_capacity(records.len());

        for rec in records {
            let (pos_embs, neg_embs) = match (rec.example_embeddings, rec.counter_embeddings) {
                (Some(p), Some(n)) => (p, n),
                _ => {
                    let (p, n) = compute_topic_embeddings(&rec.topic, vector_store)?;
                    let updated_rec = StoredTopicRecord {
                        topic: rec.topic.clone(),
                        example_embeddings: Some(p.clone()),
                        counter_embeddings: Some(n.clone()),
                    };
                    let _ = db.upsert_topic(&updated_rec);
                    (p, n)
                }
            };
            let id = rec.topic.id.clone();
            compiled_map.insert(id, compile_topic(rec.topic, pos_embs, neg_embs));
        }

        let count = compiled_map.len();
        let mut guard = self
            .topics
            .write()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
        *guard = compiled_map;
        Ok(count)
    }

    pub fn seed_from_jsonl_cached(
        &self,
        path: &Path,
        db: &Database,
        vector_store: &VectorStore,
    ) -> Result<usize, String> {
        if !path.is_file() {
            return self.load_from_db(db, vector_store);
        }

        let file = File::open(path).map_err(|e| format!("Failed opening topic packs: {}", e))?;
        let reader = BufReader::new(file);
        let mut packs = Vec::new();
        for line_res in reader.lines() {
            let line = line_res.map_err(|e| format!("Failed reading topic packs: {}", e))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pack: TopicPackLine = serde_json::from_str(trimmed)
                .map_err(|e| format!("Invalid topic pack JSONL line: {}", e))?;
            packs.push(pack);
        }

        // Only compute embeddings for packs not yet stored in SQLite
        let existing_ids: HashSet<String> = db
            .list_topics(None, None)
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.id)
            .collect();

        let missing_packs: Vec<TopicPackLine> = packs
            .into_iter()
            .filter(|p| !existing_ids.contains(&p.id))
            .collect();

        if !missing_packs.is_empty() {
            let mut all_texts: Vec<String> = Vec::new();
            for pack in &missing_packs {
                if !pack.description.trim().is_empty() {
                    all_texts.push(pack.description.trim().to_string());
                }
                for ex in &pack.examples {
                    if !ex.trim().is_empty() {
                        all_texts.push(ex.trim().to_string());
                    }
                }
                for cex in &pack.counter_examples {
                    if !cex.trim().is_empty() {
                        all_texts.push(cex.trim().to_string());
                    }
                }
            }

            let unique_texts: Vec<String> = {
                let mut seen = HashSet::new();
                all_texts
                    .into_iter()
                    .filter(|t| seen.insert(t.clone()))
                    .collect()
            };
            let hashes: Vec<String> = unique_texts.iter().map(|t| sha256_hex(t)).collect();
            let mut cached_map = db
                .get_seed_embeddings(SEED_MODEL_ID, &hashes)
                .unwrap_or_default();

            let mut missing_texts: Vec<(String, String)> = Vec::new();
            for (text, hash) in unique_texts.iter().zip(hashes.iter()) {
                if !cached_map.contains_key(hash) {
                    missing_texts.push((text.clone(), hash.clone()));
                }
            }

            let mut newly_computed: Vec<(String, Vec<f32>)> = Vec::with_capacity(missing_texts.len());
            for chunk in missing_texts.chunks(32) {
                let refs: Vec<&str> = chunk.iter().map(|(t, _)| t.as_str()).collect();
                let embs = vector_store
                    .generate_embeddings_batch(&refs)
                    .map_err(|e| format!("Failed embedding topic seed pack: {}", e))?;
                for ((_, hash), emb) in chunk.iter().zip(embs) {
                    newly_computed.push((hash.clone(), emb.clone()));
                    cached_map.insert(hash.clone(), emb);
                }
            }

            if !newly_computed.is_empty() {
                let _ = db.put_seed_embeddings(SEED_MODEL_ID, &newly_computed);
            }

            let now = Utc::now().to_rfc3339();
            for pack in missing_packs {
                let mut pos_embs = Vec::new();
                if !pack.description.trim().is_empty()
                    && let Some(emb) = cached_map.get(&sha256_hex(pack.description.trim()))
                {
                    pos_embs.push(emb.clone());
                }
                for ex in &pack.examples {
                    let t = ex.trim();
                    if !t.is_empty()
                        && let Some(emb) = cached_map.get(&sha256_hex(t))
                    {
                        pos_embs.push(emb.clone());
                    }
                }
                let mut neg_embs = Vec::new();
                for cex in &pack.counter_examples {
                    let t = cex.trim();
                    if !t.is_empty()
                        && let Some(emb) = cached_map.get(&sha256_hex(t))
                    {
                        neg_embs.push(emb.clone());
                    }
                }

                let topic = Topic {
                    id: pack.id,
                    slug: normalize_topic_slug(&pack.slug),
                    name: pack.name,
                    kind: pack.kind,
                    description: pack.description,
                    examples: pack.examples,
                    counter_examples: pack.counter_examples,
                    keywords: pack.keywords,
                    threshold: pack.threshold.clamp(0.10, 0.99),
                    action: pack.action,
                    scope: pack.scope,
                    refusal_message: pack.refusal_message,
                    is_builtin: pack.is_builtin,
                    created_at: now.clone(),
                    updated_at: now.clone(),
                };
                let rec = StoredTopicRecord {
                    topic,
                    example_embeddings: Some(pos_embs),
                    counter_embeddings: Some(neg_embs),
                };
                let _ = db.seed_topic_if_missing(&rec);
            }
        }

        self.load_from_db(db, vector_store)
    }

    pub fn compile_and_persist_topic(
        &self,
        mut topic: Topic,
        db: &Database,
        vector_store: &VectorStore,
    ) -> Result<Topic, String> {
        topic.slug = normalize_topic_slug(&topic.slug);
        topic.threshold = topic.threshold.clamp(0.10, 0.99);
        let (pos_embs, neg_embs) = compute_topic_embeddings(&topic, vector_store)?;
        let saved = db
            .upsert_topic(&StoredTopicRecord {
                topic,
                example_embeddings: Some(pos_embs.clone()),
                counter_embeddings: Some(neg_embs.clone()),
            })
            .map_err(|e| format!("Failed saving topic: {}", e))?;

        let compiled = compile_topic(saved.clone(), pos_embs, neg_embs);
        let mut guard = self
            .topics
            .write()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
        guard.insert(saved.id.clone(), compiled);
        Ok(saved)
    }
}

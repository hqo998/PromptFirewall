use crate::crypto::sha256_hex;
use crate::db::{Database, DbError, StoredTopicRecord};
use crate::engine::vector_store::VectorStore;
use crate::models::{Topic, TopicAction, TopicKind, TopicMatchDetail, TopicScope};
use chrono::Utc;
use regex::RegexSet;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::RwLock;

mod eval;

pub const MAX_TOPIC_LIST_ITEMS: usize = 100;
pub const MAX_TOPIC_ITEM_CHARS: usize = 2_000;
pub const MAX_TOTAL_TOPICS: usize = 500;
pub const MAX_TOPIC_NAME_CHARS: usize = 200;
pub const MAX_TOPIC_DESC_CHARS: usize = 4_000;
pub const MAX_TOPIC_REFUSAL_CHARS: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopicStoreError {
    Validation(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

impl fmt::Display for TopicStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) | Self::NotFound(msg) | Self::Conflict(msg) | Self::Internal(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for TopicStoreError {}

pub fn clean_topic_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty()
            && !out
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.chars().take(MAX_TOPIC_ITEM_CHARS).collect());
        }
    }
    out
}

pub fn validate_topic_threshold(raw: f32) -> Result<f32, TopicStoreError> {
    if !raw.is_finite() || !(0.0..=1.0).contains(&raw) {
        return Err(TopicStoreError::Validation(
            "Topic threshold must be between 0.0 and 1.0".to_string(),
        ));
    }
    Ok(raw.clamp(0.10, 0.99))
}

pub fn validate_topic(topic: &Topic) -> Result<(), TopicStoreError> {
    if topic.name.trim().is_empty() {
        return Err(TopicStoreError::Validation(
            "Topic name cannot be empty".to_string(),
        ));
    }
    if topic.name.chars().count() > MAX_TOPIC_NAME_CHARS {
        return Err(TopicStoreError::Validation(format!(
            "Topic name exceeds maximum length ({} chars)",
            MAX_TOPIC_NAME_CHARS
        )));
    }
    if topic.slug.trim().is_empty() {
        return Err(TopicStoreError::Validation(
            "Topic slug cannot be empty".to_string(),
        ));
    }
    if topic.description.chars().count() > MAX_TOPIC_DESC_CHARS {
        return Err(TopicStoreError::Validation(format!(
            "Topic description exceeds maximum length ({} chars)",
            MAX_TOPIC_DESC_CHARS
        )));
    }
    if let Some(ref refusal) = topic.refusal_message
        && refusal.chars().count() > MAX_TOPIC_REFUSAL_CHARS
    {
        return Err(TopicStoreError::Validation(format!(
            "Topic refusal_message exceeds maximum length ({} chars)",
            MAX_TOPIC_REFUSAL_CHARS
        )));
    }
    validate_topic_threshold(topic.threshold)?;
    if topic.examples.len() > MAX_TOPIC_LIST_ITEMS
        || topic.counter_examples.len() > MAX_TOPIC_LIST_ITEMS
        || topic.keywords.len() > MAX_TOPIC_LIST_ITEMS
    {
        return Err(TopicStoreError::Validation(format!(
            "Topic lists exceed limit (max {} examples/counter_examples/keywords)",
            MAX_TOPIC_LIST_ITEMS
        )));
    }
    if topic.description.trim().is_empty()
        && topic.examples.is_empty()
        && topic.keywords.is_empty()
    {
        return Err(TopicStoreError::Validation(
            "Topic must provide a description, at least one example, or keywords".to_string(),
        ));
    }
    Ok(())
}

pub(super) const TOPIC_CHUNK_MAX_CHARS: usize = 280;
pub(super) const TOPIC_CHUNK_OVERLAP_CHARS: usize = 80;
pub(super) const TOPIC_MAX_CHUNKS: usize = 20;
pub(super) const COUNTER_SUPPRESSION_MIN_SIM: f32 = 0.80;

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
            let (pos_embs, neg_embs) = if let (Some(mut p), Some(mut n)) =
                (rec.example_embeddings, rec.counter_embeddings)
                && p.iter_mut().all(|v| vector_store.validate_and_normalize(v))
                && n.iter_mut().all(|v| vector_store.validate_and_normalize(v))
            {
                (p, n)
            } else {
                let (p, n) = compute_topic_embeddings(&rec.topic, vector_store)?;
                let updated_rec = StoredTopicRecord {
                    topic: rec.topic.clone(),
                    example_embeddings: Some(p.clone()),
                    counter_embeddings: Some(n.clone()),
                };
                let _ = db.upsert_topic(&updated_rec);
                (p, n)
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
            let cached_map = vector_store
                .embed_texts_with_seed_cache(&unique_texts, Some(db))
                .map_err(|e| format!("Failed embedding topic seed pack: {}", e))?;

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

    pub fn ensure_seeded(
        &self,
        db: &Database,
        vector_store: &VectorStore,
        packs_path: &str,
    ) -> Result<(), TopicStoreError> {
        if self.topic_count() > 0 {
            return Ok(());
        }
        let count = db
            .count_topics()
            .map_err(|e| TopicStoreError::Internal(format!("Failed counting topics: {}", e)))?;
        if count > 0 {
            self.load_from_db(db, vector_store)
                .map_err(TopicStoreError::Internal)?;
        } else {
            let p = Path::new(packs_path);
            if p.is_file() {
                self.seed_from_jsonl_cached(p, db, vector_store)
                    .map_err(TopicStoreError::Internal)?;
            }
        }
        Ok(())
    }

    pub fn compile_and_persist_topic_checked(
        &self,
        mut topic: Topic,
        db: &Database,
        vector_store: &VectorStore,
        max_total_topics: Option<usize>,
    ) -> Result<Topic, TopicStoreError> {
        topic.slug = normalize_topic_slug(&topic.slug);
        validate_topic(&topic)?;
        topic.threshold = topic.threshold.clamp(0.10, 0.99);
        let (pos_embs, neg_embs) =
            compute_topic_embeddings(&topic, vector_store).map_err(TopicStoreError::Internal)?;
        let saved = db
            .upsert_topic_with_limit(
                &StoredTopicRecord {
                    topic,
                    example_embeddings: Some(pos_embs.clone()),
                    counter_embeddings: Some(neg_embs.clone()),
                },
                max_total_topics,
            )
            .map_err(|e| match e {
                DbError::Validation(msg) => TopicStoreError::Validation(msg),
                DbError::NotFound(msg) => TopicStoreError::NotFound(msg),
                other => TopicStoreError::Internal(format!("Failed saving topic: {}", other)),
            })?;

        let compiled = compile_topic(saved.clone(), pos_embs, neg_embs);
        let mut guard = self
            .topics
            .write()
            .map_err(|e| TopicStoreError::Internal(format!("TopicIndex lock poisoned: {}", e)))?;
        guard.insert(saved.id.clone(), compiled);
        Ok(saved)
    }

    pub fn append_topic_sample(
        &self,
        topic_id: &str,
        sample: &str,
        is_counter: bool,
        db: &Database,
        vector_store: &VectorStore,
    ) -> Result<bool, TopicStoreError> {
        let sample_trimmed: String = sample.trim().chars().take(MAX_TOPIC_ITEM_CHARS).collect();
        if sample_trimmed.is_empty() {
            return Ok(false);
        }
        let mut topic = db
            .get_topic(topic_id)
            .map_err(|e| TopicStoreError::Internal(format!("Database error getting topic: {}", e)))?
            .ok_or_else(|| TopicStoreError::NotFound(format!("Topic '{}' not found", topic_id)))?;
        let list = if is_counter {
            &mut topic.counter_examples
        } else {
            &mut topic.examples
        };
        if list.iter().any(|s| s.eq_ignore_ascii_case(&sample_trimmed)) {
            return Ok(false);
        }
        if list.len() >= MAX_TOPIC_LIST_ITEMS {
            return Err(TopicStoreError::Validation(format!(
                "Topic list exceeds limit (max {} examples/counter_examples/keywords)",
                MAX_TOPIC_LIST_ITEMS
            )));
        }
        list.push(sample_trimmed);
        self.compile_and_persist_topic_checked(topic, db, vector_store, None)?;
        Ok(true)
    }

    pub fn compile_and_persist_topic(
        &self,
        topic: Topic,
        db: &Database,
        vector_store: &VectorStore,
    ) -> Result<Topic, String> {
        self.compile_and_persist_topic_checked(topic, db, vector_store, None)
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::vector_store::TextEmbedder;
    use std::sync::Arc;

    struct DummyEmbedder;
    impl TextEmbedder for DummyEmbedder {
        fn model_id(&self) -> &str {
            "dummy"
        }
        fn dimension(&self) -> usize {
            384
        }
        fn embed_batch(
            &self,
            texts: &[&str],
        ) -> crate::engine::vector_store::Result<Vec<Vec<f32>>> {
            Ok(texts.iter().map(|_| vec![0.1_f32; 384]).collect())
        }
    }

    #[test]
    fn test_append_topic_sample_enforces_list_and_item_limits() {
        let db = Database::new(":memory:").unwrap();
        let vs = VectorStore::with_embedder(Arc::new(DummyEmbedder));
        let idx = TopicIndex::new();

        let examples: Vec<String> = (0..MAX_TOPIC_LIST_ITEMS)
            .map(|i| format!("example item {}", i))
            .collect();
        let topic = Topic {
            id: "topic-limit-test".to_string(),
            slug: "LIMIT-TEST".to_string(),
            name: "Limit Test".to_string(),
            kind: TopicKind::Restricted,
            description: "desc".to_string(),
            examples,
            counter_examples: Vec::new(),
            keywords: Vec::new(),
            threshold: 0.65,
            action: TopicAction::Block,
            scope: TopicScope::Both,
            refusal_message: None,
            is_builtin: false,
            created_at: String::new(),
            updated_at: String::new(),
        };
        idx.compile_and_persist_topic_checked(topic, &db, &vs, Some(MAX_TOTAL_TOPICS))
            .unwrap();

        let err = idx
            .append_topic_sample("topic-limit-test", "101st item", false, &db, &vs)
            .unwrap_err();
        assert!(matches!(err, TopicStoreError::Validation(_)));

        let long_sample = "X".repeat(MAX_TOPIC_ITEM_CHARS + 50);
        let added = idx
            .append_topic_sample("topic-limit-test", &long_sample, true, &db, &vs)
            .unwrap();
        assert!(added);
        let stored = db.get_topic("topic-limit-test").unwrap().unwrap();
        assert_eq!(stored.counter_examples[0].chars().count(), MAX_TOPIC_ITEM_CHARS);
    }
}

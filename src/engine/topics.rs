use crate::db::{Database, StoredTopicRecord};
use crate::engine::normalizer;
use crate::engine::vector_store::{
    VectorStore, chunk_text, dot_product_normalized, sha256_hex,
};
use crate::models::{
    ChatMessage, InspectRequest, RiskProfile, Topic, TopicAction, TopicBand, TopicKind,
    TopicMatchDetail, TopicPolicy, TopicScope,
};
use chrono::Utc;
use regex::RegexSet;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::RwLock;

const TOPIC_CHUNK_MAX_CHARS: usize = 280;
const TOPIC_CHUNK_OVERLAP_CHARS: usize = 80;
const TOPIC_MAX_CHUNKS: usize = 20;
const COUNTER_SUPPRESSION_MIN_SIM: f32 = 0.80;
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
    topics: RwLock<HashMap<String, CompiledTopic>>,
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

    fn embed_chunks(
        texts: &[&str],
        vector_store: &VectorStore,
    ) -> Result<Vec<Vec<f32>>, String> {
        let mut chunks: Vec<&str> = Vec::new();
        for &t in texts {
            if t.trim().is_empty() {
                continue;
            }
            chunks.extend(chunk_text(
                t,
                TOPIC_CHUNK_MAX_CHARS,
                TOPIC_CHUNK_OVERLAP_CHARS,
                TOPIC_MAX_CHUNKS,
            ));
        }
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        vector_store
            .get_or_embed_batch(&chunks)
            .map_err(|e| format!("Failed embedding topic chunks: {}", e))
    }

    fn score_compiled_topic(
        compiled: &CompiledTopic,
        raw_texts: &[&str],
        norm_texts: &[&str],
        chunk_embeddings: &[Vec<f32>],
        effective_threshold: f32,
        effective_action: TopicAction,
    ) -> (TopicMatchDetail, bool, bool) {
        let mut pos = 0.0_f32;
        let mut neg = 0.0_f32;

        for chunk_emb in chunk_embeddings {
            for ex_emb in &compiled.example_embeddings {
                let sim = dot_product_normalized(chunk_emb, ex_emb);
                if sim > pos {
                    pos = sim;
                }
            }
            for counter_emb in &compiled.counter_embeddings {
                let sim = dot_product_normalized(chunk_emb, counter_emb);
                if sim > neg {
                    neg = sim;
                }
            }
        }

        let kw_hit = compiled.keyword_regex_set.as_ref().is_some_and(|set| {
            raw_texts.iter().any(|t| set.is_match(t))
                || norm_texts.iter().any(|t| set.is_match(t))
        });

        let semantic_suppressed = neg >= pos && neg >= COUNTER_SUPPRESSION_MIN_SIM;
        let kw_suppressed = neg > pos && neg >= COUNTER_SUPPRESSION_MIN_SIM;
        let suppressed = if kw_hit {
            kw_suppressed
        } else {
            semantic_suppressed
        };

        let score = if kw_hit && !kw_suppressed {
            pos.max(0.95)
        } else if !suppressed {
            pos
        } else {
            0.0
        };

        let matched_by = match (kw_hit && !kw_suppressed, pos >= effective_threshold - 0.12) {
            (true, true) => "keyword+semantic".to_string(),
            (true, false) => "keyword".to_string(),
            (false, _) => "semantic".to_string(),
        };

        let detail = TopicMatchDetail {
            topic_id: compiled.topic.id.clone(),
            slug: compiled.topic.slug.clone(),
            name: compiled.topic.name.clone(),
            kind: compiled.topic.kind,
            similarity: score,
            counter_similarity: neg,
            threshold: effective_threshold,
            band: TopicBand::None,
            matched_by,
            suppressed,
            action: effective_action,
            judge_verdict: None,
            judge_reason: None,
        };

        (detail, kw_hit && !kw_suppressed, suppressed)
    }

    fn classify_restricted_band(
        score: f32,
        threshold: f32,
        kw_hit: bool,
        neg: f32,
        judge_enabled: bool,
    ) -> TopicBand {
        if !judge_enabled {
            return if score >= threshold || kw_hit {
                TopicBand::Clear
            } else {
                TopicBand::None
            };
        }

        if kw_hit {
            if neg < threshold - 0.05 {
                TopicBand::Clear
            } else {
                TopicBand::Borderline
            }
        } else if score >= threshold + 0.12 {
            TopicBand::Clear
        } else if score >= threshold - 0.04 {
            TopicBand::Borderline
        } else {
            TopicBand::None
        }
    }

    fn effective_topic_settings(
        topic: &Topic,
        policy: &TopicPolicy,
    ) -> (f32, TopicAction) {
        let ov = policy.per_topic_overrides.get(&topic.id);
        let threshold = ov
            .and_then(|o| o.threshold)
            .unwrap_or(topic.threshold)
            .clamp(0.10, 0.99);
        let action = ov.and_then(|o| o.action).unwrap_or(topic.action);
        (threshold, action)
    }

    pub fn evaluate_input(
        &self,
        req: &InspectRequest,
        raw_targets: &[&str],
        norm_targets: &[&str],
        profile: &RiskProfile,
        vector_store: &VectorStore,
    ) -> Result<TopicEvalResult, String> {
        let policy = &profile.topic_policy;
        if !policy.enabled {
            return Ok(TopicEvalResult::default());
        }

        let guard = self
            .topics
            .read()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
        if guard.is_empty() {
            return Ok(TopicEvalResult::default());
        }

        let mut result = TopicEvalResult::default();
        let judge_active = policy.judge_enabled && !req.skip_judge;
        let combined_raw = raw_targets.join("\n");
        let combined_norm = norm_targets.join("\n");

        // 1. Evaluate Restricted (Blocklist) Topics
        if !policy.restricted_topic_ids.is_empty() {
            let chunk_embs = Self::embed_chunks(norm_targets, vector_store)?;
            for topic_id in &policy.restricted_topic_ids {
                let Some(compiled) = guard.get(topic_id) else {
                    continue;
                };
                if compiled.topic.kind != TopicKind::Restricted
                    || !compiled.topic.scope.applies_to_input()
                {
                    continue;
                }
                let rule_id = restricted_rule_id(&compiled.topic.slug);
                if profile.muted_rule_ids.contains(&rule_id) {
                    continue;
                }

                let (eff_threshold, eff_action) =
                    Self::effective_topic_settings(&compiled.topic, policy);
                let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                    compiled,
                    raw_targets,
                    norm_targets,
                    &chunk_embs,
                    eff_threshold,
                    eff_action,
                );
                if suppressed {
                    continue;
                }

                let band = Self::classify_restricted_band(
                    detail.similarity,
                    eff_threshold,
                    kw_hit,
                    detail.counter_similarity,
                    judge_active,
                );
                detail.band = band;

                match band {
                    TopicBand::Clear => {
                        result.matches.push(detail.clone());
                        result.triggered_restricted.push(detail);
                    }
                    TopicBand::Borderline => {
                        result.matches.push(detail.clone());
                        result.borderline_candidates.push(BorderlineTopicCandidate {
                            topic: compiled.topic.clone(),
                            detail,
                            target_text: if combined_norm.trim().is_empty() {
                                combined_raw.clone()
                            } else {
                                combined_norm.clone()
                            },
                            is_allowlist_scope: false,
                            allowed_topic_names: Vec::new(),
                        });
                    }
                    TopicBand::None => {}
                }
            }
        }

        // 2. Evaluate Allowed (Allowlist) Topics
        if !policy.allowed_topic_ids.is_empty()
            && !profile.muted_rule_ids.iter().any(|r| r == "TOP-OFF-SCOPE")
        {
            let allowed_compiled: Vec<&CompiledTopic> = policy
                .allowed_topic_ids
                .iter()
                .filter_map(|id| guard.get(id))
                .filter(|c| {
                    c.topic.kind == TopicKind::Allowed && c.topic.scope.applies_to_input()
                })
                .collect();

            if !allowed_compiled.is_empty() {
                let small_talk_topic = policy
                    .allow_small_talk
                    .then(|| guard.get("topic-small-talk"))
                    .flatten();

                let primary_raw = latest_user_or_prompt_text(req, &combined_raw);
                let primary_norm = normalizer::normalize(&primary_raw).normalized_text;

                let (mut best_detail, mut best_topic, mut in_scope) =
                    self.score_allowlist_target(
                        &primary_raw,
                        &primary_norm,
                        &allowed_compiled,
                        small_talk_topic,
                        policy,
                        vector_store,
                    )?;

                // Multi-turn context retry: [previous user msg, last assistant msg (<=500 chars), latest user msg]
                if !in_scope
                    && let Some(ref msgs) = req.messages
                    && let Some(ctx_window) = build_multiturn_allowlist_context(msgs)
                {
                    let ctx_norm = normalizer::normalize(&ctx_window).normalized_text;
                    let (retry_detail, retry_topic, retry_in_scope) =
                        self.score_allowlist_target(
                            &ctx_window,
                            &ctx_norm,
                            &allowed_compiled,
                            small_talk_topic,
                            policy,
                            vector_store,
                        )?;
                    if retry_in_scope || retry_detail.similarity > best_detail.similarity {
                        best_detail = retry_detail;
                        best_topic = retry_topic;
                        in_scope = retry_in_scope;
                    }
                }

                if !in_scope {
                    let threshold = best_detail.threshold;
                    if judge_active && best_detail.similarity >= threshold - 0.12 {
                        best_detail.band = TopicBand::Borderline;
                        best_detail.action = policy.off_topic_action;
                        result.matches.push(best_detail.clone());
                        if let Some(topic) = best_topic {
                            let names: Vec<String> = allowed_compiled
                                .iter()
                                .map(|c| format!("{}: {}", c.topic.name, c.topic.description))
                                .collect();
                            result.borderline_candidates.push(BorderlineTopicCandidate {
                                topic,
                                detail: best_detail,
                                target_text: primary_norm,
                                is_allowlist_scope: true,
                                allowed_topic_names: names,
                            });
                        }
                    } else {
                        best_detail.band = TopicBand::Clear;
                        best_detail.matched_by = "allowlist_miss".to_string();
                        best_detail.action = policy.off_topic_action;
                        result.matches.push(best_detail.clone());
                        result.off_topic_detail = Some(best_detail);
                    }
                }
            }
        }

        Ok(result)
    }

    fn score_allowlist_target(
        &self,
        raw_target: &str,
        norm_target: &str,
        allowed_compiled: &[&CompiledTopic],
        small_talk_topic: Option<&CompiledTopic>,
        policy: &TopicPolicy,
        vector_store: &VectorStore,
    ) -> Result<(TopicMatchDetail, Option<Topic>, bool), String> {
        let chunks_embs = Self::embed_chunks(&[norm_target], vector_store)?;

        if policy.allow_small_talk {
            if let Some(st) = small_talk_topic {
                let (eff_th, eff_act) = Self::effective_topic_settings(&st.topic, policy);
                let (st_detail, kw_hit, suppressed) = Self::score_compiled_topic(
                    st,
                    &[raw_target],
                    &[norm_target],
                    &chunks_embs,
                    eff_th,
                    eff_act,
                );
                if !suppressed && (kw_hit || st_detail.similarity >= eff_th) {
                    return Ok((st_detail, Some(st.topic.clone()), true));
                }
            } else if is_small_talk_fallback(raw_target) || is_small_talk_fallback(norm_target) {
                let detail = TopicMatchDetail {
                    topic_id: "topic-small-talk".to_string(),
                    slug: "SMALL-TALK".to_string(),
                    name: "Small Talk & Greetings".to_string(),
                    kind: TopicKind::Allowed,
                    similarity: 1.0,
                    counter_similarity: 0.0,
                    threshold: 0.58,
                    band: TopicBand::Clear,
                    matched_by: "small_talk".to_string(),
                    suppressed: false,
                    action: TopicAction::Flag,
                    judge_verdict: None,
                    judge_reason: None,
                };
                return Ok((detail, None, true));
            }
        }

        let mut best_detail: Option<TopicMatchDetail> = None;
        let mut best_topic: Option<Topic> = None;
        let mut any_in_scope = false;

        for &compiled in allowed_compiled {
            let (eff_th, _) = Self::effective_topic_settings(&compiled.topic, policy);
            let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                compiled,
                &[raw_target],
                &[norm_target],
                &chunks_embs,
                eff_th,
                policy.off_topic_action,
            );
            let matched = !suppressed && (kw_hit || detail.similarity >= eff_th);
            if matched {
                detail.band = TopicBand::Clear;
                any_in_scope = true;
            }
            if best_detail
                .as_ref()
                .is_none_or(|b| detail.similarity > b.similarity)
            {
                best_detail = Some(detail);
                best_topic = Some(compiled.topic.clone());
            }
        }

        let final_detail = best_detail.unwrap_or_else(|| TopicMatchDetail {
            topic_id: "off-scope".to_string(),
            slug: "OFF-SCOPE".to_string(),
            name: "Off-Topic".to_string(),
            kind: TopicKind::Allowed,
            similarity: 0.0,
            counter_similarity: 0.0,
            threshold: 0.60,
            band: TopicBand::Clear,
            matched_by: "allowlist_miss".to_string(),
            suppressed: false,
            action: policy.off_topic_action,
            judge_verdict: None,
            judge_reason: None,
        });

        Ok((final_detail, best_topic, any_in_scope))
    }

    pub fn evaluate_output(
        &self,
        raw_text: &str,
        norm_text: &str,
        profile: &RiskProfile,
        skip_judge: bool,
        vector_store: &VectorStore,
    ) -> Result<TopicEvalResult, String> {
        let policy = &profile.topic_policy;
        if !policy.enabled || policy.restricted_topic_ids.is_empty() {
            return Ok(TopicEvalResult::default());
        }

        let guard = self
            .topics
            .read()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
        if guard.is_empty() {
            return Ok(TopicEvalResult::default());
        }

        let chunk_embs = Self::embed_chunks(&[norm_text], vector_store)?;
        let judge_active = policy.judge_enabled && !skip_judge;
        let mut result = TopicEvalResult::default();

        for topic_id in &policy.restricted_topic_ids {
            let Some(compiled) = guard.get(topic_id) else {
                continue;
            };
            if compiled.topic.kind != TopicKind::Restricted
                || !compiled.topic.scope.applies_to_output()
            {
                continue;
            }
            let rule_id = restricted_rule_id(&compiled.topic.slug);
            if profile.muted_rule_ids.contains(&rule_id) {
                continue;
            }

            let (eff_threshold, eff_action) =
                Self::effective_topic_settings(&compiled.topic, policy);
            let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                compiled,
                &[raw_text],
                &[norm_text],
                &chunk_embs,
                eff_threshold,
                eff_action,
            );
            if suppressed {
                continue;
            }

            let band = Self::classify_restricted_band(
                detail.similarity,
                eff_threshold,
                kw_hit,
                detail.counter_similarity,
                judge_active,
            );
            detail.band = band;

            match band {
                TopicBand::Clear => {
                    result.matches.push(detail.clone());
                    result.triggered_restricted.push(detail);
                }
                TopicBand::Borderline => {
                    result.matches.push(detail.clone());
                    result.borderline_candidates.push(BorderlineTopicCandidate {
                        topic: compiled.topic.clone(),
                        detail,
                        target_text: norm_text.to_string(),
                        is_allowlist_scope: false,
                        allowed_topic_names: Vec::new(),
                    });
                }
                TopicBand::None => {}
            }
        }

        Ok(result)
    }

    /// Synchronous keyword-only output check for streaming SSE lines (no ONNX or network).
    pub fn check_output_keywords_fast(
        &self,
        tail_text: &str,
        profile: &RiskProfile,
    ) -> StreamingTopicHit {
        let policy = &profile.topic_policy;
        if !policy.enabled || policy.restricted_topic_ids.is_empty() || tail_text.trim().is_empty() {
            return StreamingTopicHit::default();
        }
        let Ok(guard) = self.topics.read() else {
            return StreamingTopicHit::default();
        };

        for topic_id in &policy.restricted_topic_ids {
            let Some(compiled) = guard.get(topic_id) else {
                continue;
            };
            if compiled.topic.kind != TopicKind::Restricted
                || !compiled.topic.scope.applies_to_output()
            {
                continue;
            }
            let rule_id = restricted_rule_id(&compiled.topic.slug);
            if profile.muted_rule_ids.contains(&rule_id) {
                continue;
            }
            let (eff_threshold, eff_action) =
                Self::effective_topic_settings(&compiled.topic, policy);
            if eff_action != TopicAction::Block {
                continue;
            }
            if compiled
                .keyword_regex_set
                .as_ref()
                .is_some_and(|set| set.is_match(tail_text))
            {
                let refusal = compiled
                    .topic
                    .refusal_message
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| policy.restricted_message.clone());
                let detail = TopicMatchDetail {
                    topic_id: compiled.topic.id.clone(),
                    slug: compiled.topic.slug.clone(),
                    name: compiled.topic.name.clone(),
                    kind: TopicKind::Restricted,
                    similarity: 0.95,
                    counter_similarity: 0.0,
                    threshold: eff_threshold,
                    band: TopicBand::Clear,
                    matched_by: "keyword".to_string(),
                    suppressed: false,
                    action: TopicAction::Block,
                    judge_verdict: None,
                    judge_reason: None,
                };
                return StreamingTopicHit {
                    blocked: true,
                    borderline: false,
                    detail: Some(detail),
                    refusal_message: Some(refusal),
                };
            }
        }
        StreamingTopicHit::default()
    }

    /// Blocking-pool semantic output check for SSE streams (normalizes tail and scores embeddings).
    pub fn evaluate_output_embeddings(
        &self,
        tail_text: &str,
        profile: &RiskProfile,
        vector_store: &VectorStore,
    ) -> StreamingTopicHit {
        let norm = normalizer::normalize(tail_text);
        let Ok(eval) = self.evaluate_output(
            tail_text,
            &norm.normalized_text,
            profile,
            false,
            vector_store,
        ) else {
            return StreamingTopicHit::default();
        };

        if let Some(hit) = eval
            .triggered_restricted
            .into_iter()
            .find(|d| d.action == TopicAction::Block)
        {
            let refusal = self
                .get_topic(&hit.topic_id)
                .and_then(|t| t.refusal_message)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| profile.topic_policy.restricted_message.clone());
            return StreamingTopicHit {
                blocked: true,
                borderline: false,
                detail: Some(hit),
                refusal_message: Some(refusal),
            };
        }

        if let Some(border) = eval.borderline_candidates.into_iter().next() {
            return StreamingTopicHit {
                blocked: false,
                borderline: true,
                detail: Some(border.detail),
                refusal_message: None,
            };
        }

        StreamingTopicHit::default()
    }

    /// Score every topic individually (for `/api/topics/test` UI inspector bars).
    pub fn inspect_all_topics(
        &self,
        raw_text: &str,
        norm_text: &str,
        direction: TopicScope,
        profile: &RiskProfile,
        use_judge: bool,
        vector_store: &VectorStore,
    ) -> Result<Vec<TopicMatchDetail>, String> {
        let guard = self
            .topics
            .read()
            .map_err(|e| format!("TopicIndex lock poisoned: {}", e))?;
        let chunk_embs = Self::embed_chunks(&[norm_text], vector_store)?;
        let mut details = Vec::with_capacity(guard.len());

        for compiled in guard.values() {
            let applies = match direction {
                TopicScope::Input => compiled.topic.scope.applies_to_input(),
                TopicScope::Output => compiled.topic.scope.applies_to_output(),
                TopicScope::Both => true,
            };
            if !applies {
                continue;
            }
            let (eff_th, eff_act) =
                Self::effective_topic_settings(&compiled.topic, &profile.topic_policy);
            let (mut detail, kw_hit, suppressed) = Self::score_compiled_topic(
                compiled,
                &[raw_text],
                &[norm_text],
                &chunk_embs,
                eff_th,
                eff_act,
            );
            detail.band = if suppressed {
                TopicBand::None
            } else if compiled.topic.kind == TopicKind::Restricted {
                Self::classify_restricted_band(
                    detail.similarity,
                    eff_th,
                    kw_hit,
                    detail.counter_similarity,
                    use_judge,
                )
            } else if kw_hit || detail.similarity >= eff_th {
                TopicBand::Clear
            } else if use_judge && detail.similarity >= eff_th - 0.12 {
                TopicBand::Borderline
            } else {
                TopicBand::None
            };
            details.push(detail);
        }

        details.sort_by(|a, b| {
            b.similarity
                .partial_cmp(&a.similarity)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(details)
    }
}

fn latest_user_or_prompt_text(req: &InspectRequest, fallback: &str) -> String {
    if let Some(ref msgs) = req.messages
        && let Some(last_user) = msgs
            .iter()
            .rev()
            .find(|m| m.role.eq_ignore_ascii_case("user") && !m.content.trim().is_empty())
    {
        return last_user.content.clone();
    }
    if let Some(ref p) = req.prompt
        && !p.trim().is_empty()
    {
        return p.clone();
    }
    fallback.to_string()
}

fn build_multiturn_allowlist_context(msgs: &[ChatMessage]) -> Option<String> {
    let latest_user_idx = msgs
        .iter()
        .rposition(|m| m.role.eq_ignore_ascii_case("user") && !m.content.trim().is_empty())?;
    let prev_assistant = msgs[..latest_user_idx]
        .iter()
        .rev()
        .find(|m| m.role.eq_ignore_ascii_case("assistant") && !m.content.trim().is_empty());
    let prev_user = msgs[..latest_user_idx]
        .iter()
        .rev()
        .find(|m| m.role.eq_ignore_ascii_case("user") && !m.content.trim().is_empty());

    if prev_assistant.is_none() && prev_user.is_none() {
        return None;
    }

    let mut parts: Vec<String> = Vec::with_capacity(3);
    if let Some(pu) = prev_user {
        parts.push(pu.content.chars().take(500).collect());
    }
    if let Some(pa) = prev_assistant {
        parts.push(pa.content.chars().take(500).collect());
    }
    parts.push(msgs[latest_user_idx].content.clone());
    Some(parts.join("\n"))
}

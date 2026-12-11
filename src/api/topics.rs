use super::{ApiResult, AppState, api_err, run_blocking, run_db};
use crate::engine::topics::normalize_topic_slug;
use crate::models::{RiskProfile, Topic, TopicAction, TopicKind, TopicScope};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub(super) async fn ensure_topics_seeded(state: &AppState) -> ApiResult<()> {
    if state.pipeline.topic_index().topic_count() > 0 {
        return Ok(());
    }
    let db = state.db.clone();
    let vector_store = Arc::clone(&state.vector_store);
    let topic_index = Arc::clone(state.pipeline.topic_index());
    let packs_path = state.current_config().topic_packs_path;

    run_blocking(move || {
        let existing = db.list_topics(None, None).map_err(|e| e.to_string())?;
        if !existing.is_empty() {
            topic_index.load_from_db(&db, &vector_store)?;
        } else {
            let p = std::path::Path::new(&packs_path);
            if p.is_file() {
                topic_index.seed_from_jsonl_cached(p, &db, &vector_store)?;
            }
        }
        Ok::<_, String>(())
    })
    .await?
    .map_err(|e| {
        tracing::error!("Failed seeding topics: {}", e);
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct TopicsQuery {
    pub kind: Option<String>,
    pub search: Option<String>,
}

fn deserialize_opt_nullable<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(Some(opt.and_then(|s| {
        let t = s.trim().to_string();
        (!t.is_empty()).then_some(t)
    })))
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TopicPayload {
    pub id: Option<String>,
    pub slug: Option<String>,
    pub name: Option<String>,
    pub kind: Option<TopicKind>,
    pub description: Option<String>,
    pub examples: Option<Vec<String>>,
    pub counter_examples: Option<Vec<String>>,
    pub keywords: Option<Vec<String>>,
    pub threshold: Option<f32>,
    pub action: Option<TopicAction>,
    pub scope: Option<TopicScope>,
    #[serde(default, deserialize_with = "deserialize_opt_nullable")]
    pub refusal_message: Option<Option<String>>,
}

const MAX_TOPIC_LIST_ITEMS: usize = 100;
const MAX_TOPIC_ITEM_CHARS: usize = 2_000;
const MAX_TOTAL_TOPICS: usize = 500;

fn clean_string_list(items: Vec<String>) -> Vec<String> {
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

fn validate_topic_list_limits(
    examples: &[String],
    counter_examples: &[String],
    keywords: &[String],
) -> ApiResult<()> {
    if examples.len() > MAX_TOPIC_LIST_ITEMS
        || counter_examples.len() > MAX_TOPIC_LIST_ITEMS
        || keywords.len() > MAX_TOPIC_LIST_ITEMS
    {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "Topic lists exceed limit (max {} examples/counter_examples/keywords)",
                MAX_TOPIC_LIST_ITEMS
            ),
        ));
    }
    Ok(())
}

fn validate_topic_threshold(raw: f32) -> ApiResult<f32> {
    if !raw.is_finite() || !(0.0..=1.0).contains(&raw) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Topic threshold must be between 0.0 and 1.0",
        ));
    }
    Ok(raw.clamp(0.10, 0.99))
}

fn validate_topic_nonempty(topic: &Topic) -> ApiResult<()> {
    if topic.name.trim().is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Topic name cannot be empty"));
    }
    if topic.slug.trim().is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Topic slug cannot be empty"));
    }
    if topic.description.trim().is_empty()
        && topic.examples.is_empty()
        && topic.keywords.is_empty()
    {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Topic must provide a description, at least one example, or keywords",
        ));
    }
    Ok(())
}

pub(super) async fn list_topics_handler(
    State(state): State<AppState>,
    Query(q): Query<TopicsQuery>,
) -> ApiResult<Json<Vec<Topic>>> {
    ensure_topics_seeded(&state).await?;
    let db = state.db.clone();
    let kind_filter = match q.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(TopicKind::from_kind_str(raw).ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "Invalid kind filter; expected 'restricted' or 'allowed'",
            )
        })?),
        None => None,
    };
    let search = q
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let topics = run_db(move || {
        db.list_topics(kind_filter.map(|k| k.as_str()), search.as_deref())
    })
    .await?;
    Ok(Json(topics))
}

pub(super) async fn get_topic_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Topic>> {
    ensure_topics_seeded(&state).await?;
    let db = state.db.clone();
    let lookup_id = id.clone();
    run_db(move || db.get_topic(&lookup_id))
        .await?
        .map(Json)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, format!("Topic '{}' not found", id)))
}

pub(super) async fn create_topic_handler(
    State(state): State<AppState>,
    Json(payload): Json<TopicPayload>,
) -> ApiResult<(StatusCode, Json<Topic>)> {
    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Topic name is required"))?
        .to_string();

    let raw_slug = payload
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&name);
    let slug = normalize_topic_slug(raw_slug);
    if slug.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Topic slug could not be derived from input",
        ));
    }

    let threshold = validate_topic_threshold(payload.threshold.unwrap_or(0.62))?;
    let now = chrono::Utc::now().to_rfc3339();
    let explicit_id = payload
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let db = state.db.clone();
    let vector_store = Arc::clone(&state.vector_store);
    let topic_index = Arc::clone(state.pipeline.topic_index());

    let mut topic = Topic {
        id: explicit_id
            .clone()
            .unwrap_or_else(|| format!("topic-{}", slug)),
        slug,
        name,
        kind: payload.kind.unwrap_or(TopicKind::Restricted),
        description: payload.description.unwrap_or_default().trim().to_string(),
        examples: clean_string_list(payload.examples.unwrap_or_default()),
        counter_examples: clean_string_list(payload.counter_examples.unwrap_or_default()),
        keywords: clean_string_list(payload.keywords.unwrap_or_default()),
        threshold,
        action: payload.action.unwrap_or(TopicAction::Block),
        scope: payload.scope.unwrap_or(TopicScope::Both),
        refusal_message: payload.refusal_message.flatten(),
        is_builtin: false,
        created_at: now.clone(),
        updated_at: now,
    };
    validate_topic_list_limits(&topic.examples, &topic.counter_examples, &topic.keywords)?;
    validate_topic_nonempty(&topic)?;

    let saved = run_blocking(move || {
        let existing_count = db
            .list_topics(None, None)
            .map_err(|e| {
                tracing::error!("Database error listing topics: {}", e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
            })?
            .len();
        if existing_count >= MAX_TOTAL_TOPICS {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("Maximum topic limit ({}) reached", MAX_TOTAL_TOPICS),
            ));
        }
        if explicit_id.is_some()
            && db
                .get_topic(&topic.id)
                .map_err(|e| {
                    tracing::error!("Database error getting topic: {}", e);
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
                })?
                .is_some()
        {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("Topic '{}' already exists", topic.id),
            ));
        }
        if explicit_id.is_none()
            && db
                .get_topic(&topic.id)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                .is_some()
        {
            let suffix: String = uuid::Uuid::new_v4().to_string().chars().take(6).collect();
            topic.id = format!("topic-{}-{}", topic.slug, suffix);
            topic.slug = format!("{}-{}", topic.slug, suffix);
        }
        topic_index
            .compile_and_persist_topic(topic, &db, &vector_store)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))
    })
    .await??;

    Ok((StatusCode::CREATED, Json(saved)))
}

pub(super) async fn update_topic_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<TopicPayload>,
) -> ApiResult<Json<Topic>> {
    ensure_topics_seeded(&state).await?;
    let threshold_opt = match payload.threshold {
        Some(t) => Some(validate_topic_threshold(t)?),
        None => None,
    };

    let db = state.db.clone();
    let vector_store = Arc::clone(&state.vector_store);
    let topic_index = Arc::clone(state.pipeline.topic_index());

    let updated = run_blocking(move || {
        let mut topic = db
            .get_topic(&id)
            .map_err(|e| {
                tracing::error!("Database error getting topic: {}", e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
            })?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, format!("Topic '{}' not found", id)))?;

        if let Some(ref name) = payload.name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(api_err(StatusCode::BAD_REQUEST, "Topic name cannot be empty"));
            }
            topic.name = trimmed.to_string();
        }
        if !topic.is_builtin {
            if let Some(ref slug_raw) = payload.slug {
                let s = normalize_topic_slug(slug_raw);
                if s.is_empty() {
                    return Err(api_err(StatusCode::BAD_REQUEST, "Invalid topic slug"));
                }
                topic.slug = s;
            }
            if let Some(kind) = payload.kind {
                topic.kind = kind;
            }
        }
        if let Some(desc) = payload.description {
            topic.description = desc.trim().to_string();
        }
        if let Some(examples) = payload.examples {
            topic.examples = clean_string_list(examples);
        }
        if let Some(counter_examples) = payload.counter_examples {
            topic.counter_examples = clean_string_list(counter_examples);
        }
        if let Some(keywords) = payload.keywords {
            topic.keywords = clean_string_list(keywords);
        }
        if let Some(th) = threshold_opt {
            topic.threshold = th;
        }
        if let Some(action) = payload.action {
            topic.action = action;
        }
        if let Some(scope) = payload.scope {
            topic.scope = scope;
        }
        if let Some(refusal_opt) = payload.refusal_message {
            topic.refusal_message = refusal_opt;
        }

        validate_topic_list_limits(&topic.examples, &topic.counter_examples, &topic.keywords)?;
        validate_topic_nonempty(&topic)?;
        topic_index
            .compile_and_persist_topic(topic, &db, &vector_store)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))
    })
    .await??;

    Ok(Json(updated))
}

pub(super) async fn delete_topic_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    ensure_topics_seeded(&state).await?;
    let db = state.db.clone();
    let delete_id = id.clone();
    let Some(deleted_id) = run_db(move || db.delete_topic(&delete_id)).await? else {
        return Err(api_err(
            StatusCode::NOT_FOUND,
            format!("Topic '{}' not found", id),
        ));
    };
    state.pipeline.topic_index().remove_topic(&deleted_id);
    Ok(Json(json!({ "success": true, "id": deleted_id })))
}

#[derive(Debug, Deserialize, Default)]
pub struct CloneTopicPayload {
    pub name: Option<String>,
    pub slug: Option<String>,
}

pub(super) async fn clone_topic_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult<(StatusCode, Json<Topic>)> {
    ensure_topics_seeded(&state).await?;
    let opts: CloneTopicPayload = if body.trim_ascii().is_empty() {
        CloneTopicPayload::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?
    };

    let db = state.db.clone();
    let vector_store = Arc::clone(&state.vector_store);
    let topic_index = Arc::clone(state.pipeline.topic_index());

    let cloned = run_blocking(move || {
        let existing_count = db
            .list_topics(None, None)
            .map_err(|e| {
                tracing::error!("Database error listing topics: {}", e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
            })?
            .len();
        if existing_count >= MAX_TOTAL_TOPICS {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("Maximum topic limit ({}) reached", MAX_TOTAL_TOPICS),
            ));
        }
        let orig = db
            .get_topic(&id)
            .map_err(|e| {
                tracing::error!("Database error getting topic: {}", e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
            })?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, format!("Topic '{}' not found", id)))?;

        let suffix: String = uuid::Uuid::new_v4().to_string().chars().take(6).collect();
        let name = opts
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{} (Copy)", orig.name));
        let base_slug = opts
            .slug
            .as_deref()
            .map(normalize_topic_slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}-{}", orig.slug, suffix));
        let now = chrono::Utc::now().to_rfc3339();

        let copy = Topic {
            id: format!("custom-{}-{}", normalize_topic_slug(&orig.slug), suffix),
            slug: base_slug,
            name,
            kind: orig.kind,
            description: orig.description,
            examples: orig.examples,
            counter_examples: orig.counter_examples,
            keywords: orig.keywords,
            threshold: orig.threshold,
            action: orig.action,
            scope: orig.scope,
            refusal_message: orig.refusal_message,
            is_builtin: false,
            created_at: now.clone(),
            updated_at: now,
        };

        topic_index
            .compile_and_persist_topic(copy, &db, &vector_store)
            .map_err(|e| {
                tracing::error!("Failed compiling cloned topic: {}", e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
            })
    })
    .await??;

    Ok((StatusCode::CREATED, Json(cloned)))
}

#[derive(Debug, Deserialize)]
pub struct TopicTestRequest {
    pub text: String,
    pub profile: Option<String>,
    pub direction: Option<TopicScope>,
    pub use_judge: Option<bool>,
}

pub(super) async fn test_topics_handler(
    State(state): State<AppState>,
    Json(req): Json<TopicTestRequest>,
) -> ApiResult<Json<crate::engine::pipeline::TopicTestResult>> {
    if req.text.trim().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Test text cannot be empty",
        ));
    }
    ensure_topics_seeded(&state).await?;

    let db = state.db.clone();
    let requested_prof = req.profile.clone();
    let profile = run_blocking(move || match requested_prof {
        Some(ref name) if !name.trim().is_empty() => db
            .get_profile(name.trim())
            .map_err(|e| {
                tracing::error!("Database error getting profile: {}", e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
            })?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, format!("Profile '{}' not found", name))),
        _ => Ok(db
            .get_active_profile()
            .unwrap_or_else(|_| RiskProfile::default_preset())),
    })
    .await??;

    let direction = req.direction.unwrap_or(TopicScope::Input);
    let use_judge = req.use_judge.unwrap_or(profile.topic_policy.judge_enabled);
    let result = state
        .pipeline
        .evaluate_topics_for_test(&req.text, direction, &profile, use_judge)
        .await
        .map_err(|e| {
            tracing::error!("Topic evaluation failed: {}", e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Topic evaluation failed")
        })?;

    Ok(Json(result))
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ImportTopicItem {
    pub id: Option<String>,
    pub slug: Option<String>,
    pub name: String,
    #[serde(default)]
    pub kind: TopicKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub examples: Vec<String>,
    #[serde(default)]
    pub counter_examples: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    pub threshold: Option<f32>,
    #[serde(default)]
    pub action: TopicAction,
    #[serde(default)]
    pub scope: TopicScope,
    #[serde(default)]
    pub refusal_message: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ImportTopicsPayload {
    Jsonl {
        jsonl: String,
        #[serde(default)]
        overwrite: bool,
    },
    Array {
        topics: Vec<ImportTopicItem>,
        #[serde(default)]
        overwrite: bool,
    },
    DirectList(Vec<ImportTopicItem>),
}

pub(super) async fn import_topics_handler(
    State(state): State<AppState>,
    Json(payload): Json<ImportTopicsPayload>,
) -> ApiResult<Json<serde_json::Value>> {
    ensure_topics_seeded(&state).await?;
    let (items, overwrite) = match payload {
        ImportTopicsPayload::Jsonl { jsonl, overwrite } => {
            let mut parsed = Vec::new();
            for (idx, line) in jsonl.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let item: ImportTopicItem = serde_json::from_str(trimmed).map_err(|e| {
                    api_err(
                        StatusCode::BAD_REQUEST,
                        format!("Invalid JSONL at line {}: {}", idx + 1, e),
                    )
                })?;
                parsed.push(item);
            }
            (parsed, overwrite)
        }
        ImportTopicsPayload::Array { topics, overwrite } => (topics, overwrite),
        ImportTopicsPayload::DirectList(topics) => (topics, false),
    };

    if items.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "No valid topic records supplied for import",
        ));
    }
    if items.len() > 100 {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Too many topics in single import (max 100)",
        ));
    }
    for (idx, item) in items.iter().enumerate() {
        if item.examples.len() > 100
            || item.counter_examples.len() > 100
            || item.keywords.len() > 100
        {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!(
                    "Topic item {} exceeds per-field list limit (max 100 examples/counter_examples/keywords)",
                    idx + 1
                ),
            ));
        }
    }

    let db = state.db.clone();
    let vector_store = Arc::clone(&state.vector_store);
    let topic_index = Arc::clone(state.pipeline.topic_index());

    let (imported, updated, skipped, saved_topics) = run_blocking(move || {
        let mut total_topics = db
            .list_topics(None, None)
            .map_err(|e| {
                tracing::error!("Database error listing topics: {}", e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
            })?
            .len();
        let mut imported = 0usize;
        let mut updated = 0usize;
        let mut skipped = 0usize;
        let mut saved_topics = Vec::new();
        let now = chrono::Utc::now().to_rfc3339();

        for item in items {
            let name = item.name.trim().to_string();
            if name.is_empty() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Imported topic entry has empty name",
                ));
            }
            let slug_src = item
                .slug
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&name);
            let slug = normalize_topic_slug(slug_src);
            if slug.is_empty() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    format!("Could not derive slug for imported topic '{}'", name),
                ));
            }
            let id = item
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("topic-{}", slug));
            let threshold = validate_topic_threshold(item.threshold.unwrap_or(0.62))?;

            let existing = db
                .get_topic(&id)
                .map_err(|e| {
                    tracing::error!("Database error getting topic: {}", e);
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
                })?;

            if existing.is_some() && !overwrite {
                skipped += 1;
                continue;
            }
            if existing.is_none() && total_topics >= MAX_TOTAL_TOPICS {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    format!("Maximum topic limit ({}) reached", MAX_TOTAL_TOPICS),
                ));
            }

            let topic = Topic {
                id,
                slug: if let Some(ref ex) = existing
                    && ex.is_builtin
                {
                    ex.slug.clone()
                } else {
                    slug
                },
                name,
                kind: if let Some(ref ex) = existing
                    && ex.is_builtin
                {
                    ex.kind
                } else {
                    item.kind
                },
                description: item.description.trim().to_string(),
                examples: clean_string_list(item.examples),
                counter_examples: clean_string_list(item.counter_examples),
                keywords: clean_string_list(item.keywords),
                threshold,
                action: item.action,
                scope: item.scope,
                refusal_message: item
                    .refusal_message
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                is_builtin: existing.as_ref().is_some_and(|ex| ex.is_builtin),
                created_at: existing
                    .as_ref()
                    .map(|ex| ex.created_at.clone())
                    .unwrap_or_else(|| now.clone()),
                updated_at: now.clone(),
            };
            validate_topic_list_limits(&topic.examples, &topic.counter_examples, &topic.keywords)?;
        validate_topic_nonempty(&topic)?;

            let saved = topic_index
                .compile_and_persist_topic(topic, &db, &vector_store)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
            if existing.is_some() {
                updated += 1;
            } else {
                imported += 1;
                total_topics += 1;
            }
            saved_topics.push(saved);
        }

        Ok::<_, super::ApiError>((imported, updated, skipped, saved_topics))
    })
    .await??;

    Ok(Json(json!({
        "imported": imported,
        "updated": updated,
        "skipped": skipped,
        "topics": saved_topics,
    })))
}

pub(super) async fn export_topics_handler(State(state): State<AppState>) -> ApiResult<Response> {
    ensure_topics_seeded(&state).await?;
    let db = state.db.clone();
    let topics = run_db(move || db.list_topics(None, None)).await?;
    let mut lines = Vec::with_capacity(topics.len());
    for t in &topics {
        if let Ok(line) = serde_json::to_string(t) {
            lines.push(line);
        }
    }
    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"topics.jsonl\"",
            ),
        ],
        body,
    )
        .into_response())
}

pub(super) async fn test_judge_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    Json(state.pipeline.topic_judge().probe_connectivity(&cfg).await)
}

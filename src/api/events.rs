use super::{ApiResult, AppState, api_err, db_err, event_to_json, run_blocking, run_db};
use crate::db::DbError;
use crate::engine::topics::{MAX_TOPIC_ITEM_CHARS, MAX_TOPIC_LIST_ITEMS, TopicStoreError};
use crate::engine::vector_store::{VectorItem, normalize_l2};
use crate::models::{EventFilter, MetricsSummary};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub(super) async fn metrics_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<MetricsSummary>> {
    let db = state.db.clone();
    let summary = run_db(move || db.get_metrics()).await?;
    Ok(Json(summary))
}

#[derive(Debug, Deserialize, Default)]
pub struct EventsQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub verdict: Option<String>,
    pub category: Option<String>,
    pub prompt_category: Option<String>,
    pub flagged: Option<bool>,
    pub search: Option<String>,
    pub review_status: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub rule_id: Option<String>,
    pub severity: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
}

pub(super) async fn list_events_handler(
    State(state): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let offset = q.offset.unwrap_or(0);
    let filter = EventFilter {
        limit: Some(limit),
        offset: q.offset,
        verdict: q.verdict,
        category: q.category,
        prompt_category: q.prompt_category,
        flagged: q.flagged,
        search: q.search,
        review_status: q.review_status,
        start_time: q.start_time,
        end_time: q.end_time,
        rule_id: q.rule_id,
        severity: q.severity,
        sort_by: q.sort_by,
        sort_dir: q.sort_dir,
    };

    let db = state.db.clone();
    let (events, total) = run_db(move || db.list_events_paged(&filter)).await?;
    let events_json: Vec<serde_json::Value> = events.into_iter().map(event_to_json).collect();

    Ok(Json(json!({
        "events": events_json,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

pub(super) async fn get_event_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let db = state.db.clone();
    let lookup_id = id.clone();
    let event = run_db(move || db.get_event(&lookup_id))
        .await?
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, format!("Event '{}' not found", id)))?;

    Ok(Json(event_to_json(event)))
}

#[derive(Debug, Deserialize)]
pub struct ReviewPayload {
    pub review_status: String,
    pub notes: Option<String>,
    pub review_notes: Option<String>,
    pub add_vector_anchor: Option<bool>,
    pub add_to_corpus: Option<bool>,
    pub mute_rule_id: Option<String>,
    pub adjust_category_weight: Option<crate::models::AdjustWeightPayload>,
    pub add_topic_counter_example: Option<String>,
    pub add_topic_example: Option<String>,
}

fn prevalidate_topic_sample_target(
    db: &crate::db::Database,
    topic_id: &str,
    sample: &str,
    is_counter: bool,
) -> crate::db::Result<()> {
    let sample_trimmed: String = sample.trim().chars().take(MAX_TOPIC_ITEM_CHARS).collect();
    if sample_trimmed.is_empty() {
        return Ok(());
    }
    let topic = db
        .get_topic(topic_id)?
        .ok_or_else(|| DbError::NotFound(format!("Topic '{}' not found", topic_id)))?;
    let list = if is_counter {
        &topic.counter_examples
    } else {
        &topic.examples
    };
    if !list.iter().any(|s| s.eq_ignore_ascii_case(&sample_trimmed))
        && list.len() >= MAX_TOPIC_LIST_ITEMS
    {
        return Err(DbError::Validation(format!(
            "Topic list exceeds limit (max {} examples/counter_examples/keywords)",
            MAX_TOPIC_LIST_ITEMS
        )));
    }
    Ok(())
}

fn map_topic_store_to_db(err: TopicStoreError) -> DbError {
    match err {
        TopicStoreError::Validation(msg) | TopicStoreError::Conflict(msg) => DbError::Validation(msg),
        TopicStoreError::NotFound(msg) => DbError::NotFound(msg),
        TopicStoreError::Internal(msg) => {
            tracing::error!("Topic store error during review: {}", msg);
            DbError::LockError("Internal topic store error".to_string())
        }
    }
}

pub(super) async fn review_event_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ReviewPayload>,
) -> ApiResult<Json<serde_json::Value>> {
    let status = req.review_status.trim().to_lowercase();
    if status != "false_positive" && status != "confirmed_threat" {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Invalid review_status. Must be 'false_positive' or 'confirmed_threat'",
        ));
    }

    let notes = req.review_notes.or(req.notes);
    let add_anchor = req.add_vector_anchor.or(req.add_to_corpus).unwrap_or(false);
    if let Some(ref adj) = req.adjust_category_weight
        && (!adj.new_weight.is_finite() || !(0.0..=10.0).contains(&adj.new_weight))
    {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "adjust_category_weight.new_weight must be a finite number between 0.0 and 10.0",
        ));
    }
    let db = state.db.clone();
    let vector_store = Arc::clone(&state.vector_store);
    let topic_index = Arc::clone(state.pipeline.topic_index());
    let mute_rule_id = req.mute_rule_id;
    let adjust_weight = req.adjust_category_weight;
    let add_topic_counter_example = req.add_topic_counter_example;
    let add_topic_example = req.add_topic_example;

    let (review_result, anchor_added, topic_updated, updated_event) = run_blocking(move || {
        let event = db.get_event(&id)?.ok_or_else(|| {
            DbError::NotFound(format!("Event '{}' not found for review", id))
        })?;
        let is_hash_only = event.raw_prompt.starts_with("sha256:");
        let effective_add_anchor = add_anchor && !is_hash_only;
        let topic_sample = if !event.normalized_prompt.trim().is_empty()
            && !event.normalized_prompt.starts_with("sha256:")
        {
            event.normalized_prompt.as_str()
        } else {
            event.raw_prompt.as_str()
        };

        // Pre-validate topic targets BEFORE committing any review state to SQLite.
        if !is_hash_only {
            if let Some(ref topic_id) = add_topic_counter_example {
                prevalidate_topic_sample_target(&db, topic_id, topic_sample, true)?;
            }
            if let Some(ref topic_id) = add_topic_example {
                prevalidate_topic_sample_target(&db, topic_id, topic_sample, false)?;
            }
        }

        let review_result = db.review_event_with_anchor(
            &id,
            &status,
            notes.as_deref(),
            mute_rule_id.as_deref(),
            effective_add_anchor,
        )?;

        let mut anchor_added = review_result.vector_anchor_added;
        if effective_add_anchor {
            if let Some(ref existing_id) = review_result.vector_entry_id {
                let mut embedding = vector_store
                    .generate_embedding(&event.raw_prompt)
                    .map_err(|e| {
                        tracing::error!("Failed embedding vector anchor: {}", e);
                        DbError::LockError("Failed embedding vector anchor".to_string())
                    })?;
                normalize_l2(&mut embedding);
                db.update_vector_embedding(existing_id, &embedding)?;
                let item = VectorItem {
                    id: existing_id.clone(),
                    text: event.raw_prompt.clone(),
                    category: event.primary_category,
                    polarity: "benign".to_string(),
                    source: "dynamic_db".to_string(),
                    created_at: chrono::Utc::now().to_rfc3339(),
                    embedding,
                };
                vector_store
                    .insert_precomputed_item(item)
                    .map_err(|e| DbError::LockError(e.to_string()))?;
                anchor_added = true;
            } else {
                vector_store
                    .add_vector_persisted(
                        &db,
                        None,
                        &event.raw_prompt,
                        event.primary_category,
                        "malicious",
                    )
                    .map_err(|e| {
                        tracing::error!("Failed persisting review vector anchor: {}", e);
                        DbError::LockError("Failed persisting review vector anchor".to_string())
                    })?;
                anchor_added = true;
            }
        }

        if let Some(adj) = adjust_weight {
            let mut target_prof = db.resolve_profile(Some(&event.profile_name))?;
            target_prof
                .category_weights
                .insert(adj.category, adj.new_weight);
            db.update_profile(&target_prof.id, &target_prof)?;
        }

        let mut topic_updated: Option<String> = None;
        if !is_hash_only {
            if let Some(ref topic_id) = add_topic_counter_example
                && topic_index
                    .append_topic_sample(topic_id, topic_sample, true, &db, &vector_store)
                    .map_err(map_topic_store_to_db)?
            {
                topic_updated = Some(topic_id.clone());
            }
            if let Some(ref topic_id) = add_topic_example
                && topic_index
                    .append_topic_sample(topic_id, topic_sample, false, &db, &vector_store)
                    .map_err(map_topic_store_to_db)?
            {
                topic_updated = Some(topic_id.clone());
            }
        }

        let updated_event = db.get_event(&id)?;
        Ok::<_, DbError>((review_result, anchor_added, topic_updated, updated_event))
    })
    .await?
    .map_err(db_err)?;

    Ok(Json(json!({
        "success": review_result.success,
        "event_id": review_result.event_id,
        "review_status": review_result.review_status,
        "notes": review_result.notes,
        "muted_rule_id": review_result.muted_rule_id,
        "vector_anchor_added": anchor_added,
        "topic_updated": topic_updated,
        "event": updated_event.map(event_to_json),
    })))
}

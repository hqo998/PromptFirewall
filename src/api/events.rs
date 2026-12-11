use super::{ApiResult, AppState, api_err, db_err, event_to_json, run_blocking, run_db};
use crate::db::{Database, DbError};
use crate::engine::vector_store::VectorStore;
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

fn append_topic_sample_from_event(
    topic_id: &str,
    sample: &str,
    is_counter: bool,
    db: &Database,
    vector_store: &VectorStore,
    topic_index: &crate::engine::topics::TopicIndex,
) -> crate::db::Result<bool> {
    let sample_trimmed = sample.trim();
    if sample_trimmed.is_empty() {
        return Ok(false);
    }
    let Some(mut topic) = db.get_topic(topic_id)? else {
        return Err(DbError::NotFound(format!("Topic '{}' not found", topic_id)));
    };
    let list = if is_counter {
        &mut topic.counter_examples
    } else {
        &mut topic.examples
    };
    if list.iter().any(|s| s.eq_ignore_ascii_case(sample_trimmed)) {
        return Ok(false);
    }
    list.push(sample_trimmed.to_string());
    topic_index
        .compile_and_persist_topic(topic, db, vector_store)
        .map_err(DbError::Validation)?;
    Ok(true)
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

        let review_result = db.review_event_with_anchor(
            &id,
            &status,
            notes.as_deref(),
            mute_rule_id.as_deref(),
            effective_add_anchor,
        )?;

        let mut anchor_added = review_result.vector_anchor_added;
        if effective_add_anchor {
            let polarity = if status == "confirmed_threat" {
                "malicious"
            } else {
                "benign"
            };
            if let Ok(item) = vector_store.add_vector(
                review_result.vector_entry_id.clone(),
                &event.raw_prompt,
                event.primary_category,
                polarity,
            ) {
                anchor_added = true;
                if let Some(ref existing_id) = review_result.vector_entry_id {
                    let _ = db.update_vector_embedding(existing_id, &item.embedding);
                } else {
                    let db_entry = crate::models::VectorEntry {
                        id: item.id,
                        text: item.text,
                        category: item.category,
                        polarity: item.polarity,
                        embedding: Some(item.embedding),
                        created_at: chrono::Utc::now().to_rfc3339(),
                    };
                    let _ = db.insert_vector_entry(&db_entry);
                }
            }
        }

        if let Some(adj) = adjust_weight
            && let Some(mut target_prof) = db
                .get_profile(&event.profile_name)
                .ok()
                .flatten()
                .or_else(|| db.get_active_profile().ok())
        {
            target_prof
                .category_weights
                .insert(adj.category, adj.new_weight);
            let _ = db.update_profile(&target_prof.id, &target_prof);
        }

        let mut topic_updated: Option<String> = None;
        if !is_hash_only {
            let topic_sample = if !event.normalized_prompt.trim().is_empty()
                && !event.normalized_prompt.starts_with("sha256:")
            {
                &event.normalized_prompt
            } else {
                &event.raw_prompt
            };
            if let Some(ref topic_id) = add_topic_counter_example
                && append_topic_sample_from_event(
                    topic_id,
                    topic_sample,
                    true,
                    &db,
                    &vector_store,
                    &topic_index,
                )?
            {
                topic_updated = Some(topic_id.clone());
            }
            if let Some(ref topic_id) = add_topic_example
                && append_topic_sample_from_event(
                    topic_id,
                    topic_sample,
                    false,
                    &db,
                    &vector_store,
                    &topic_index,
                )?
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
        "event": updated_event,
    })))
}

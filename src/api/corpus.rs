use super::{ApiResult, AppState, api_err, run_blocking, run_db};
use crate::models::{RuleStat, ThreatCategory};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub(super) async fn rule_stats_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<RuleStat>>> {
    let db = state.db.clone();
    let stats = run_db(move || db.get_rule_stats()).await?;
    Ok(Json(stats))
}

#[derive(Debug, Deserialize, Default)]
pub struct CorpusQuery {
    pub polarity: Option<String>,
    pub category: Option<String>,
    pub search: Option<String>,
}

pub(super) async fn list_corpus_handler(
    State(state): State<AppState>,
    Query(q): Query<CorpusQuery>,
) -> Json<serde_json::Value> {
    let entries = state.vector_store.list_vectors(
        q.polarity.as_deref(),
        q.category.as_deref(),
        q.search.as_deref(),
    );
    let total = entries.len();
    Json(json!({
        "entries": entries,
        "total": total,
    }))
}

#[derive(Debug, Deserialize)]
pub struct AddCorpusPayload {
    pub text: String,
    pub category: String,
    #[serde(default = "default_malicious")]
    pub polarity: String,
}

fn default_malicious() -> String {
    "malicious".to_string()
}

const MAX_CORPUS_ENTRIES: usize = 10_000;
const MAX_CORPUS_TEXT_CHARS: usize = 8_192;

pub(super) async fn add_corpus_handler(
    State(state): State<AppState>,
    Json(payload): Json<AddCorpusPayload>,
) -> ApiResult<Json<serde_json::Value>> {
    if payload.text.trim().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Corpus text cannot be empty",
        ));
    }
    if payload.text.chars().count() > MAX_CORPUS_TEXT_CHARS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("Corpus text exceeds maximum length ({} chars)", MAX_CORPUS_TEXT_CHARS),
        ));
    }
    if state.vector_store.vector_count() >= MAX_CORPUS_ENTRIES {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("Maximum corpus entry limit ({}) reached", MAX_CORPUS_ENTRIES),
        ));
    }

    let category = ThreatCategory::from_category_str(&payload.category)
        .unwrap_or(ThreatCategory::InstructionOverride);
    let vector_store = Arc::clone(&state.vector_store);
    let db = state.db.clone();
    let text = payload.text;
    let polarity = payload.polarity;

    let item = run_blocking(move || {
        let item = vector_store
            .add_vector(None, &text, category, &polarity)
            .map_err(|e| {
                tracing::error!("Failed adding corpus vector: {}", e);
                "Failed to add corpus entry".to_string()
            })?;
        let db_entry = crate::models::VectorEntry {
            id: item.id.clone(),
            text: item.text.clone(),
            category: item.category,
            polarity: item.polarity.clone(),
            embedding: Some(item.embedding.clone()),
            created_at: chrono::Utc::now().to_rfc3339(),
        };
        let _ = db.insert_vector_entry(&db_entry);
        Ok::<_, String>(item)
    })
    .await?
    .map_err(|msg| api_err(StatusCode::INTERNAL_SERVER_ERROR, msg))?;

    Ok(Json(json!({
        "id": item.id,
        "text": item.text,
        "category": item.category.as_str(),
        "polarity": item.polarity,
        "success": true,
    })))
}

pub(super) async fn delete_corpus_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let vector_store = Arc::clone(&state.vector_store);
    let db = state.db.clone();
    let delete_id = id.clone();

    let (deleted_mem, deleted_db) = run_blocking(move || {
        let mem = vector_store.delete_vector(&delete_id);
        let db_del = db.delete_vector_entry(&delete_id).unwrap_or(false);
        (mem, db_del)
    })
    .await?;

    if !deleted_mem && !deleted_db {
        return Err(api_err(
            StatusCode::NOT_FOUND,
            format!("Corpus entry '{}' not found", id),
        ));
    }

    Ok(Json(json!({
        "success": true,
        "id": id,
    })))
}

// -----------------------------------------------------------------------------
// Session Tracking Handlers
// -----------------------------------------------------------------------------

#[derive(serde::Serialize)]
pub struct SessionsResponse {
    pub enabled: bool,
    pub window_secs: u64,
    pub sessions: Vec<crate::engine::session::SessionSnapshot>,
}

pub(super) async fn list_sessions_handler(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.current_config();
    match state.pipeline.session_tracker() {
        Some(tracker) => (
            StatusCode::OK,
            Json(SessionsResponse {
                enabled: true,
                window_secs: tracker.window_secs(),
                sessions: tracker.list_sessions(),
            }),
        ),
        None => (
            StatusCode::OK,
            Json(SessionsResponse {
                enabled: false,
                window_secs: cfg.session_window_secs,
                sessions: Vec::new(),
            }),
        ),
    }
}

pub(super) async fn reset_session_handler(
    State(state): State<AppState>,
    Path(actor_key): Path<String>,
) -> impl IntoResponse {
    let Some(tracker) = state.pipeline.session_tracker() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Session tracking is disabled" })),
        );
    };

    if tracker.reset_session(&actor_key) {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "success": true, "actor_key": actor_key })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Session not found", "actor_key": actor_key })),
        )
    }
}

pub(super) async fn clear_sessions_handler(State(state): State<AppState>) -> impl IntoResponse {
    let removed = state
        .pipeline
        .session_tracker()
        .map(|t| t.clear_all())
        .unwrap_or(0);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "success": true, "cleared": removed })),
    )
}

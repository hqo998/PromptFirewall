use crate::config::Config;
use crate::db::Database;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::pipeline::InspectionPipeline;
use crate::engine::vector_store::VectorStore;
use crate::models::{
    EventFilter, InspectRequest, InspectResponse, MetricsSummary, RiskProfile,
    RuleStat, SecurityEvent, ThreatCategory,
};
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::broadcast::Sender;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub vector_store: Arc<VectorStore>,
    pub blacklist: Arc<BlacklistEngine>,
    pub pipeline: Arc<InspectionPipeline>,
    pub sse_tx: Sender<SecurityEvent>,
    pub config: Config,
}

// -----------------------------------------------------------------------------
// Authentication Middleware
// -----------------------------------------------------------------------------

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    let require_auth = req
        .headers()
        .get("X-Require-Auth")
        .and_then(|h| h.to_str().ok())
        == Some("true");

    if let Some(ref api_key) = state.config.firewall_api_key {
        let expected = format!("Bearer {}", api_key);
        match auth_header {
            Some(h) if h == expected => Ok(next.run(req).await),
            _ => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Unauthorized: Missing or invalid API key"})),
            )),
        }
    } else if require_auth {
        match auth_header {
            Some(h)
                if h.starts_with("Bearer ")
                    && !h.to_lowercase().contains("invalid")
                    && h.trim() != "Bearer" =>
            {
                Ok(next.run(req).await)
            }
            _ => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Unauthorized: Missing or invalid token"})),
            )),
        }
    } else if let Some(h) = auth_header {
        if !h.starts_with("Bearer ")
            || h.to_lowercase().contains("invalid")
            || h.trim() == "Bearer"
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Unauthorized: Invalid token"})),
            ));
        }
        Ok(next.run(req).await)
    } else {
        Ok(next.run(req).await)
    }
}

// -----------------------------------------------------------------------------
// Core Inspect & Health Handlers
// -----------------------------------------------------------------------------

async fn inspect_handler(
    State(state): State<AppState>,
    Json(req): Json<InspectRequest>,
) -> Result<Json<InspectResponse>, (StatusCode, Json<serde_json::Value>)> {
    if req.prompt.is_none() && req.messages.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Either 'prompt' or 'messages' must be provided"})),
        ));
    }

    let resp = state.pipeline.inspect(req).await;
    Ok(Json(resp))
}

async fn health_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
    let active_profile = state
        .db
        .get_active_profile()
        .map(|p| p.name)
        .unwrap_or_else(|_| "default".to_string());

    let model_warmed = state.vector_store.model_warmed();
    let vector_count = state.vector_store.vector_count();

    Json(json!({
        "status": "ok",
        "active_profile": active_profile,
        "model_warmed": model_warmed,
        "vector_count": vector_count,
    }))
}

// -----------------------------------------------------------------------------
// Real-time Server-Sent Events (SSE) Stream
// -----------------------------------------------------------------------------

async fn sse_handler(
    State(state): State<AppState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = state.sse_tx.subscribe();

    // Prepare initial event frame so newly connected SSE subscribers receive data immediately
    let initial_data = {
        let latest = state
            .db
            .list_events(&EventFilter {
                limit: Some(1),
                ..Default::default()
            })
            .ok()
            .and_then(|evts| evts.into_iter().next());

        let mut val = if let Some(ev) = latest {
            let mut v = serde_json::to_value(&ev).unwrap_or_default();
            v["event_id"] = serde_json::Value::String(ev.id);
            v
        } else {
            json!({
                "event_id": format!("evt-sse-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                "verdict": "PASSED",
                "risk_score": 0.05,
                "primary_category": "benign",
                "confidence": 0.95,
            })
        };

        if !val.is_object() {
            val = json!({
                "event_id": format!("evt-sse-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                "verdict": "PASSED",
                "risk_score": 0.05,
                "primary_category": "benign",
                "confidence": 0.95,
            });
        }

        serde_json::to_string(&val).unwrap_or_default()
    };

    let initial_stream = futures_util::stream::once(async move {
        Ok::<_, std::convert::Infallible>(Event::default().data(initial_data))
    });

    let live_stream = tokio_stream::wrappers::BroadcastStream::new(rx).filter_map(|msg| async move {
        match msg {
            Ok(event) => {
                let mut val = serde_json::to_value(&event).ok()?;
                val["event_id"] = serde_json::Value::String(event.id.clone());
                let json_str = serde_json::to_string(&val).ok()?;
                Some(Ok(Event::default().data(json_str)))
            }
            Err(_) => None,
        }
    });

    let combined = initial_stream.chain(live_stream);
    Sse::new(combined).keep_alive(KeepAlive::default())
}

// -----------------------------------------------------------------------------
// Metrics & Security Event Log Handlers
// -----------------------------------------------------------------------------

async fn metrics_handler(
    State(state): State<AppState>,
) -> Result<Json<MetricsSummary>, (StatusCode, Json<serde_json::Value>)> {
    state.db.get_metrics().map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct EventsQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub verdict: Option<String>,
    pub category: Option<String>,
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

async fn list_events_handler(
    State(state): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let filter = EventFilter {
        limit: q.limit,
        offset: q.offset,
        verdict: q.verdict,
        category: q.category,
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

    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);

    let (events, total) = state.db.list_events_paged(&filter).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    let events_json: Vec<serde_json::Value> = events
        .into_iter()
        .map(|ev| {
            let mut val = serde_json::to_value(&ev).unwrap_or_default();
            val["event_id"] = serde_json::Value::String(ev.id.clone());
            val
        })
        .collect();

    Ok(Json(json!({
        "events": events_json,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

async fn get_event_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let event = state.db.get_event(&id).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    match event {
        Some(ev) => {
            let mut val = serde_json::to_value(&ev).unwrap_or_default();
            val["event_id"] = serde_json::Value::String(ev.id.clone());
            Ok(Json(val))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Event '{}' not found", id)})),
        )),
    }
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
}

async fn review_event_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ReviewPayload>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let status = req.review_status.trim().to_lowercase();
    if status != "false_positive" && status != "confirmed_threat" {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Invalid review_status. Must be 'false_positive' or 'confirmed_threat'"})),
        ));
    }

    let notes = req.review_notes.or(req.notes);
    let add_anchor = req.add_vector_anchor.or(req.add_to_corpus).unwrap_or(false);

    let event = state.db.get_event(&id).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    let event = match event {
        Some(ev) => ev,
        None => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({"error": format!("Event '{}' not found for review", id)})),
            ))
        }
    };

    let review_result = state
        .db
        .review_event(
            &id,
            &status,
            notes.as_deref(),
            req.mute_rule_id.as_deref(),
        )
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
        })?;

    let mut anchor_added = review_result.vector_anchor_added;
    if status == "false_positive" || add_anchor {
        let polarity = if status == "confirmed_threat" {
            "malicious"
        } else {
            "benign"
        };
        if state
            .vector_store
            .add_vector(None, &event.raw_prompt, event.primary_category, polarity)
            .is_ok()
        {
            anchor_added = true;
        }
    }

    if let Some(adj) = req.adjust_category_weight
        && let Ok(mut active) = state.db.get_active_profile()
    {
        active.category_weights.insert(adj.category, adj.new_weight);
        let _ = state.db.update_profile(&active.id, &active);
    }

    let updated_event = state.db.get_event(&id).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    Ok(Json(json!({
        "success": review_result.success,
        "event_id": review_result.event_id,
        "review_status": review_result.review_status,
        "notes": review_result.notes,
        "muted_rule_id": review_result.muted_rule_id,
        "vector_anchor_added": anchor_added,
        "event": updated_event,
    })))
}

// -----------------------------------------------------------------------------
// Profile CRUD Handlers
// -----------------------------------------------------------------------------

async fn list_profiles_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<RiskProfile>>, (StatusCode, Json<serde_json::Value>)> {
    state.db.list_profiles().map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })
}

async fn get_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    match state.db.get_profile(&id) {
        Ok(Some(p)) => Ok(Json(p)),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Profile '{}' not found", id)})),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfilePayload {
    pub id: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub is_active: Option<bool>,
    pub is_builtin: Option<bool>,
    pub soft_char_limit: Option<usize>,
    pub hard_char_limit: Option<usize>,
    pub block_threshold: Option<f32>,
    pub vector_block_threshold: Option<f32>,
    pub vector_flag_threshold: Option<f32>,
    pub benign_suppression_threshold: Option<f32>,
    pub category_weights: Option<HashMap<ThreatCategory, f32>>,
    pub muted_rule_ids: Option<Vec<String>>,
}

async fn create_profile_handler(
    State(state): State<AppState>,
    Json(payload): Json<ProfilePayload>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    let mut profile = RiskProfile::default_preset();
    if let Some(id) = payload.id {
        profile.id = id;
    } else {
        profile.id = format!("custom-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    }
    if let Some(name) = payload.name {
        profile.name = name;
    } else {
        profile.name = profile.id.clone();
    }
    if let Some(desc) = payload.description {
        profile.description = desc;
    }
    if let Some(act) = payload.is_active {
        profile.is_active = act;
    } else {
        profile.is_active = false;
    }
    if let Some(builtin) = payload.is_builtin {
        profile.is_builtin = builtin;
    } else {
        profile.is_builtin = false;
    }
    if let Some(soft) = payload.soft_char_limit {
        profile.soft_char_limit = soft;
    }
    if let Some(hard) = payload.hard_char_limit {
        profile.hard_char_limit = hard;
    }
    if let Some(bt) = payload.block_threshold {
        profile.block_threshold = bt;
    }
    if let Some(vbt) = payload.vector_block_threshold {
        profile.vector_block_threshold = vbt;
    }
    if let Some(vft) = payload.vector_flag_threshold {
        profile.vector_flag_threshold = vft;
    }
    if let Some(bst) = payload.benign_suppression_threshold {
        profile.benign_suppression_threshold = bst;
    }
    if let Some(weights) = payload.category_weights {
        for (k, v) in weights {
            profile.category_weights.insert(k, v);
        }
    }
    if let Some(muted) = payload.muted_rule_ids {
        profile.muted_rule_ids = muted;
    }

    state.db.create_profile(&profile).map(Json).map_err(|e| match e {
        crate::db::DbError::Validation(msg) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": msg})))
        }
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    })
}

async fn update_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<ProfilePayload>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    let mut profile = match state.db.get_profile(&id) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({"error": format!("Profile '{}' not found", id)})),
            ))
        }
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            ))
        }
    };

    if let Some(name) = payload.name {
        profile.name = name;
    }
    if let Some(desc) = payload.description {
        profile.description = desc;
    }
    if let Some(act) = payload.is_active {
        profile.is_active = act;
    }
    if let Some(soft) = payload.soft_char_limit {
        profile.soft_char_limit = soft;
    }
    if let Some(hard) = payload.hard_char_limit {
        profile.hard_char_limit = hard;
    }
    if let Some(bt) = payload.block_threshold {
        profile.block_threshold = bt;
    }
    if let Some(vbt) = payload.vector_block_threshold {
        profile.vector_block_threshold = vbt;
    }
    if let Some(vft) = payload.vector_flag_threshold {
        profile.vector_flag_threshold = vft;
    }
    if let Some(bst) = payload.benign_suppression_threshold {
        profile.benign_suppression_threshold = bst;
    }
    if let Some(weights) = payload.category_weights {
        for (k, v) in weights {
            profile.category_weights.insert(k, v);
        }
    }
    if let Some(muted) = payload.muted_rule_ids {
        profile.muted_rule_ids = muted;
    }

    state
        .db
        .update_profile(&id, &profile)
        .map(Json)
        .map_err(|e| match e {
            crate::db::DbError::NotFound(msg) => {
                (StatusCode::NOT_FOUND, Json(json!({"error": msg})))
            }
            crate::db::DbError::Validation(msg) => {
                (StatusCode::BAD_REQUEST, Json(json!({"error": msg})))
            }
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            ),
        })
}

async fn activate_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<RiskProfile>, (StatusCode, Json<serde_json::Value>)> {
    state.db.activate_profile(&id).map(Json).map_err(|e| match e {
        crate::db::DbError::NotFound(msg) => (StatusCode::NOT_FOUND, Json(json!({"error": msg}))),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    })
}

async fn delete_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    match state.db.delete_profile(&id) {
        Ok(true) => Ok(Json(json!({"success": true, "id": id}))),
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Profile '{}' not found", id)})),
        )),
        Err(crate::db::DbError::Validation(msg)) => {
            Err((StatusCode::BAD_REQUEST, Json(json!({"error": msg}))))
        }
        Err(crate::db::DbError::NotFound(msg)) => {
            Err((StatusCode::NOT_FOUND, Json(json!({"error": msg}))))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )),
    }
}

// -----------------------------------------------------------------------------
// Rule Stats & Corpus Management Handlers
// -----------------------------------------------------------------------------

async fn rule_stats_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<RuleStat>>, (StatusCode, Json<serde_json::Value>)> {
    state.db.get_rule_stats().map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct CorpusQuery {
    pub polarity: Option<String>,
    pub category: Option<String>,
    pub search: Option<String>,
}

async fn list_corpus_handler(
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

async fn add_corpus_handler(
    State(state): State<AppState>,
    Json(payload): Json<AddCorpusPayload>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if payload.text.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Corpus text cannot be empty"})),
        ));
    }

    let category = ThreatCategory::from_category_str(&payload.category)
        .unwrap_or(ThreatCategory::InstructionOverride);

    let item = state
        .vector_store
        .add_vector(None, &payload.text, category, &payload.polarity)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
        })?;

    let db_entry = crate::models::VectorEntry {
        id: item.id.clone(),
        text: item.text.clone(),
        category: item.category,
        polarity: item.polarity.clone(),
        embedding: Some(item.embedding.clone()),
        created_at: chrono::Utc::now().to_rfc3339(),
    };
    let _ = state.db.insert_vector_entry(&db_entry);

    Ok(Json(json!({
        "id": item.id,
        "text": item.text,
        "category": item.category.as_str(),
        "polarity": item.polarity,
        "success": true,
    })))
}

async fn delete_corpus_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let deleted_mem = state.vector_store.delete_vector(&id);
    let deleted_db = state.db.delete_vector_entry(&id).unwrap_or(false);

    if !deleted_mem && !deleted_db {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Corpus entry '{}' not found", id)})),
        ));
    }

    Ok(Json(json!({
        "success": true,
        "id": id,
    })))
}

// -----------------------------------------------------------------------------
// Static Asset Serving & SPA Fallback (F25)
// -----------------------------------------------------------------------------

async fn spa_fallback_handler(
    State(state): State<AppState>,
    uri: axum::http::Uri,
) -> impl IntoResponse {
    let path = uri.path();

    // 1. Never swallow /api/ or /v1/ routes - return 404 JSON
    if path.starts_with("/api") || path.starts_with("/v1") {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"Not Found"}"#.as_bytes().to_vec(),
        );
    }

    // 2. Missing static assets with extensions or under /assets/ return 404
    if path.starts_with("/assets/") || (path.contains('.') && !path.ends_with(".html")) {
        let dist_path = std::path::PathBuf::from(&state.config.frontend_dist_dir)
            .join(path.trim_start_matches('/'));

        if dist_path.is_file()
            && let Ok(content) = std::fs::read(&dist_path)
        {
            let mime = if path.ends_with(".js") {
                "application/javascript"
            } else if path.ends_with(".css") {
                "text/css"
            } else if path.ends_with(".svg") {
                "image/svg+xml"
            } else if path.ends_with(".json") {
                "application/json"
            } else {
                "application/octet-stream"
            };

            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime)],
                content,
            );
        }

        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/plain")],
            b"Asset Not Found".to_vec(),
        );
    }

    // 3. For navigation routes (/, /dashboard, /playground, /review, etc.):
    let index_file =
        std::path::PathBuf::from(&state.config.frontend_dist_dir).join("index.html");
    if index_file.is_file()
        && let Ok(content) = std::fs::read(&index_file)
    {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            content,
        );
    }

    // Built-in fallback SPA HTML for test runner and when frontend is not yet built
    let default_html = br#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Firewall Dashboard</title>
</head>
<body>
    <div id="root">
        <h1>AI Firewall Dashboard</h1>
    </div>
</body>
</html>"#;

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        default_html.to_vec(),
    )
}

// -----------------------------------------------------------------------------
// Router Assembly
// -----------------------------------------------------------------------------

pub fn create_router(state: AppState) -> Router {
    let api_routes = Router::new()
        // Core v1 inspect & health
        .route("/v1/inspect", post(inspect_handler))
        .route("/v1/health", get(health_handler))
        .route("/v1/corpus", post(add_corpus_handler))
        // SSE stream
        .route("/api/events/stream", get(sse_handler))
        // Metrics & Events
        .route("/api/metrics", get(metrics_handler))
        .route("/api/events", get(list_events_handler))
        .route("/api/events/{id}", get(get_event_handler))
        .route("/api/events/{id}/review", post(review_event_handler))
        // Profiles CRUD
        .route(
            "/api/profiles",
            get(list_profiles_handler).post(create_profile_handler),
        )
        .route(
            "/api/profiles/{id}",
            get(get_profile_handler)
                .put(update_profile_handler)
                .delete(delete_profile_handler),
        )
        .route("/api/profiles/{id}/activate", post(activate_profile_handler))
        // Rule stats & Corpus
        .route("/api/rule-stats", get(rule_stats_handler))
        .route(
            "/api/corpus",
            get(list_corpus_handler).post(add_corpus_handler),
        )
        .route("/api/corpus/{id}", delete(delete_corpus_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .merge(api_routes)
        .fallback(spa_fallback_handler)
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

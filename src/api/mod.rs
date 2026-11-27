use crate::config::Config;
use crate::engine::pipeline::InspectionPipeline;
use crate::engine::vector_store::VectorStore;
use crate::models::{InspectRequest, InspectResponse, OutputInspectRequest, OutputInspectResponse};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde_json::json;
use std::sync::Arc;
use tower_http::trace::TraceLayer;

#[derive(Clone)]
pub struct AppState {
    pub pipeline: Arc<InspectionPipeline>,
    pub vector_store: Arc<VectorStore>,
    pub config: Arc<Config>,
}

type ApiError = (StatusCode, Json<serde_json::Value>);

fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into() })))
}

async fn health_handler(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let model_warmed = state.vector_store.model_warmed();
    let vector_count = state.vector_store.vector_count();
    let (pipeline_clf_enabled, classifier_warmed) = state.pipeline.classifier_status();
    let classifier_enabled = state.config.enable_classifier || pipeline_clf_enabled;
    let ready = model_warmed && (!classifier_enabled || classifier_warmed);

    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(json!({
            "status": if ready { "ready" } else { "not_ready" },
            "model_warmed": model_warmed,
            "vector_count": vector_count,
            "classifier_enabled": classifier_enabled,
            "classifier_warmed": classifier_warmed,
        })),
    )
}

async fn inspect_input_handler(
    State(state): State<AppState>,
    Json(req): Json<InspectRequest>,
) -> Result<Json<InspectResponse>, ApiError> {
    if req.prompt.is_none()
        && req.messages.is_none()
        && req.tool_calls.is_none()
        && req.mcp_request.is_none()
    {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Either 'prompt', 'messages', 'tool_calls', or 'mcp_request' must be provided",
        ));
    }

    Ok(Json(state.pipeline.inspect_input(req).await))
}

async fn inspect_output_handler(
    State(state): State<AppState>,
    Json(req): Json<OutputInspectRequest>,
) -> Result<Json<OutputInspectResponse>, ApiError> {
    if req.text.trim().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "'text' must be provided and non-empty",
        ));
    }

    Ok(Json(state.pipeline.inspect_output(req).await))
}

fn extract_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            return Some(rest.trim());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn constant_time_eq_token(provided: &str, expected: &str) -> bool {
    let a = digest(&SHA256, provided.as_bytes());
    let b = digest(&SHA256, expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.as_ref().iter().zip(b.as_ref().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn api_key_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(ref expected) = state.config.api_key {
        let provided = extract_token(req.headers());
        let authorized = provided
            .map(|tok| constant_time_eq_token(tok, expected))
            .unwrap_or(false);
        if !authorized {
            return api_err(StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        }
    }

    next.run(req).await
}

pub fn create_router(state: AppState) -> Router {
    let max_body_bytes = state.config.max_request_body_bytes;

    let protected_v1 = Router::new()
        .route("/inspect/input", post(inspect_input_handler))
        .route("/inspect/output", post(inspect_output_handler))
        .layer(middleware::from_fn_with_state(state.clone(), api_key_auth));

    Router::new()
        .route("/health", get(health_handler))
        .nest("/v1", protected_v1)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

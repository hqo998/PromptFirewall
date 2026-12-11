use super::{ApiResult, AppState, api_err, event_to_json};
use crate::auth::{CallerAuth, enforce_data_plane_overrides};
use crate::models::{
    InspectRequest, InspectResponse, OutputInspectRequest, OutputInspectResponse,
};
use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::StreamExt;
use serde_json::json;

pub(super) async fn inspect_handler(
    State(state): State<AppState>,
    caller: Option<Extension<CallerAuth>>,
    Json(mut req): Json<InspectRequest>,
) -> ApiResult<Json<InspectResponse>> {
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

    let caller_auth = caller.map(|c| c.0).unwrap_or_default();
    req.dlp_mode = enforce_data_plane_overrides(
        &state,
        caller_auth,
        req.profile.as_deref(),
        req.dlp_mode,
        req.skip_judge,
    )
    .await?;

    Ok(Json(state.pipeline.inspect(req).await))
}

pub(super) async fn inspect_output_handler(
    State(state): State<AppState>,
    caller: Option<Extension<CallerAuth>>,
    Json(mut req): Json<OutputInspectRequest>,
) -> ApiResult<Json<OutputInspectResponse>> {
    if req.text.trim().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "'text' must be provided and non-empty",
        ));
    }

    let caller_auth = caller.map(|c| c.0).unwrap_or_default();
    req.dlp_mode = enforce_data_plane_overrides(
        &state,
        caller_auth,
        req.profile.as_deref(),
        req.dlp_mode,
        req.skip_judge,
    )
    .await?;

    Ok(Json(state.pipeline.inspect_output(req).await))
}

pub(super) async fn healthz_handler() -> Json<serde_json::Value> {
    Json(json!({ "status": "alive" }))
}

pub(super) async fn metrics_prometheus_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if !state.config.metrics_allow_unauthenticated
        && let Err(auth_err) = crate::auth::is_admin_authorized(&state, &headers)
    {
        return auth_err.into_response();
    }

    let db = state.db.clone();
    let db_ok = tokio::task::spawn_blocking(move || db.ping().is_ok())
        .await
        .unwrap_or(false);
    let body = state
        .telemetry
        .render_prometheus(state.vector_store.vector_count(), db_ok);
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn readyz_handler(
    State(state): State<AppState>,
) -> (StatusCode, Json<serde_json::Value>) {
    let db = state.db.clone();
    let db_ok = tokio::task::spawn_blocking(move || db.ping().is_ok())
        .await
        .unwrap_or(false);
    let model_warmed = state.vector_store.model_warmed();
    let (pipeline_clf_enabled, classifier_warmed) = state.pipeline.classifier_status();
    let classifier_enabled = state.current_config().enable_classifier || pipeline_clf_enabled;
    let ready = db_ok && model_warmed && (!classifier_enabled || classifier_warmed);

    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if ready { "ready" } else { "not_ready" },
            "db": db_ok,
            "model_warmed": model_warmed,
            "vector_count": state.vector_store.vector_count(),
            "classifier_enabled": classifier_enabled,
            "classifier_warmed": classifier_warmed,
        })),
    )
}

pub(super) async fn health_handler(
    State(state): State<AppState>,
) -> (StatusCode, Json<serde_json::Value>) {
    let db = state.db.clone();
    let (db_ok, active_profile) = tokio::task::spawn_blocking(move || {
        let ok = db.ping().is_ok();
        let prof = db
            .get_active_profile()
            .map(|p| p.name)
            .unwrap_or_else(|_| "default".to_string());
        (ok, prof)
    })
    .await
    .unwrap_or_else(|_| (false, "default".to_string()));

    let model_warmed = state.vector_store.model_warmed();
    let vector_count = state.vector_store.vector_count();
    let (pipeline_clf_enabled, classifier_warmed) = state.pipeline.classifier_status();
    let classifier_enabled = state.current_config().enable_classifier || pipeline_clf_enabled;

    let status = if db_ok && model_warmed {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(json!({
            "status": if db_ok { "ok" } else { "degraded" },
            "db": db_ok,
            "active_profile": active_profile,
            "model_warmed": model_warmed,
            "vector_count": vector_count,
            "classifier_enabled": classifier_enabled,
            "classifier_warmed": classifier_warmed,
        })),
    )
}

pub(super) async fn sse_handler(
    State(state): State<AppState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = state.sse_tx.subscribe();

    // Prepare initial event frame so newly connected SSE subscribers receive data immediately
    let db = state.db.clone();
    let latest = tokio::task::spawn_blocking(move || db.get_latest_event().ok().flatten())
        .await
        .ok()
        .flatten();

    let initial_data = {
        let fallback = || {
            json!({
                "event_id": format!("evt-sse-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                "verdict": "PASSED",
                "risk_score": 0.05,
                "primary_category": "benign",
                "confidence": 0.95,
            })
        };

        let val = latest
            .map(event_to_json)
            .filter(|v| v.is_object())
            .unwrap_or_else(fallback);

        serde_json::to_string(&val).unwrap_or_default()
    };

    let initial_stream = futures_util::stream::once(async move {
        Ok::<_, std::convert::Infallible>(Event::default().data(initial_data))
    });

    let live_stream =
        tokio_stream::wrappers::BroadcastStream::new(rx).filter_map(|msg| async move {
            match msg {
                Ok(event) => {
                    let json_str = serde_json::to_string(&event_to_json(event)).ok()?;
                    Some(Ok(Event::default().data(json_str)))
                }
                Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "SSE subscriber lagged behind broadcast buffer");
                    let payload = json!({ "skipped": skipped }).to_string();
                    Some(Ok(Event::default().event("lagged").data(payload)))
                }
            }
        });

    Sse::new(initial_stream.chain(live_stream)).keep_alive(KeepAlive::default())
}

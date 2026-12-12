use crate::auth::{
    AuthState, admin_auth_middleware, data_plane_auth_middleware, login_handler, logout_handler,
    session_status_handler,
};
use crate::db::DbError;
use crate::ingress::{PeerIp, attach_peer_ip_middleware};
use crate::models::SecurityEvent;
use crate::proxy::{
    ProxyState, chat_completions_proxy_handler, models_proxy_handler, test_upstream_handler,
};
use crate::rate_limit::{
    RateLimitState, concurrency_limit_middleware, login_rate_limit_middleware,
    rate_limit_middleware,
};
use crate::state::SecurityHeadersState;
pub use crate::state::AppState;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRef, State},
    http::{HeaderName, Method, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::{delete, get, post},
};
use serde_json::json;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;

mod corpus;
mod events;
mod inspect;
mod profiles;
mod settings;
mod static_assets;
mod topics;

pub use corpus::{AddCorpusPayload, CorpusQuery, SessionsResponse};
pub use events::{EventsQuery, ReviewPayload};
pub use profiles::ProfilePayload;
pub use topics::{
    CloneTopicPayload, ImportTopicItem, ImportTopicsPayload, TopicPayload, TopicTestRequest,
    TopicsQuery,
};

pub(super) type ApiError = (StatusCode, Json<serde_json::Value>);
pub(super) type ApiResult<T> = Result<T, ApiError>;

pub(super) fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into() })))
}

pub(super) fn db_err(err: DbError) -> ApiError {
    match err {
        DbError::NotFound(msg) => api_err(StatusCode::NOT_FOUND, msg),
        DbError::Validation(msg) => api_err(StatusCode::BAD_REQUEST, msg),
        other => {
            tracing::error!("Database error: {}", other);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
        }
    }
}

pub(super) async fn run_blocking<F, T>(f: F) -> ApiResult<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        tracing::error!("Blocking task panicked or failed: {}", e);
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
    })
}

pub(super) async fn run_db<F, T>(f: F) -> ApiResult<T>
where
    F: FnOnce() -> crate::db::Result<T> + Send + 'static,
    T: Send + 'static,
{
    run_blocking(f).await?.map_err(db_err)
}

pub(super) fn event_to_json(ev: SecurityEvent) -> serde_json::Value {
    let mut val = serde_json::to_value(&ev).unwrap_or_default();
    val["event_id"] = serde_json::Value::String(ev.id);
    val
}

async fn security_headers_middleware(
    State(state): State<SecurityHeadersState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let peer_ip = req.extensions().get::<PeerIp>().and_then(|p| p.0);
    let is_https = state.cookie_secure || state.ingress.request_is_https(peer_ip, req.headers());
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("permissions-policy"),
        header::HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

fn build_cors_layer(origins: &[String]) -> Option<CorsLayer> {
    let parsed: Vec<header::HeaderValue> = origins
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<header::HeaderValue>().ok())
        .collect();
    if parsed.is_empty() {
        return None;
    }
    Some(
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(parsed))
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                axum::http::HeaderName::from_static("x-firewall-profile"),
                axum::http::HeaderName::from_static("x-firewall-dlp"),
                axum::http::HeaderName::from_static("x-session-id"),
                axum::http::HeaderName::from_static("x-upstream-authorization"),
            ])
            .allow_credentials(true),
    )
}

pub fn create_router(state: AppState) -> Router {
    let public_routes = Router::new()
        .route("/healthz", get(inspect::healthz_handler))
        .route("/readyz", get(inspect::readyz_handler))
        .route("/metrics", get(inspect::metrics_prometheus_handler))
        .route("/api/auth/session", get(session_status_handler))
        .route("/api/auth/logout", post(logout_handler));

    let auth_state = AuthState::from_ref(&state);
    let rate_limit_state = RateLimitState::from_ref(&state);
    let security_headers_state = SecurityHeadersState::from_ref(&state);
    let _proxy_state = ProxyState::from_ref(&state);

    let login_route = Router::new()
        .route("/api/auth/login", post(login_handler))
        .layer(axum::middleware::from_fn_with_state(
            rate_limit_state.clone(),
            login_rate_limit_middleware,
        ));

    let data_plane_routes = Router::new()
        .route("/v1/inspect", post(inspect::inspect_handler))
        .route("/v1/inspect/output", post(inspect::inspect_output_handler))
        .route("/v1/chat/completions", post(chat_completions_proxy_handler))
        .route("/v1/models", get(models_proxy_handler))
        .route("/models", get(models_proxy_handler))
        .route("/v1/health", get(inspect::health_handler))
        .layer(axum::middleware::from_fn_with_state(
            auth_state.clone(),
            data_plane_auth_middleware,
        ));

    let admin_routes = Router::new()
        .route("/v1/corpus", post(corpus::add_corpus_handler))
        .route("/api/events/stream", get(inspect::sse_handler))
        .route("/api/metrics", get(events::metrics_handler))
        .route("/api/events", get(events::list_events_handler))
        .route("/api/events/{id}", get(events::get_event_handler))
        .route("/api/events/{id}/review", post(events::review_event_handler))
        .route(
            "/api/profiles",
            get(profiles::list_profiles_handler).post(profiles::create_profile_handler),
        )
        .route(
            "/api/profiles/{id}",
            get(profiles::get_profile_handler)
                .put(profiles::update_profile_handler)
                .delete(profiles::delete_profile_handler),
        )
        .route(
            "/api/profiles/{id}/activate",
            post(profiles::activate_profile_handler),
        )
        .route("/api/rule-stats", get(corpus::rule_stats_handler))
        .route(
            "/api/sessions",
            get(corpus::list_sessions_handler).delete(corpus::clear_sessions_handler),
        )
        .route(
            "/api/sessions/{actor_key}",
            delete(corpus::reset_session_handler),
        )
        .route(
            "/api/settings",
            get(settings::get_settings_handler).put(settings::update_settings_handler),
        )
        .route("/api/settings/reset", post(settings::reset_settings_handler))
        .route("/api/settings/test-upstream", post(test_upstream_handler))
        .route("/api/settings/test-judge", post(settings::test_judge_handler))
        .route(
            "/api/topics",
            get(topics::list_topics_handler).post(topics::create_topic_handler),
        )
        .route("/api/topics/test", post(topics::test_topics_handler))
        .route("/api/topics/import", post(topics::import_topics_handler))
        .route("/api/topics/export", get(topics::export_topics_handler))
        .route(
            "/api/topics/{id}",
            get(topics::get_topic_handler)
                .put(topics::update_topic_handler)
                .delete(topics::delete_topic_handler),
        )
        .route("/api/topics/{id}/clone", post(topics::clone_topic_handler))
        .route(
            "/api/corpus",
            get(corpus::list_corpus_handler).post(corpus::add_corpus_handler),
        )
        .route(
            "/api/corpus/{id}",
            delete(corpus::delete_corpus_handler),
        )
        .layer(axum::middleware::from_fn_with_state(
            auth_state,
            admin_auth_middleware,
        ));

    let body_limit_bytes = state.config.max_request_body_bytes.max(1);
    let mut app = Router::new()
        .merge(public_routes)
        .merge(login_route)
        .merge(data_plane_routes)
        .merge(admin_routes)
        .fallback(static_assets::spa_fallback_handler)
        .layer(DefaultBodyLimit::max(body_limit_bytes))
        .layer(RequestBodyLimitLayer::new(body_limit_bytes))
        .layer(axum::middleware::from_fn_with_state(
            rate_limit_state.clone(),
            rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            rate_limit_state,
            concurrency_limit_middleware,
        ));

    if let Some(cors) = build_cors_layer(&state.config.cors_allowed_origins) {
        app = app.layer(cors);
    }

    let x_request_id = HeaderName::from_static("x-request-id");
    app.layer(axum::middleware::from_fn_with_state(
        security_headers_state,
        security_headers_middleware,
    ))
        .layer(axum::middleware::from_fn(attach_peer_ip_middleware))
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<_>| {
                let request_id = req
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-");
                tracing::info_span!(
                    "http_request",
                    method = %req.method(),
                    path = %req.uri().path(),
                    request_id = %request_id,
                )
            }),
        )
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid))
        .with_state(state)
}

use crate::auth::{
    SessionSigner, admin_auth_middleware, data_plane_auth_middleware, login_handler,
    logout_handler, session_status_handler,
};
use crate::config::{
    Config, ReadOnlySystemInfo, RuntimeSettingsPatch, RuntimeSettingsView, mask_api_key,
};
use crate::crypto::SecretBox;
use crate::db::{Database, DbError};
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::pipeline::InspectionPipeline;
use crate::engine::vector_store::VectorStore;
use crate::models::{
    DlpMode, EventFilter, InspectRequest, InspectResponse, MetricsSummary, OutputInspectRequest,
    OutputInspectResponse, RiskProfile, RuleStat, SecurityEvent, ThreatCategory,
};
use crate::proxy::{chat_completions_proxy_handler, models_proxy_handler, test_upstream_handler};
use crate::rate_limit::{
    RateLimiter, attach_peer_ip_middleware, concurrency_limit_middleware,
    login_rate_limit_middleware, rate_limit_middleware,
};
use crate::telemetry::Telemetry;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderName, Method, StatusCode, header},
    middleware::Next,
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{delete, get, post},
};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::broadcast::Sender;

type ApiError = (StatusCode, Json<serde_json::Value>);
type ApiResult<T> = Result<T, ApiError>;

fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into() })))
}

fn db_err(err: DbError) -> ApiError {
    match err {
        DbError::NotFound(msg) => api_err(StatusCode::NOT_FOUND, msg),
        DbError::Validation(msg) => api_err(StatusCode::BAD_REQUEST, msg),
        other => api_err(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

async fn run_blocking<F, T>(f: F) -> ApiResult<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Blocking task failed: {}", e),
        )
    })
}

async fn run_db<F, T>(f: F) -> ApiResult<T>
where
    F: FnOnce() -> crate::db::Result<T> + Send + 'static,
    T: Send + 'static,
{
    run_blocking(f).await?.map_err(db_err)
}

fn event_to_json(ev: SecurityEvent) -> serde_json::Value {
    let mut val = serde_json::to_value(&ev).unwrap_or_default();
    val["event_id"] = serde_json::Value::String(ev.id);
    val
}

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub vector_store: Arc<VectorStore>,
    pub blacklist: Arc<BlacklistEngine>,
    pub pipeline: Arc<InspectionPipeline>,
    pub sse_tx: Sender<SecurityEvent>,
    pub config: Config,
    pub live_config: Arc<std::sync::RwLock<Config>>,
    pub session_signer: Arc<SessionSigner>,
    pub secret_box: Option<Arc<SecretBox>>,
    pub rate_limiter: Arc<RateLimiter>,
    pub login_rate_limiter: Arc<RateLimiter>,
    pub concurrency_limiter: Arc<tokio::sync::Semaphore>,
    pub telemetry: Arc<Telemetry>,
}

impl AppState {
    pub fn new(
        db: Database,
        vector_store: Arc<VectorStore>,
        blacklist: Arc<BlacklistEngine>,
        pipeline: Arc<InspectionPipeline>,
        sse_tx: Sender<SecurityEvent>,
        config: Config,
    ) -> Self {
        let session_signer = Arc::new(SessionSigner::new(
            config.session_secret.as_deref(),
            config.admin_session_ttl_secs,
            config.cookie_secure,
        ));
        let secret_box = config
            .settings_encryption_key
            .as_deref()
            .and_then(|raw| match SecretBox::from_env_str(raw) {
                Ok(sb) => Some(Arc::new(sb)),
                Err(e) => {
                    tracing::error!("Invalid SETTINGS_ENCRYPTION_KEY ignored: {}", e);
                    None
                }
            });
        let rate_limiter = Arc::new(RateLimiter::new(
            f64::from(config.rate_limit_rps),
            f64::from(config.rate_limit_burst),
        ));
        // Tight brute-force protection for admin login: 5 req/min steady, burst 10
        let login_rate_limiter = Arc::new(RateLimiter::new(5.0 / 60.0, 10.0));
        let concurrency_limiter = Arc::new(tokio::sync::Semaphore::new(
            config.max_concurrent_requests.max(1),
        ));
        let telemetry = Arc::new(Telemetry::new());
        pipeline.attach_telemetry(telemetry.clone());
        let live_config = Arc::new(std::sync::RwLock::new(config.clone()));
        Self {
            db,
            vector_store,
            blacklist,
            pipeline,
            sse_tx,
            config,
            live_config,
            session_signer,
            secret_box,
            rate_limiter,
            login_rate_limiter,
            concurrency_limiter,
            telemetry,
        }
    }

    pub fn with_effective_config(self, effective: Config) -> Self {
        if let Ok(mut guard) = self.live_config.write() {
            *guard = effective;
        }
        self
    }

    pub fn current_config(&self) -> Config {
        self.live_config
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.config.clone())
    }
}

// -----------------------------------------------------------------------------
// Core Inspect, Liveness, Readiness & Health Handlers
// -----------------------------------------------------------------------------

async fn inspect_handler(
    State(state): State<AppState>,
    Json(req): Json<InspectRequest>,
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

    Ok(Json(state.pipeline.inspect(req).await))
}

async fn inspect_output_handler(
    State(state): State<AppState>,
    Json(req): Json<OutputInspectRequest>,
) -> ApiResult<Json<OutputInspectResponse>> {
    if req.text.trim().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "'text' must be provided and non-empty",
        ));
    }

    Ok(Json(state.pipeline.inspect_output(req).await))
}

async fn healthz_handler() -> Json<serde_json::Value> {
    Json(json!({ "status": "alive" }))
}

async fn metrics_prometheus_handler(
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

async fn readyz_handler(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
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

async fn health_handler(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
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

// -----------------------------------------------------------------------------
// Runtime Settings Handlers
// -----------------------------------------------------------------------------

fn url_origin_key(raw: &str) -> Option<(String, String, Option<u16>)> {
    let u = reqwest::Url::parse(raw.trim()).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some((
        u.scheme().to_ascii_lowercase(),
        host,
        u.port_or_known_default(),
    ))
}

fn build_settings_view(state: &AppState, has_overrides: bool) -> RuntimeSettingsView {
    let cfg = state.current_config();
    let (pipeline_clf_enabled, classifier_warmed) = state.pipeline.classifier_status();
    let classifier_enabled = cfg.enable_classifier || pipeline_clf_enabled;
    let masked_key = cfg.upstream_llm_api_key.as_deref().map(mask_api_key);

    RuntimeSettingsView {
        inspect_timeout_ms: cfg.inspect_timeout_ms,
        enable_session_tracking: cfg.enable_session_tracking,
        session_window_secs: cfg.session_window_secs,
        classifier_enabled,
        classifier_warmed,
        classifier_threshold: cfg.classifier_threshold,
        classifier_uncertainty_min: cfg.classifier_uncertainty_min,
        upstream_llm_url: cfg.upstream_llm_url,
        has_upstream_api_key: masked_key.is_some(),
        upstream_llm_api_key_masked: masked_key,
        upstream_timeout_ms: cfg.upstream_timeout_ms,
        has_overrides,
        read_only: ReadOnlySystemInfo {
            host: cfg.host,
            port: cfg.port,
            database_path: cfg.database_path,
            corpus_path: cfg.corpus_path,
            classifier_model_id: cfg.classifier_model_id,
            embedding_pool_size: cfg.embedding_pool_size,
            firewall_auth_configured: cfg.firewall_api_key.is_some(),
            admin_auth_configured: cfg.firewall_admin_key.is_some(),
            secret_encryption_configured: state.secret_box.is_some(),
            event_retention_days: cfg.event_retention_days,
            prompt_storage_mode: cfg.prompt_storage_mode.as_str().to_string(),
        },
    }
}

async fn get_settings_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<RuntimeSettingsView>> {
    let db = state.db.clone();
    let overrides = run_db(move || db.get_settings_map()).await?;
    Ok(Json(build_settings_view(&state, !overrides.is_empty())))
}

async fn update_settings_handler(
    State(state): State<AppState>,
    Json(patch): Json<RuntimeSettingsPatch>,
) -> ApiResult<Json<RuntimeSettingsView>> {
    let mut updates: Vec<(&'static str, String)> = Vec::new();

    if let Some(ms) = patch.inspect_timeout_ms {
        if !(10..=60_000).contains(&ms) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "inspect_timeout_ms must be between 10 and 60000 ms",
            ));
        }
        updates.push(("inspect_timeout_ms", ms.to_string()));
    }

    if let Some(enabled) = patch.enable_session_tracking {
        updates.push((
            "enable_session_tracking",
            if enabled { "true" } else { "false" }.to_string(),
        ));
    }

    if let Some(secs) = patch.session_window_secs {
        if !(5..=86_400).contains(&secs) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "session_window_secs must be between 5 and 86400 seconds",
            ));
        }
        updates.push(("session_window_secs", secs.to_string()));
    }

    if let Some(enabled) = patch.enable_classifier {
        updates.push((
            "enable_classifier",
            if enabled { "true" } else { "false" }.to_string(),
        ));
    }

    for (key, val_opt) in [
        ("classifier_threshold", patch.classifier_threshold),
        (
            "classifier_uncertainty_min",
            patch.classifier_uncertainty_min,
        ),
    ] {
        if let Some(v) = val_opt {
            if !(0.0..=1.0).contains(&v) || v.is_nan() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    format!("{} must be between 0.0 and 1.0", key),
                ));
            }
            updates.push((key, format!("{:.4}", v)));
        }
    }

    let prev_cfg = state.current_config();
    let mut origin_changed = false;

    if let Some(ref raw_url) = patch.upstream_llm_url {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            crate::ssrf::validate_upstream_url(trimmed, &state.config.upstream_allowed_hosts)
                .await
                .map_err(|msg| api_err(StatusCode::BAD_REQUEST, msg))?;

            if let Some(prev_url) = prev_cfg.upstream_llm_url.as_deref()
                && url_origin_key(prev_url) != url_origin_key(trimmed)
            {
                origin_changed = true;
            }
        }
        updates.push(("upstream_llm_url", trimmed.to_string()));
    }

    let new_key_trimmed = patch
        .upstream_llm_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if patch.clear_upstream_api_key == Some(true)
        || (origin_changed && new_key_trimmed.is_none())
    {
        updates.push(("upstream_llm_api_key", String::new()));
    } else if let Some(trimmed) = new_key_trimmed {
        if let Some(ref sb) = state.secret_box {
            let encrypted = sb
                .encrypt(trimmed)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            updates.push(("upstream_llm_api_key", encrypted));
        } else if state.config.allow_plaintext_db_secrets {
            tracing::warn!(
                "Persisting upstream_llm_api_key in SQLite without SETTINGS_ENCRYPTION_KEY (ALLOW_PLAINTEXT_DB_SECRETS=true)"
            );
            updates.push(("upstream_llm_api_key", trimmed.to_string()));
        } else {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "SETTINGS_ENCRYPTION_KEY must be configured to persist upstream API keys in SQLite (or set ALLOW_PLAINTEXT_DB_SECRETS=true)",
            ));
        }
    }

    if let Some(ms) = patch.upstream_timeout_ms {
        if !(500..=300_000).contains(&ms) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "upstream_timeout_ms must be between 500 and 300000 ms",
            ));
        }
        updates.push(("upstream_timeout_ms", ms.to_string()));
    }

    let db = state.db.clone();
    let overrides = run_db(move || {
        for (key, val) in updates {
            db.upsert_setting(key, &val)?;
        }
        db.get_settings_map()
    })
    .await?;
    let mut effective = state.config.clone();
    effective.apply_overrides(&overrides);
    if let Ok(mut guard) = state.live_config.write() {
        *guard = effective.clone();
    }
    state.pipeline.update_runtime_config(&effective);

    if effective.enable_classifier
        && !state.pipeline.has_classifier()
        && state.pipeline.try_begin_classifier_load()
    {
        let pipeline = state.pipeline.clone();
        let model_id = effective.classifier_model_id.clone();
        let model_path = effective.classifier_model_path.clone();
        let cache_dir = effective.classifier_cache_dir.clone();
        tokio::spawn(async move {
            let load_res = tokio::task::spawn_blocking(move || {
                let clf_cache =
                    (!cache_dir.is_empty()).then(|| std::path::PathBuf::from(&cache_dir));
                let clf_local = model_path.as_deref().map(std::path::Path::new);
                crate::engine::classifier::OnnxPromptClassifier::from_hf_or_dir(
                    &model_id,
                    clf_local,
                    clf_cache.as_deref(),
                )
            })
            .await;

            match load_res {
                Ok(Ok(clf)) => {
                    tracing::info!(
                        "Stage 3 ONNX PromptClassifier loaded and warmed dynamically at runtime"
                    );
                    pipeline.set_classifier(Some(Arc::new(clf)));
                }
                Ok(Err(e)) => {
                    tracing::warn!("Runtime initialization of Stage 3 classifier failed: {}", e);
                }
                Err(e) => {
                    tracing::warn!("Runtime classifier loader task panicked: {}", e);
                }
            }
            pipeline.finish_classifier_load();
        });
    }

    Ok(Json(build_settings_view(&state, !overrides.is_empty())))
}

async fn reset_settings_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<RuntimeSettingsView>> {
    let db = state.db.clone();
    run_db(move || db.clear_all_settings()).await?;

    let effective = state.config.clone();
    if let Ok(mut guard) = state.live_config.write() {
        *guard = effective.clone();
    }
    state.pipeline.update_runtime_config(&effective);

    Ok(Json(build_settings_view(&state, false)))
}

// -----------------------------------------------------------------------------
// Real-time Server-Sent Events (SSE) Stream
// -----------------------------------------------------------------------------

async fn sse_handler(
    State(state): State<AppState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = state.sse_tx.subscribe();

    // Prepare initial event frame so newly connected SSE subscribers receive data immediately
    let db = state.db.clone();
    let latest = tokio::task::spawn_blocking(move || {
        db.list_events(&EventFilter {
            limit: Some(1),
            ..Default::default()
        })
        .ok()
        .and_then(|evts| evts.into_iter().next())
    })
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
            let event = msg.ok()?;
            let json_str = serde_json::to_string(&event_to_json(event)).ok()?;
            Some(Ok(Event::default().data(json_str)))
        });

    Sse::new(initial_stream.chain(live_stream)).keep_alive(KeepAlive::default())
}

// -----------------------------------------------------------------------------
// Metrics & Security Event Log Handlers
// -----------------------------------------------------------------------------

async fn metrics_handler(State(state): State<AppState>) -> ApiResult<Json<MetricsSummary>> {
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

async fn list_events_handler(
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

async fn get_event_handler(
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
}

async fn review_event_handler(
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
    let db = state.db.clone();
    let vector_store = Arc::clone(&state.vector_store);
    let mute_rule_id = req.mute_rule_id;
    let adjust_weight = req.adjust_category_weight;

    let (review_result, anchor_added, updated_event) = run_blocking(move || {
        let event = db.get_event(&id)?.ok_or_else(|| {
            DbError::NotFound(format!("Event '{}' not found for review", id))
        })?;

        let review_result = db.review_event_with_anchor(
            &id,
            &status,
            notes.as_deref(),
            mute_rule_id.as_deref(),
            add_anchor,
        )?;

        let mut anchor_added = review_result.vector_anchor_added;
        if add_anchor {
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

        let updated_event = db.get_event(&id)?;
        Ok::<_, DbError>((review_result, anchor_added, updated_event))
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
        "event": updated_event,
    })))
}

// -----------------------------------------------------------------------------
// Profile CRUD Handlers
// -----------------------------------------------------------------------------

async fn list_profiles_handler(State(state): State<AppState>) -> ApiResult<Json<Vec<RiskProfile>>> {
    let db = state.db.clone();
    let profiles = run_db(move || db.list_profiles()).await?;
    Ok(Json(profiles))
}

async fn get_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<RiskProfile>> {
    let db = state.db.clone();
    let lookup_id = id.clone();
    run_db(move || db.get_profile(&lookup_id))
        .await?
        .map(Json)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, format!("Profile '{}' not found", id)))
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
    pub dlp_mode: Option<DlpMode>,
}

impl ProfilePayload {
    fn apply_to(self, profile: &mut RiskProfile) {
        if let Some(name) = self.name {
            profile.name = name;
        }
        if let Some(desc) = self.description {
            profile.description = desc;
        }
        if let Some(act) = self.is_active {
            profile.is_active = act;
        }
        if let Some(soft) = self.soft_char_limit {
            profile.soft_char_limit = soft;
        }
        if let Some(hard) = self.hard_char_limit {
            profile.hard_char_limit = hard;
        }
        if let Some(bt) = self.block_threshold {
            profile.block_threshold = bt;
        }
        if let Some(vbt) = self.vector_block_threshold {
            profile.vector_block_threshold = vbt;
        }
        if let Some(vft) = self.vector_flag_threshold {
            profile.vector_flag_threshold = vft;
        }
        if let Some(bst) = self.benign_suppression_threshold {
            profile.benign_suppression_threshold = bst;
        }
        if let Some(weights) = self.category_weights {
            profile.category_weights.extend(weights);
        }
        if let Some(muted) = self.muted_rule_ids {
            profile.muted_rule_ids = muted;
        }
        if let Some(dlp_mode) = self.dlp_mode {
            profile.dlp_mode = dlp_mode;
        }
    }
}

async fn create_profile_handler(
    State(state): State<AppState>,
    Json(payload): Json<ProfilePayload>,
) -> ApiResult<Json<RiskProfile>> {
    let mut profile = RiskProfile::default_preset();
    profile.id = payload
        .id
        .clone()
        .unwrap_or_else(|| format!("custom-{}", &uuid::Uuid::new_v4().to_string()[..8]));
    profile.name = profile.id.clone();
    profile.is_active = false;
    profile.is_builtin = payload.is_builtin.unwrap_or(false);
    payload.apply_to(&mut profile);

    let db = state.db.clone();
    let created = run_db(move || db.create_profile(&profile)).await?;
    Ok(Json(created))
}

async fn update_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<ProfilePayload>,
) -> ApiResult<Json<RiskProfile>> {
    let db = state.db.clone();
    let updated = run_db(move || {
        let mut profile = db
            .get_profile(&id)?
            .ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", id)))?;
        payload.apply_to(&mut profile);
        db.update_profile(&id, &profile)
    })
    .await?;
    Ok(Json(updated))
}

async fn activate_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<RiskProfile>> {
    let db = state.db.clone();
    let activated = run_db(move || db.activate_profile(&id)).await?;
    Ok(Json(activated))
}

async fn delete_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let db = state.db.clone();
    let delete_id = id.clone();
    if run_db(move || db.delete_profile(&delete_id)).await? {
        Ok(Json(json!({"success": true, "id": id})))
    } else {
        Err(api_err(
            StatusCode::NOT_FOUND,
            format!("Profile '{}' not found", id),
        ))
    }
}

// -----------------------------------------------------------------------------
// Rule Stats & Corpus Management Handlers
// -----------------------------------------------------------------------------

async fn rule_stats_handler(State(state): State<AppState>) -> ApiResult<Json<Vec<RuleStat>>> {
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
) -> ApiResult<Json<serde_json::Value>> {
    if payload.text.trim().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Corpus text cannot be empty",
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
            .map_err(|e| e.to_string())?;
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

async fn delete_corpus_handler(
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
// Static Asset Serving & SPA Fallback (F25)
// -----------------------------------------------------------------------------

fn static_response(
    status: StatusCode,
    content_type: &'static str,
    cache_control: &'static str,
    body: Vec<u8>,
) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, cache_control),
        ],
        body,
    )
        .into_response()
}

async fn spa_fallback_handler(
    State(state): State<AppState>,
    uri: axum::http::Uri,
) -> Response {
    let path = uri.path();

    // 1. Never swallow /api/ or /v1/ routes - return 404 JSON
    if path.starts_with("/api") || path.starts_with("/v1") {
        return static_response(
            StatusCode::NOT_FOUND,
            "application/json",
            "no-store",
            r#"{"error":"Not Found"}"#.as_bytes().to_vec(),
        );
    }

    // 2. Missing static assets with extensions or under /assets/ return 404
    if path.starts_with("/assets/") || (path.contains('.') && !path.ends_with(".html")) {
        let rel = path.trim_start_matches('/');
        let has_traversal = std::path::Path::new(rel).components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        });
        if !has_traversal {
            let root_dir = std::path::PathBuf::from(&state.config.frontend_dist_dir);
            let dist_path = root_dir.join(rel);

            if let (Ok(canon_root), Ok(canon_target)) = (
                tokio::fs::canonicalize(&root_dir).await,
                tokio::fs::canonicalize(&dist_path).await,
            ) && canon_target.starts_with(&canon_root)
                && tokio::fs::metadata(&canon_target)
                    .await
                    .is_ok_and(|m| m.is_file())
                && let Ok(content) = tokio::fs::read(&canon_target).await
            {
                let mime = match path.rsplit_once('.').map(|(_, ext)| ext) {
                    Some("js") => "application/javascript",
                    Some("css") => "text/css",
                    Some("svg") => "image/svg+xml",
                    Some("json") => "application/json",
                    _ => "application/octet-stream",
                };
                let cache_control = if path.starts_with("/assets/") {
                    "public, max-age=31536000, immutable"
                } else {
                    "public, max-age=3600"
                };

                return static_response(StatusCode::OK, mime, cache_control, content);
            }
        }

        return static_response(
            StatusCode::NOT_FOUND,
            "text/plain",
            "no-store",
            b"Asset Not Found".to_vec(),
        );
    }

    // 3. For navigation routes (/, /dashboard, /playground, /review, etc.):
    let index_file = std::path::PathBuf::from(&state.config.frontend_dist_dir).join("index.html");
    if tokio::fs::metadata(&index_file)
        .await
        .is_ok_and(|m| m.is_file())
        && let Ok(content) = tokio::fs::read(&index_file).await
    {
        return static_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            "no-cache, no-store, must-revalidate",
            content,
        );
    }

    // Built-in fallback SPA HTML for test runner and when frontend is not yet built
    let default_html = br#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Prompt Firewall Dashboard</title>
</head>
<body>
    <div id="root">
        <h1>Prompt Firewall Dashboard</h1>
    </div>
</body>
</html>"#;

    static_response(
        StatusCode::OK,
        "text/html; charset=utf-8",
        "no-cache, no-store, must-revalidate",
        default_html.to_vec(),
    )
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

async fn list_sessions_handler(State(state): State<AppState>) -> impl IntoResponse {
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

async fn reset_session_handler(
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

async fn clear_sessions_handler(State(state): State<AppState>) -> impl IntoResponse {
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

// -----------------------------------------------------------------------------
// HTTP Edge Security Headers, CORS & Router Assembly
// -----------------------------------------------------------------------------

async fn security_headers_middleware(req: axum::extract::Request, next: Next) -> Response {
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
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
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
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics_prometheus_handler))
        .route("/api/auth/session", get(session_status_handler))
        .route("/api/auth/logout", post(logout_handler));

    let login_route = Router::new()
        .route("/api/auth/login", post(login_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            login_rate_limit_middleware,
        ));

    let data_plane_routes = Router::new()
        .route("/v1/inspect", post(inspect_handler))
        .route("/v1/inspect/output", post(inspect_output_handler))
        .route("/v1/chat/completions", post(chat_completions_proxy_handler))
        .route("/v1/models", get(models_proxy_handler))
        .route("/models", get(models_proxy_handler))
        .route("/v1/health", get(health_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            data_plane_auth_middleware,
        ));

    let admin_routes = Router::new()
        .route("/v1/corpus", post(add_corpus_handler))
        .route("/api/events/stream", get(sse_handler))
        .route("/api/metrics", get(metrics_handler))
        .route("/api/events", get(list_events_handler))
        .route("/api/events/{id}", get(get_event_handler))
        .route("/api/events/{id}/review", post(review_event_handler))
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
        .route(
            "/api/profiles/{id}/activate",
            post(activate_profile_handler),
        )
        .route("/api/rule-stats", get(rule_stats_handler))
        .route(
            "/api/sessions",
            get(list_sessions_handler).delete(clear_sessions_handler),
        )
        .route("/api/sessions/{actor_key}", delete(reset_session_handler))
        .route(
            "/api/settings",
            get(get_settings_handler).put(update_settings_handler),
        )
        .route("/api/settings/reset", post(reset_settings_handler))
        .route("/api/settings/test-upstream", post(test_upstream_handler))
        .route(
            "/api/corpus",
            get(list_corpus_handler).post(add_corpus_handler),
        )
        .route("/api/corpus/{id}", delete(delete_corpus_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin_auth_middleware,
        ));

    let body_limit_bytes = state.config.max_request_body_bytes.max(1);
    let mut app = Router::new()
        .merge(public_routes)
        .merge(login_route)
        .merge(data_plane_routes)
        .merge(admin_routes)
        .fallback(spa_fallback_handler)
        .layer(DefaultBodyLimit::max(body_limit_bytes))
        .layer(RequestBodyLimitLayer::new(body_limit_bytes))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            concurrency_limit_middleware,
        ));

    if let Some(cors) = build_cors_layer(&state.config.cors_allowed_origins) {
        app = app.layer(cors);
    }

    let x_request_id = HeaderName::from_static("x-request-id");
    app.layer(axum::middleware::from_fn(security_headers_middleware))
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

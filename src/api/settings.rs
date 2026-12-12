use super::{ApiResult, AppState, api_err, run_db};
use crate::config::{
    ReadOnlySystemInfo, RuntimeSettingsPatch, RuntimeSettingsView, SettingsError, mask_api_key,
};
use axum::{Json, extract::State, http::StatusCode};

fn build_settings_view(state: &AppState, has_overrides: bool) -> RuntimeSettingsView {
    let cfg = state.current_config();
    let (classifier_enabled, classifier_warmed) = state.pipeline.classifier_status();
    let masked_key = cfg.upstream_llm_api_key.as_deref().map(mask_api_key);
    let masked_judge_key = cfg.topic_judge_api_key.as_deref().map(mask_api_key);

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
        topic_judge_url: cfg.topic_judge_url,
        has_topic_judge_api_key: masked_judge_key.is_some(),
        topic_judge_api_key_masked: masked_judge_key,
        topic_judge_model: cfg.topic_judge_model,
        topic_judge_timeout_ms: cfg.topic_judge_timeout_ms,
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
            secret_encryption_configured: state.runtime_config.secret_encryption_configured(),
            event_retention_days: cfg.event_retention_days,
            prompt_storage_mode: cfg.prompt_storage_mode.as_str().to_string(),
        },
    }
}

pub(super) async fn get_settings_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<RuntimeSettingsView>> {
    let db = state.db.clone();
    let overrides = run_db(move || db.get_settings_map()).await?;
    Ok(Json(build_settings_view(&state, !overrides.is_empty())))
}

pub(super) async fn update_settings_handler(
    State(state): State<AppState>,
    Json(patch): Json<RuntimeSettingsPatch>,
) -> ApiResult<Json<RuntimeSettingsView>> {
    let prev_window = state.current_config().session_window_secs;
    let (effective, has_overrides) = state
        .runtime_config
        .apply_patch(&state.db, patch)
        .await
        .map_err(|err| match err {
            SettingsError::Validation(msg) => api_err(StatusCode::BAD_REQUEST, msg),
            SettingsError::Internal(msg) => api_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
        })?;

    state
        .pipeline
        .sync_after_config_change(prev_window, &effective);

    Ok(Json(build_settings_view(&state, has_overrides)))
}

pub(super) async fn reset_settings_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<RuntimeSettingsView>> {
    let prev_window = state.current_config().session_window_secs;
    let effective = state
        .runtime_config
        .reset(&state.db)
        .await
        .map_err(|err| match err {
            SettingsError::Validation(msg) => api_err(StatusCode::BAD_REQUEST, msg),
            SettingsError::Internal(msg) => api_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
        })?;

    state
        .pipeline
        .sync_after_config_change(prev_window, &effective);

    Ok(Json(build_settings_view(&state, false)))
}

pub(super) async fn test_judge_handler(
    State(state): State<AppState>,
) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    Json(state.pipeline.topic_judge().probe_connectivity(&cfg).await)
}

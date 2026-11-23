use super::{ApiResult, AppState, api_err, run_db};
use crate::config::{
    ReadOnlySystemInfo, RuntimeSettingsPatch, RuntimeSettingsView, mask_api_key,
};
use axum::{Json, extract::State, http::StatusCode};
use std::sync::Arc;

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
            secret_encryption_configured: state.secret_box.is_some(),
            event_retention_days: cfg.event_retention_days,
            prompt_storage_mode: cfg.prompt_storage_mode.as_str().to_string(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_endpoint_and_key_updates(
    state: &AppState,
    url_setting_key: &'static str,
    key_setting_key: &'static str,
    prev_url: Option<&str>,
    new_url: Option<&str>,
    new_api_key: Option<&str>,
    clear_api_key: Option<bool>,
    updates: &mut Vec<(&'static str, String)>,
) -> ApiResult<()> {
    let mut origin_changed = false;

    if let Some(raw_url) = new_url {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            crate::ssrf::validate_upstream_url(trimmed, &state.config.upstream_allowed_hosts)
                .await
                .map_err(|msg| api_err(StatusCode::BAD_REQUEST, msg))?;

            if let Some(prev) = prev_url
                && url_origin_key(prev) != url_origin_key(trimmed)
            {
                origin_changed = true;
            }
        }
        updates.push((url_setting_key, trimmed.to_string()));
    }

    let new_key_trimmed = new_api_key
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if clear_api_key == Some(true) || (origin_changed && new_key_trimmed.is_none()) {
        updates.push((key_setting_key, String::new()));
    } else if let Some(trimmed) = new_key_trimmed {
        if let Some(ref sb) = state.secret_box {
            let encrypted = sb
                .encrypt(trimmed)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            updates.push((key_setting_key, encrypted));
        } else if state.config.allow_plaintext_db_secrets {
            tracing::warn!(
                "Persisting {} in SQLite without SETTINGS_ENCRYPTION_KEY (ALLOW_PLAINTEXT_DB_SECRETS=true)",
                key_setting_key
            );
            updates.push((key_setting_key, trimmed.to_string()));
        } else {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!(
                    "SETTINGS_ENCRYPTION_KEY must be configured to persist {} in SQLite (or set ALLOW_PLAINTEXT_DB_SECRETS=true)",
                    key_setting_key
                ),
            ));
        }
    }

    Ok(())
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
    apply_endpoint_and_key_updates(
        &state,
        "upstream_llm_url",
        "upstream_llm_api_key",
        prev_cfg.upstream_llm_url.as_deref(),
        patch.upstream_llm_url.as_deref(),
        patch.upstream_llm_api_key.as_deref(),
        patch.clear_upstream_api_key,
        &mut updates,
    )
    .await?;

    if let Some(ms) = patch.upstream_timeout_ms {
        if !(500..=300_000).contains(&ms) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "upstream_timeout_ms must be between 500 and 300000 ms",
            ));
        }
        updates.push(("upstream_timeout_ms", ms.to_string()));
    }

    apply_endpoint_and_key_updates(
        &state,
        "topic_judge_url",
        "topic_judge_api_key",
        prev_cfg.topic_judge_url.as_deref(),
        patch.topic_judge_url.as_deref(),
        patch.topic_judge_api_key.as_deref(),
        patch.clear_topic_judge_api_key,
        &mut updates,
    )
    .await?;

    if let Some(ref model) = patch.topic_judge_model {
        let trimmed = model.trim();
        if trimmed.is_empty() {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "topic_judge_model cannot be empty",
            ));
        }
        updates.push(("topic_judge_model", trimmed.to_string()));
    }

    if let Some(ms) = patch.topic_judge_timeout_ms {
        if !(100..=30_000).contains(&ms) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "topic_judge_timeout_ms must be between 100 and 30000 ms",
            ));
        }
        updates.push(("topic_judge_timeout_ms", ms.to_string()));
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

pub(super) async fn reset_settings_handler(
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

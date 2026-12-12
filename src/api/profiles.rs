use super::{ApiResult, AppState, api_err, run_db};
use crate::db::DbError;
use crate::models::{DlpMode, RiskProfile, ThreatCategory, TopicPolicy};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

pub(super) async fn list_profiles_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<RiskProfile>>> {
    let db = state.db.clone();
    let profiles = run_db(move || db.list_profiles()).await?;
    Ok(Json(profiles))
}

pub(super) async fn get_profile_handler(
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
    pub topic_policy: Option<TopicPolicy>,
}

fn validate_unit_threshold(name: &str, v: f32) -> Result<f32, DbError> {
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return Err(DbError::Validation(format!(
            "{} must be a finite number between 0.0 and 1.0",
            name
        )));
    }
    Ok(v)
}

impl ProfilePayload {
    fn apply_to(self, profile: &mut RiskProfile) -> Result<(), DbError> {
        if let Some(name) = self.name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(DbError::Validation(
                    "Profile name cannot be empty".to_string(),
                ));
            }
            profile.name = trimmed.to_string();
        }
        if let Some(desc) = self.description {
            profile.description = desc;
        }
        if let Some(act) = self.is_active {
            profile.is_active = act;
        }
        if let Some(soft) = self.soft_char_limit {
            if soft == 0 {
                return Err(DbError::Validation(
                    "soft_char_limit must be greater than 0".to_string(),
                ));
            }
            profile.soft_char_limit = soft;
        }
        if let Some(hard) = self.hard_char_limit {
            if hard == 0 {
                return Err(DbError::Validation(
                    "hard_char_limit must be greater than 0".to_string(),
                ));
            }
            profile.hard_char_limit = hard;
        }
        if profile.soft_char_limit > profile.hard_char_limit {
            return Err(DbError::Validation(
                "soft_char_limit must not exceed hard_char_limit".to_string(),
            ));
        }
        if let Some(bt) = self.block_threshold {
            profile.block_threshold = validate_unit_threshold("block_threshold", bt)?;
        }
        if let Some(vbt) = self.vector_block_threshold {
            profile.vector_block_threshold = validate_unit_threshold("vector_block_threshold", vbt)?;
        }
        if let Some(vft) = self.vector_flag_threshold {
            profile.vector_flag_threshold = validate_unit_threshold("vector_flag_threshold", vft)?;
        }
        if let Some(bst) = self.benign_suppression_threshold {
            profile.benign_suppression_threshold =
                validate_unit_threshold("benign_suppression_threshold", bst)?;
        }
        if let Some(weights) = self.category_weights {
            for (cat, w) in &weights {
                if !w.is_finite() || *w < 0.0 {
                    return Err(DbError::Validation(format!(
                        "category_weights[{:?}] must be a finite non-negative number",
                        cat
                    )));
                }
            }
            profile.category_weights.extend(weights);
        }
        if let Some(muted) = self.muted_rule_ids {
            profile.muted_rule_ids = muted;
        }
        if let Some(dlp_mode) = self.dlp_mode {
            profile.dlp_mode = dlp_mode;
        }
        if let Some(mut tp) = self.topic_policy {
            for ov in tp.per_topic_overrides.values_mut() {
                if let Some(th) = ov.threshold {
                    if !th.is_finite() {
                        return Err(DbError::Validation(
                            "topic override threshold must be finite".to_string(),
                        ));
                    }
                    ov.threshold = Some(th.clamp(0.10, 0.99));
                }
            }
            profile.topic_policy = tp;
        }
        Ok(())
    }
}

pub(super) async fn create_profile_handler(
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
    profile.is_builtin = false;
    payload.apply_to(&mut profile).map_err(super::db_err)?;

    let db = state.db.clone();
    let created = run_db(move || db.create_profile(&profile)).await?;
    Ok(Json(created))
}

pub(super) async fn update_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<ProfilePayload>,
) -> ApiResult<Json<RiskProfile>> {
    let db = state.db.clone();
    let updated = run_db(move || {
        let mut profile = db
            .get_profile(&id)?
            .ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", id)))?;
        payload.apply_to(&mut profile)?;
        db.update_profile(&id, &profile)
    })
    .await?;
    Ok(Json(updated))
}

pub(super) async fn activate_profile_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<RiskProfile>> {
    let db = state.db.clone();
    let activated = run_db(move || db.activate_profile(&id)).await?;
    Ok(Json(activated))
}

pub(super) async fn delete_profile_handler(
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

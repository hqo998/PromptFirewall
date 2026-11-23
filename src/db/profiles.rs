use super::{Database, DbError, PROFILE_COLS, Result};
use crate::models::{DlpMode, RiskProfile, ThreatCategory};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::HashMap;
use uuid::Uuid;

impl Database {
    pub(super) fn row_to_risk_profile(row: &rusqlite::Row<'_>) -> rusqlite::Result<RiskProfile> {
        let weights_str: String = row.get(11)?;
        let muted_str: String = row.get(12)?;
        let dlp_mode_str: String = row.get(13)?;
        let topic_policy_str: String = row
            .get::<_, Option<String>>(16)?
            .unwrap_or_else(|| "{\"enabled\":false}".to_string());
        let mut category_weights: HashMap<ThreatCategory, f32> =
            serde_json::from_str(&weights_str).unwrap_or_default();
        category_weights
            .entry(ThreatCategory::RestrictedTopic)
            .or_insert(1.0);
        category_weights
            .entry(ThreatCategory::OffTopic)
            .or_insert(1.0);

        Ok(RiskProfile {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            is_active: row.get::<_, i64>(3)? != 0,
            is_builtin: row.get::<_, i64>(4)? != 0,
            soft_char_limit: row.get::<_, i64>(5)? as usize,
            hard_char_limit: row.get::<_, i64>(6)? as usize,
            block_threshold: row.get::<_, f64>(7)? as f32,
            vector_block_threshold: row.get::<_, f64>(8)? as f32,
            vector_flag_threshold: row.get::<_, f64>(9)? as f32,
            benign_suppression_threshold: row.get::<_, f64>(10)? as f32,
            dlp_mode: DlpMode::from_mode_str(&dlp_mode_str).unwrap_or_default(),
            category_weights,
            muted_rule_ids: serde_json::from_str(&muted_str).unwrap_or_default(),
            topic_policy: serde_json::from_str(&topic_policy_str).unwrap_or_default(),
            created_at: row.get(14)?,
            updated_at: row.get(15)?,
        })
    }

    pub(super) fn insert_profile_tx(conn: &Connection, profile: &RiskProfile) -> Result<()> {
        let weights_json = serde_json::to_string(&profile.category_weights)?;
        let muted_json = serde_json::to_string(&profile.muted_rule_ids)?;
        let topic_policy_json = serde_json::to_string(&profile.topic_policy)?;

        conn.execute(
            "INSERT INTO profiles (
                id, name, description, is_active, is_builtin,
                soft_char_limit, hard_char_limit, block_threshold,
                vector_block_threshold, vector_flag_threshold, benign_suppression_threshold,
                category_weights, muted_rule_ids, dlp_mode, created_at, updated_at, topic_policy
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                profile.id,
                profile.name,
                profile.description,
                i64::from(profile.is_active),
                i64::from(profile.is_builtin),
                profile.soft_char_limit as i64,
                profile.hard_char_limit as i64,
                profile.block_threshold as f64,
                profile.vector_block_threshold as f64,
                profile.vector_flag_threshold as f64,
                profile.benign_suppression_threshold as f64,
                weights_json,
                muted_json,
                profile.dlp_mode.as_str(),
                profile.created_at,
                profile.updated_at,
                topic_policy_json,
            ],
        )?;

        Ok(())
    }

    pub fn get_profile(&self, id_or_name: &str) -> Result<Option<RiskProfile>> {
        let conn = self.lock_reader()?;
        let sql = format!(
            "SELECT {} FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
            PROFILE_COLS
        );
        let mut stmt = conn.prepare(&sql)?;
        Ok(stmt
            .query_row(params![id_or_name], Self::row_to_risk_profile)
            .optional()?)
    }

    pub fn get_active_profile(&self) -> Result<RiskProfile> {
        let conn = self.lock_reader()?;
        let sql = format!(
            "SELECT {} FROM profiles WHERE is_active = 1 LIMIT 1",
            PROFILE_COLS
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_row([], Self::row_to_risk_profile)
            .optional()?
            .ok_or_else(|| DbError::NotFound("No active profile configured".to_string()))
    }

    pub fn list_profiles(&self) -> Result<Vec<RiskProfile>> {
        let conn = self.lock_reader()?;
        let sql = format!(
            "SELECT {} FROM profiles ORDER BY is_active DESC, is_builtin DESC, name ASC",
            PROFILE_COLS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], Self::row_to_risk_profile)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn create_profile(&self, profile: &RiskProfile) -> Result<RiskProfile> {
        let now = Utc::now().to_rfc3339();
        let mut new_profile = profile.clone();
        if new_profile.id.is_empty() {
            new_profile.id = format!("profile-{}", Uuid::new_v4());
        }
        if new_profile.created_at.is_empty() {
            new_profile.created_at = now.clone();
        }
        new_profile.updated_at = now;

        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
                params![new_profile.name],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            return Err(DbError::Validation(format!(
                "Profile with name '{}' already exists",
                new_profile.name
            )));
        }

        if new_profile.is_active {
            tx.execute("UPDATE profiles SET is_active = 0", [])?;
        }
        Self::insert_profile_tx(&tx, &new_profile)?;
        tx.commit()?;
        Ok(new_profile)
    }

    pub fn update_profile(&self, id: &str, profile: &RiskProfile) -> Result<RiskProfile> {
        let now = Utc::now().to_rfc3339();
        let weights_json = serde_json::to_string(&profile.category_weights)?;
        let muted_json = serde_json::to_string(&profile.muted_rule_ids)?;
        let topic_policy_json = serde_json::to_string(&profile.topic_policy)?;

        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing_id: Option<String> = tx
            .query_row(
                "SELECT id FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let target_id =
            existing_id.ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", id)))?;

        if profile.is_active {
            tx.execute("UPDATE profiles SET is_active = 0", [])?;
        }
        tx.execute(
            "UPDATE profiles SET
                name = ?1,
                description = ?2,
                is_active = ?3,
                soft_char_limit = ?4,
                hard_char_limit = ?5,
                block_threshold = ?6,
                vector_block_threshold = ?7,
                vector_flag_threshold = ?8,
                benign_suppression_threshold = ?9,
                category_weights = ?10,
                muted_rule_ids = ?11,
                dlp_mode = ?12,
                updated_at = ?13,
                topic_policy = ?14
             WHERE id = ?15",
            params![
                profile.name,
                profile.description,
                i64::from(profile.is_active),
                profile.soft_char_limit as i64,
                profile.hard_char_limit as i64,
                profile.block_threshold as f64,
                profile.vector_block_threshold as f64,
                profile.vector_flag_threshold as f64,
                profile.benign_suppression_threshold as f64,
                weights_json,
                muted_json,
                profile.dlp_mode.as_str(),
                now,
                topic_policy_json,
                target_id,
            ],
        )?;

        let fetch_sql = format!("SELECT {} FROM profiles WHERE id = ?1 LIMIT 1", PROFILE_COLS);
        let updated = tx.query_row(&fetch_sql, params![target_id], Self::row_to_risk_profile)?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn activate_profile(&self, id_or_name: &str) -> Result<RiskProfile> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let lookup_sql = format!(
            "SELECT {} FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
            PROFILE_COLS
        );
        let mut profile = tx
            .query_row(&lookup_sql, params![id_or_name], Self::row_to_risk_profile)
            .optional()?
            .ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", id_or_name)))?;

        tx.execute("UPDATE profiles SET is_active = 0", [])?;
        tx.execute(
            "UPDATE profiles SET is_active = 1 WHERE id = ?1",
            params![profile.id],
        )?;
        tx.commit()?;
        profile.is_active = true;
        Ok(profile)
    }

    pub fn delete_profile(&self, id_or_name: &str) -> Result<bool> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT id, name, is_builtin FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
                params![id_or_name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (id, name, is_builtin) =
            row.ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", id_or_name)))?;

        if is_builtin != 0 {
            return Err(DbError::Validation(format!(
                "Builtin profile '{}' cannot be deleted",
                name
            )));
        }

        let affected = tx.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(affected > 0)
    }
}

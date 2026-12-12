use super::{Database, DbError, PROFILE_COLS, ProfileCacheSnapshot, Result};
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

    fn load_or_get_profile_cache(&self) -> Result<ProfileCacheSnapshot> {
        {
            let guard = self
                .profile_cache
                .read()
                .map_err(|e| DbError::LockError(format!("Profile cache read lock poisoned: {}", e)))?;
            if let Some(ref snap) = *guard {
                return Ok(snap.clone());
            }
        }

        let profiles = self.list_profiles()?;
        let mut by_id = HashMap::with_capacity(profiles.len());
        let mut by_name = HashMap::with_capacity(profiles.len());
        let mut active_idx = None;
        for (idx, p) in profiles.iter().enumerate() {
            by_id.insert(p.id.clone(), idx);
            by_name.insert(p.name.clone(), idx);
            if p.is_active && active_idx.is_none() {
                active_idx = Some(idx);
            }
        }
        let snap = ProfileCacheSnapshot {
            profiles,
            by_id,
            by_name,
            active_idx,
        };
        if let Ok(mut guard) = self.profile_cache.write() {
            *guard = Some(snap.clone());
        }
        Ok(snap)
    }

    pub fn get_profile(&self, id_or_name: &str) -> Result<Option<RiskProfile>> {
        let snap = self.load_or_get_profile_cache()?;
        let idx = snap
            .by_id
            .get(id_or_name)
            .or_else(|| snap.by_name.get(id_or_name))
            .copied();
        Ok(idx.map(|i| snap.profiles[i].clone()))
    }

    pub fn get_active_profile(&self) -> Result<RiskProfile> {
        let snap = self.load_or_get_profile_cache()?;
        snap.active_idx
            .map(|i| snap.profiles[i].clone())
            .ok_or_else(|| DbError::NotFound("No active profile configured".to_string()))
    }

    /// Resolves a requested profile by ID or name, falling back to the active profile
    /// when `requested` is `None`, empty, or not found.
    pub fn resolve_profile(&self, requested: Option<&str>) -> Result<RiskProfile> {
        let snap = self.load_or_get_profile_cache()?;
        if let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty())
            && let Some(idx) = snap.by_id.get(raw).or_else(|| snap.by_name.get(raw))
        {
            return Ok(snap.profiles[*idx].clone());
        }
        snap.active_idx
            .map(|i| snap.profiles[i].clone())
            .ok_or_else(|| DbError::NotFound("No active profile configured".to_string()))
    }

    /// Resolves a requested profile or falls back to `RiskProfile::default_preset()`.
    pub fn resolve_profile_or_default(&self, requested: Option<&str>) -> RiskProfile {
        self.resolve_profile(requested)
            .unwrap_or_else(|_| RiskProfile::default_preset())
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
        new_profile.name = new_profile.name.trim().to_string();
        if new_profile.name.is_empty() {
            return Err(DbError::Validation(
                "Profile name cannot be empty".to_string(),
            ));
        }
        if !new_profile.is_builtin && new_profile.name.eq_ignore_ascii_case("guards_off") {
            return Err(DbError::Validation(
                "Custom profile cannot be named 'guards_off'".to_string(),
            ));
        }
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
                "SELECT 1 FROM profiles WHERE id = ?1 OR name = ?1 OR id = ?2 OR name = ?2 LIMIT 1",
                params![new_profile.id, new_profile.name],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            return Err(DbError::Validation(format!(
                "Profile with id '{}' or name '{}' already exists",
                new_profile.id, new_profile.name
            )));
        }

        if new_profile.is_active {
            tx.execute("UPDATE profiles SET is_active = 0", [])?;
        }
        Self::insert_profile_tx(&tx, &new_profile)?;
        tx.commit()?;
        self.invalidate_profile_cache();
        Ok(new_profile)
    }

    pub fn update_profile(&self, id: &str, profile: &RiskProfile) -> Result<RiskProfile> {
        let trimmed_name = profile.name.trim().to_string();
        if trimmed_name.is_empty() {
            return Err(DbError::Validation(
                "Profile name cannot be empty".to_string(),
            ));
        }

        let now = Utc::now().to_rfc3339();
        let weights_json = serde_json::to_string(&profile.category_weights)?;
        let muted_json = serde_json::to_string(&profile.muted_rule_ids)?;
        let topic_policy_json = serde_json::to_string(&profile.topic_policy)?;

        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing: Option<(String, String, i64, i64)> = tx
            .query_row(
                "SELECT id, name, is_builtin, is_active FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let (target_id, existing_name, existing_is_builtin, existing_is_active) =
            existing.ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", id)))?;

        if existing_is_builtin != 0 && trimmed_name != existing_name {
            return Err(DbError::Validation(
                "Builtin profile name cannot be changed".to_string(),
            ));
        }
        if existing_is_builtin == 0 && trimmed_name.eq_ignore_ascii_case("guards_off") {
            return Err(DbError::Validation(
                "Custom profile cannot be named 'guards_off'".to_string(),
            ));
        }
        if existing_is_active != 0 && !profile.is_active {
            return Err(DbError::Validation(
                "Cannot deactivate the sole active profile; activate another profile instead"
                    .to_string(),
            ));
        }
        let dup_name: bool = tx
            .query_row(
                "SELECT 1 FROM profiles WHERE (name = ?1 OR id = ?1) AND id != ?2 LIMIT 1",
                params![trimmed_name, target_id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if dup_name {
            return Err(DbError::Validation(format!(
                "Profile with name '{}' already exists",
                trimmed_name
            )));
        }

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
                trimmed_name,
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
        self.invalidate_profile_cache();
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
        self.invalidate_profile_cache();
        profile.is_active = true;
        Ok(profile)
    }

    pub fn delete_profile(&self, id_or_name: &str) -> Result<bool> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, i64, i64)> = tx
            .query_row(
                "SELECT id, name, is_builtin, is_active FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
                params![id_or_name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let (id, name, is_builtin, is_active) =
            row.ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", id_or_name)))?;

        if is_builtin != 0 {
            return Err(DbError::Validation(format!(
                "Builtin profile '{}' cannot be deleted",
                name
            )));
        }
        if is_active != 0 {
            return Err(DbError::Validation(format!(
                "Active profile '{}' cannot be deleted; activate another profile first",
                name
            )));
        }

        let affected = tx.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
        tx.commit()?;
        self.invalidate_profile_cache();
        Ok(affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SecurityEvent, Verdict};

    #[test]
    fn test_profile_cache_invalidates_on_direct_db_mutations_and_enforces_integrity() {
        let db = Database::new(":memory:").unwrap();

        // Warm cache
        let initial = db.resolve_profile(None).unwrap();
        assert_eq!(initial.name, "default");

        // Direct activate_profile invalidates cache immediately
        db.activate_profile("strict_enterprise").unwrap();
        assert_eq!(db.resolve_profile(None).unwrap().name, "strict_enterprise");
        db.activate_profile("default").unwrap();

        // Direct review_event_with_anchor muting a rule invalidates cache immediately
        let ev = SecurityEvent {
            id: "evt-cache-test".to_string(),
            raw_prompt: "test".to_string(),
            normalized_prompt: "test".to_string(),
            verdict: Verdict::Blocked,
            confidence: 0.9,
            risk_score: 0.9,
            primary_category: ThreatCategory::InstructionOverride,
            prompt_category: "user".to_string(),
            matched_signals: Vec::new(),
            vector_matches: Vec::new(),
            normalization_flags: Vec::new(),
            flagged_for_review: true,
            review_status: "pending".to_string(),
            review_notes: None,
            profile_name: "default".to_string(),
            latency_ms: 1.0,
            created_at: Utc::now().to_rfc3339(),
            topic_matches: Vec::new(),
            refusal_message: None,
        };
        db.insert_event(&ev).unwrap();
        db.review_event_with_anchor("evt-cache-test", "false_positive", None, Some("RULE-X"), false)
            .unwrap();
        assert!(
            db.resolve_profile(None)
                .unwrap()
                .muted_rule_ids
                .contains(&"RULE-X".to_string())
        );

        // Integrity: custom profile cannot be named 'guards_off'
        let mut bad = RiskProfile::default_preset();
        bad.id = "custom-guards".to_string();
        bad.name = "guards_off".to_string();
        bad.is_builtin = false;
        assert!(matches!(db.create_profile(&bad), Err(DbError::Validation(_))));

        // Integrity: duplicate id returns DbError::Validation (not SQLite UNIQUE)
        bad.name = "unique_name_1".to_string();
        db.create_profile(&bad).unwrap();
        let mut dup_id = bad.clone();
        dup_id.name = "unique_name_2".to_string();
        assert!(matches!(db.create_profile(&dup_id), Err(DbError::Validation(_))));

        // Integrity: active custom profile cannot be deleted or deactivated directly
        db.activate_profile(&bad.id).unwrap();
        assert!(matches!(db.delete_profile(&bad.id), Err(DbError::Validation(_))));
        let mut deactivated = db.get_profile(&bad.id).unwrap().unwrap();
        deactivated.is_active = false;
        assert!(matches!(
            db.update_profile(&bad.id, &deactivated),
            Err(DbError::Validation(_))
        ));

        // Integrity: builtin profile name cannot be mutated
        let mut builtin = db.get_profile("default").unwrap().unwrap();
        builtin.name = "renamed_default".to_string();
        assert!(matches!(
            db.update_profile("default", &builtin),
            Err(DbError::Validation(_))
        ));
    }
}

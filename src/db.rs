use crate::models::{
    CategoryMetric, EventFilter, MetricsSummary, ReviewResult, RiskProfile, RuleStat,
    SecurityEvent, ThreatCategory, TimelinePoint, VectorEntry, Verdict,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Debug)]
pub enum DbError {
    Sqlite(rusqlite::Error),
    Json(serde_json::Error),
    NotFound(String),
    Validation(String),
    LockError(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "SQLite error: {}", e),
            Self::Json(e) => write!(f, "JSON serialization error: {}", e),
            Self::NotFound(msg) => write!(f, "Not found: {}", msg),
            Self::Validation(msg) => write!(f, "Validation error: {}", msg),
            Self::LockError(msg) => write!(f, "Database lock error: {}", msg),
        }
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

impl From<serde_json::Error> for DbError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

pub type Result<T> = std::result::Result<T, DbError>;

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    path: String,
}

impl Database {
    /// Initialize a new Database instance at the given path (or ":memory:")
    /// Configures SQLite in WAL mode with normalized synchrony and foreign keys.
    pub fn new(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;

        // Apply WAL mode and durability pragmas
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_string(),
        };

        db.init_schema()?;
        db.seed_default_profiles()?;

        Ok(db)
    }

    /// Return the path to the database file
    pub fn path(&self) -> &str {
        &self.path
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|e| DbError::LockError(format!("Mutex poisoned: {}", e)))
    }

    /// Creates all required tables if they don't already exist.
    pub fn init_schema(&self) -> Result<()> {
        let conn = self.lock_conn()?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS profiles (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 0,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                soft_char_limit INTEGER NOT NULL,
                hard_char_limit INTEGER NOT NULL,
                block_threshold REAL NOT NULL,
                vector_block_threshold REAL NOT NULL,
                vector_flag_threshold REAL NOT NULL,
                benign_suppression_threshold REAL NOT NULL,
                category_weights TEXT NOT NULL,
                muted_rule_ids TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_events (
                id TEXT PRIMARY KEY,
                raw_prompt TEXT NOT NULL,
                normalized_prompt TEXT NOT NULL,
                verdict TEXT NOT NULL,
                confidence REAL NOT NULL,
                risk_score REAL NOT NULL,
                primary_category TEXT NOT NULL,
                matched_signals TEXT NOT NULL,
                vector_matches TEXT NOT NULL,
                normalization_flags TEXT NOT NULL,
                flagged_for_review INTEGER NOT NULL DEFAULT 0,
                review_status TEXT NOT NULL DEFAULT 'unreviewed',
                review_notes TEXT,
                profile_name TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vector_entries (
                id TEXT PRIMARY KEY,
                text TEXT NOT NULL,
                category TEXT NOT NULL,
                polarity TEXT NOT NULL,
                embedding TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rule_stats (
                rule_id TEXT PRIMARY KEY,
                rule_name TEXT NOT NULL,
                category TEXT NOT NULL,
                trigger_count INTEGER NOT NULL DEFAULT 0,
                false_positive_count INTEGER NOT NULL DEFAULT 0,
                is_muted INTEGER NOT NULL DEFAULT 0,
                last_triggered_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_events_created_at ON security_events (created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_events_verdict ON security_events (verdict);
            CREATE INDEX IF NOT EXISTS idx_events_primary_category ON security_events (primary_category);
            CREATE INDEX IF NOT EXISTS idx_events_review_status ON security_events (review_status);
            CREATE INDEX IF NOT EXISTS idx_vector_entries_polarity ON vector_entries (polarity);
            CREATE INDEX IF NOT EXISTS idx_vector_entries_category ON vector_entries (category);",
        )?;

        Ok(())
    }

    /// Seeds built-in default presets (`default`, `coding_assistant`, `strict_enterprise`) if absent.
    fn seed_default_profiles(&self) -> Result<()> {
        let presets = [
            RiskProfile::default_preset(),
            RiskProfile::coding_assistant_preset(),
            RiskProfile::strict_enterprise_preset(),
        ];

        for preset in &presets {
            let existing = self.get_profile(&preset.name)?;
            if existing.is_none() {
                self.insert_profile_internal(preset)?;
            }
        }

        // Ensure at least one profile is marked active
        let active = self.get_active_profile();
        if active.is_err() {
            self.activate_profile("default")?;
        }

        Ok(())
    }

    fn insert_profile_internal(&self, profile: &RiskProfile) -> Result<()> {
        let conn = self.lock_conn()?;
        let weights_json = serde_json::to_string(&profile.category_weights)?;
        let muted_json = serde_json::to_string(&profile.muted_rule_ids)?;

        conn.execute(
            "INSERT INTO profiles (
                id, name, description, is_active, is_builtin,
                soft_char_limit, hard_char_limit, block_threshold,
                vector_block_threshold, vector_flag_threshold, benign_suppression_threshold,
                category_weights, muted_rule_ids, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                profile.id,
                profile.name,
                profile.description,
                if profile.is_active { 1 } else { 0 },
                if profile.is_builtin { 1 } else { 0 },
                profile.soft_char_limit as i64,
                profile.hard_char_limit as i64,
                profile.block_threshold as f64,
                profile.vector_block_threshold as f64,
                profile.vector_flag_threshold as f64,
                profile.benign_suppression_threshold as f64,
                weights_json,
                muted_json,
                profile.created_at,
                profile.updated_at,
            ],
        )?;

        Ok(())
    }

    // =========================================================================
    // Profile Management CRUD
    // =========================================================================

    pub fn get_profile(&self, id_or_name: &str) -> Result<Option<RiskProfile>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, description, is_active, is_builtin,
                    soft_char_limit, hard_char_limit, block_threshold,
                    vector_block_threshold, vector_flag_threshold, benign_suppression_threshold,
                    category_weights, muted_rule_ids, created_at, updated_at
             FROM profiles
             WHERE id = ?1 OR name = ?1
             LIMIT 1",
        )?;

        let profile = stmt
            .query_row(params![id_or_name], |row| {
                let id: String = row.get(0)?;
                let name: String = row.get(1)?;
                let description: String = row.get(2)?;
                let is_active: i64 = row.get(3)?;
                let is_builtin: i64 = row.get(4)?;
                let soft_char_limit: i64 = row.get(5)?;
                let hard_char_limit: i64 = row.get(6)?;
                let block_threshold: f64 = row.get(7)?;
                let vector_block_threshold: f64 = row.get(8)?;
                let vector_flag_threshold: f64 = row.get(9)?;
                let benign_suppression_threshold: f64 = row.get(10)?;
                let weights_str: String = row.get(11)?;
                let muted_str: String = row.get(12)?;
                let created_at: String = row.get(13)?;
                let updated_at: String = row.get(14)?;

                let category_weights: HashMap<ThreatCategory, f32> =
                    serde_json::from_str(&weights_str).unwrap_or_default();
                let muted_rule_ids: Vec<String> =
                    serde_json::from_str(&muted_str).unwrap_or_default();

                Ok(RiskProfile {
                    id,
                    name,
                    description,
                    is_active: is_active != 0,
                    is_builtin: is_builtin != 0,
                    soft_char_limit: soft_char_limit as usize,
                    hard_char_limit: hard_char_limit as usize,
                    block_threshold: block_threshold as f32,
                    vector_block_threshold: vector_block_threshold as f32,
                    vector_flag_threshold: vector_flag_threshold as f32,
                    benign_suppression_threshold: benign_suppression_threshold as f32,
                    category_weights,
                    muted_rule_ids,
                    created_at,
                    updated_at,
                })
            })
            .optional()?;

        Ok(profile)
    }

    pub fn get_active_profile(&self) -> Result<RiskProfile> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, description, is_active, is_builtin,
                    soft_char_limit, hard_char_limit, block_threshold,
                    vector_block_threshold, vector_flag_threshold, benign_suppression_threshold,
                    category_weights, muted_rule_ids, created_at, updated_at
             FROM profiles
             WHERE is_active = 1
             LIMIT 1",
        )?;

        let profile = stmt
            .query_row([], |row| {
                let id: String = row.get(0)?;
                let name: String = row.get(1)?;
                let description: String = row.get(2)?;
                let is_active: i64 = row.get(3)?;
                let is_builtin: i64 = row.get(4)?;
                let soft_char_limit: i64 = row.get(5)?;
                let hard_char_limit: i64 = row.get(6)?;
                let block_threshold: f64 = row.get(7)?;
                let vector_block_threshold: f64 = row.get(8)?;
                let vector_flag_threshold: f64 = row.get(9)?;
                let benign_suppression_threshold: f64 = row.get(10)?;
                let weights_str: String = row.get(11)?;
                let muted_str: String = row.get(12)?;
                let created_at: String = row.get(13)?;
                let updated_at: String = row.get(14)?;

                let category_weights: HashMap<ThreatCategory, f32> =
                    serde_json::from_str(&weights_str).unwrap_or_default();
                let muted_rule_ids: Vec<String> =
                    serde_json::from_str(&muted_str).unwrap_or_default();

                Ok(RiskProfile {
                    id,
                    name,
                    description,
                    is_active: is_active != 0,
                    is_builtin: is_builtin != 0,
                    soft_char_limit: soft_char_limit as usize,
                    hard_char_limit: hard_char_limit as usize,
                    block_threshold: block_threshold as f32,
                    vector_block_threshold: vector_block_threshold as f32,
                    vector_flag_threshold: vector_flag_threshold as f32,
                    benign_suppression_threshold: benign_suppression_threshold as f32,
                    category_weights,
                    muted_rule_ids,
                    created_at,
                    updated_at,
                })
            })
            .optional()?;

        profile.ok_or_else(|| DbError::NotFound("No active profile configured".to_string()))
    }

    pub fn list_profiles(&self) -> Result<Vec<RiskProfile>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, description, is_active, is_builtin,
                    soft_char_limit, hard_char_limit, block_threshold,
                    vector_block_threshold, vector_flag_threshold, benign_suppression_threshold,
                    category_weights, muted_rule_ids, created_at, updated_at
             FROM profiles
             ORDER BY is_active DESC, is_builtin DESC, name ASC",
        )?;

        let profile_iter = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let description: String = row.get(2)?;
            let is_active: i64 = row.get(3)?;
            let is_builtin: i64 = row.get(4)?;
            let soft_char_limit: i64 = row.get(5)?;
            let hard_char_limit: i64 = row.get(6)?;
            let block_threshold: f64 = row.get(7)?;
            let vector_block_threshold: f64 = row.get(8)?;
            let vector_flag_threshold: f64 = row.get(9)?;
            let benign_suppression_threshold: f64 = row.get(10)?;
            let weights_str: String = row.get(11)?;
            let muted_str: String = row.get(12)?;
            let created_at: String = row.get(13)?;
            let updated_at: String = row.get(14)?;

            let category_weights: HashMap<ThreatCategory, f32> =
                serde_json::from_str(&weights_str).unwrap_or_default();
            let muted_rule_ids: Vec<String> =
                serde_json::from_str(&muted_str).unwrap_or_default();

            Ok(RiskProfile {
                id,
                name,
                description,
                is_active: is_active != 0,
                is_builtin: is_builtin != 0,
                soft_char_limit: soft_char_limit as usize,
                hard_char_limit: hard_char_limit as usize,
                block_threshold: block_threshold as f32,
                vector_block_threshold: vector_block_threshold as f32,
                vector_flag_threshold: vector_flag_threshold as f32,
                benign_suppression_threshold: benign_suppression_threshold as f32,
                category_weights,
                muted_rule_ids,
                created_at,
                updated_at,
            })
        })?;

        let mut result = Vec::new();
        for p in profile_iter {
            result.push(p?);
        }
        Ok(result)
    }

    pub fn create_profile(&self, profile: &RiskProfile) -> Result<RiskProfile> {
        let existing = self.get_profile(&profile.name)?;
        if existing.is_some() {
            return Err(DbError::Validation(format!(
                "Profile with name '{}' already exists",
                profile.name
            )));
        }

        let now = Utc::now().to_rfc3339();
        let mut new_profile = profile.clone();
        if new_profile.id.is_empty() {
            new_profile.id = format!("profile-{}", Uuid::new_v4());
        }
        if new_profile.created_at.is_empty() {
            new_profile.created_at = now.clone();
        }
        new_profile.updated_at = now;

        self.insert_profile_internal(&new_profile)?;
        Ok(new_profile)
    }

    pub fn update_profile(&self, id: &str, profile: &RiskProfile) -> Result<RiskProfile> {
        let existing = self.get_profile(id)?;
        if existing.is_none() {
            return Err(DbError::NotFound(format!("Profile '{}' not found", id)));
        }

        let now = Utc::now().to_rfc3339();
        let weights_json = serde_json::to_string(&profile.category_weights)?;
        let muted_json = serde_json::to_string(&profile.muted_rule_ids)?;

        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE profiles SET
                name = ?1,
                description = ?2,
                soft_char_limit = ?3,
                hard_char_limit = ?4,
                block_threshold = ?5,
                vector_block_threshold = ?6,
                vector_flag_threshold = ?7,
                benign_suppression_threshold = ?8,
                category_weights = ?9,
                muted_rule_ids = ?10,
                updated_at = ?11
             WHERE id = ?12 OR name = ?12",
            params![
                profile.name,
                profile.description,
                profile.soft_char_limit as i64,
                profile.hard_char_limit as i64,
                profile.block_threshold as f64,
                profile.vector_block_threshold as f64,
                profile.vector_flag_threshold as f64,
                profile.benign_suppression_threshold as f64,
                weights_json,
                muted_json,
                now,
                id,
            ],
        )?;
        drop(conn);

        self.get_profile(id)?
            .ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found after update", id)))
    }

    pub fn activate_profile(&self, id_or_name: &str) -> Result<RiskProfile> {
        let existing = self.get_profile(id_or_name)?;
        let profile = match existing {
            Some(p) => p,
            None => {
                return Err(DbError::NotFound(format!(
                    "Profile '{}' not found",
                    id_or_name
                )))
            }
        };

        let conn = self.lock_conn()?;
        conn.execute("UPDATE profiles SET is_active = 0", [])?;
        conn.execute(
            "UPDATE profiles SET is_active = 1 WHERE id = ?1",
            params![profile.id],
        )?;
        drop(conn);

        self.get_profile(&profile.id)?
            .ok_or_else(|| DbError::NotFound(format!("Profile '{}' not found", profile.id)))
    }

    pub fn delete_profile(&self, id_or_name: &str) -> Result<bool> {
        let existing = self.get_profile(id_or_name)?;
        let profile = match existing {
            Some(p) => p,
            None => {
                return Err(DbError::NotFound(format!(
                    "Profile '{}' not found",
                    id_or_name
                )))
            }
        };

        if profile.is_builtin {
            return Err(DbError::Validation(format!(
                "Builtin profile '{}' cannot be deleted",
                profile.name
            )));
        }

        let conn = self.lock_conn()?;
        let affected = conn.execute(
            "DELETE FROM profiles WHERE id = ?1",
            params![profile.id],
        )?;

        Ok(affected > 0)
    }

    // =========================================================================
    // Security Events Logging & Querying
    // =========================================================================

    pub fn insert_event(&self, event: &SecurityEvent) -> Result<()> {
        let conn = self.lock_conn()?;
        let matched_signals_json = serde_json::to_string(&event.matched_signals)?;
        let vector_matches_json = serde_json::to_string(&event.vector_matches)?;
        let norm_flags_json = serde_json::to_string(&event.normalization_flags)?;

        conn.execute(
            "INSERT INTO security_events (
                id, raw_prompt, normalized_prompt, verdict, confidence,
                risk_score, primary_category, matched_signals, vector_matches,
                normalization_flags, flagged_for_review, review_status,
                review_notes, profile_name, latency_ms, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                event.id,
                event.raw_prompt,
                event.normalized_prompt,
                event.verdict.as_str(),
                event.confidence as f64,
                event.risk_score as f64,
                event.primary_category.as_str(),
                matched_signals_json,
                vector_matches_json,
                norm_flags_json,
                if event.flagged_for_review { 1 } else { 0 },
                event.review_status,
                event.review_notes,
                event.profile_name,
                event.latency_ms,
                event.created_at,
            ],
        )?;

        // Update rule trigger stats for matched signals
        for sig in &event.matched_signals {
            conn.execute(
                "INSERT INTO rule_stats (rule_id, rule_name, category, trigger_count, false_positive_count, is_muted, last_triggered_at)
                 VALUES (?1, ?2, ?3, 1, 0, 0, ?4)
                 ON CONFLICT(rule_id) DO UPDATE SET
                    trigger_count = trigger_count + 1,
                    last_triggered_at = ?4",
                params![
                    sig.rule_id,
                    sig.description,
                    sig.category.as_str(),
                    event.created_at,
                ],
            )?;
        }

        Ok(())
    }

    pub fn get_event(&self, id: &str) -> Result<Option<SecurityEvent>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, raw_prompt, normalized_prompt, verdict, confidence,
                    risk_score, primary_category, matched_signals, vector_matches,
                    normalization_flags, flagged_for_review, review_status,
                    review_notes, profile_name, latency_ms, created_at
             FROM security_events
             WHERE id = ?1
             LIMIT 1",
        )?;

        let event = stmt
            .query_row(params![id], |row| {
                let id: String = row.get(0)?;
                let raw_prompt: String = row.get(1)?;
                let normalized_prompt: String = row.get(2)?;
                let verdict_str: String = row.get(3)?;
                let confidence: f64 = row.get(4)?;
                let risk_score: f64 = row.get(5)?;
                let primary_cat_str: String = row.get(6)?;
                let matched_signals_str: String = row.get(7)?;
                let vector_matches_str: String = row.get(8)?;
                let norm_flags_str: String = row.get(9)?;
                let flagged: i64 = row.get(10)?;
                let review_status: String = row.get(11)?;
                let review_notes: Option<String> = row.get(12)?;
                let profile_name: String = row.get(13)?;
                let latency_ms: f64 = row.get(14)?;
                let created_at: String = row.get(15)?;

                let verdict = if verdict_str == "BLOCKED" {
                    Verdict::Blocked
                } else {
                    Verdict::Passed
                };
                let primary_category = ThreatCategory::from_category_str(&primary_cat_str)
                    .unwrap_or(ThreatCategory::Benign);
                let matched_signals = serde_json::from_str(&matched_signals_str).unwrap_or_default();
                let vector_matches = serde_json::from_str(&vector_matches_str).unwrap_or_default();
                let normalization_flags = serde_json::from_str(&norm_flags_str).unwrap_or_default();

                Ok(SecurityEvent {
                    id,
                    raw_prompt,
                    normalized_prompt,
                    verdict,
                    confidence: confidence as f32,
                    risk_score: risk_score as f32,
                    primary_category,
                    matched_signals,
                    vector_matches,
                    normalization_flags,
                    flagged_for_review: flagged != 0,
                    review_status,
                    review_notes,
                    profile_name,
                    latency_ms,
                    created_at,
                })
            })
            .optional()?;

        Ok(event)
    }

    pub fn list_events(&self, filter: &EventFilter) -> Result<Vec<SecurityEvent>> {
        let (events, _) = self.list_events_paged(filter)?;
        Ok(events)
    }

    pub fn list_events_paged(&self, filter: &EventFilter) -> Result<(Vec<SecurityEvent>, usize)> {
        let conn = self.lock_conn()?;

        let mut conditions = Vec::new();
        let mut param_values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(v) = &filter.verdict {
            conditions.push("verdict = ?");
            param_values.push(v.to_uppercase().into());
        }

        if let Some(cat) = &filter.category {
            conditions.push("primary_category = ?");
            param_values.push(cat.to_lowercase().into());
        }

        if let Some(flagged) = filter.flagged {
            conditions.push("flagged_for_review = ?");
            param_values.push((if flagged { 1i64 } else { 0i64 }).into());
        }

        if let Some(rev) = &filter.review_status {
            conditions.push("review_status = ?");
            param_values.push(rev.to_lowercase().into());
        }

        if let Some(start) = &filter.start_time {
            conditions.push("created_at >= ?");
            param_values.push(start.clone().into());
        }

        if let Some(end) = &filter.end_time {
            conditions.push("created_at <= ?");
            param_values.push(end.clone().into());
        }

        if let Some(rule_id) = &filter.rule_id
            && !rule_id.trim().is_empty()
        {
            conditions.push("matched_signals LIKE ?");
            param_values.push(format!("%\"{}\"%", rule_id.trim()).into());
        }

        if let Some(sev) = &filter.severity {
            match sev.trim().to_lowercase().as_str() {
                "critical" => conditions.push("risk_score >= 0.85"),
                "high" => conditions.push("risk_score >= 0.65 AND risk_score < 0.85"),
                "medium" => conditions.push("risk_score >= 0.40 AND risk_score < 0.65"),
                "low" => conditions.push("risk_score < 0.40"),
                _ => {}
            }
        }

        if let Some(search) = &filter.search
            && !search.trim().is_empty()
        {
            conditions.push(
                "(raw_prompt LIKE ? OR id LIKE ? OR primary_category LIKE ? OR verdict LIKE ? OR review_status LIKE ? OR profile_name LIKE ? OR matched_signals LIKE ?)",
            );
            let pattern = format!("%{}%", search.trim());
            for _ in 0..7 {
                param_values.push(pattern.clone().into());
            }
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        // Total count matching query
        let count_sql = format!("SELECT COUNT(*) FROM security_events {}", where_clause);
        let total: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(param_values.iter()),
            |r| r.get(0),
        )?;

        // Paged rows
        let limit = filter.limit.unwrap_or(50);
        let offset = filter.offset.unwrap_or(0);
        let sort_col = match filter.sort_by.as_deref() {
            Some("verdict") => "verdict",
            Some("risk_score") => "risk_score",
            Some("primary_category") => "primary_category",
            Some("latency_ms") => "latency_ms",
            Some("review_status") => "review_status",
            _ => "created_at",
        };
        let sort_dir = match filter.sort_dir.as_deref() {
            Some(d) if d.eq_ignore_ascii_case("asc") => "ASC",
            _ => "DESC",
        };

        let query_sql = format!(
            "SELECT id, raw_prompt, normalized_prompt, verdict, confidence,
                    risk_score, primary_category, matched_signals, vector_matches,
                    normalization_flags, flagged_for_review, review_status,
                    review_notes, profile_name, latency_ms, created_at
             FROM security_events
             {}
             ORDER BY {} {}
             LIMIT ? OFFSET ?",
            where_clause, sort_col, sort_dir
        );

        let mut query_params = param_values;
        query_params.push((limit as i64).into());
        query_params.push((offset as i64).into());

        let mut stmt = conn.prepare(&query_sql)?;
        let event_iter = stmt.query_map(rusqlite::params_from_iter(query_params.iter()), |row| {
            let id: String = row.get(0)?;
            let raw_prompt: String = row.get(1)?;
            let normalized_prompt: String = row.get(2)?;
            let verdict_str: String = row.get(3)?;
            let confidence: f64 = row.get(4)?;
            let risk_score: f64 = row.get(5)?;
            let primary_cat_str: String = row.get(6)?;
            let matched_signals_str: String = row.get(7)?;
            let vector_matches_str: String = row.get(8)?;
            let norm_flags_str: String = row.get(9)?;
            let flagged: i64 = row.get(10)?;
            let review_status: String = row.get(11)?;
            let review_notes: Option<String> = row.get(12)?;
            let profile_name: String = row.get(13)?;
            let latency_ms: f64 = row.get(14)?;
            let created_at: String = row.get(15)?;

            let verdict = if verdict_str == "BLOCKED" {
                Verdict::Blocked
            } else {
                Verdict::Passed
            };
            let primary_category = ThreatCategory::from_category_str(&primary_cat_str)
                .unwrap_or(ThreatCategory::Benign);
            let matched_signals = serde_json::from_str(&matched_signals_str).unwrap_or_default();
            let vector_matches = serde_json::from_str(&vector_matches_str).unwrap_or_default();
            let normalization_flags = serde_json::from_str(&norm_flags_str).unwrap_or_default();

            Ok(SecurityEvent {
                id,
                raw_prompt,
                normalized_prompt,
                verdict,
                confidence: confidence as f32,
                risk_score: risk_score as f32,
                primary_category,
                matched_signals,
                vector_matches,
                normalization_flags,
                flagged_for_review: flagged != 0,
                review_status,
                review_notes,
                profile_name,
                latency_ms,
                created_at,
            })
        })?;

        let mut events = Vec::new();
        for ev in event_iter {
            events.push(ev?);
        }

        Ok((events, total as usize))
    }

    // =========================================================================
    // False-Positive Refinement Loop
    // =========================================================================

    /// Review a security event (`false_positive` or `confirmed_threat`).
    /// If marked `false_positive`:
    ///   - Inserts benign vector anchor into `vector_entries`.
    ///   - Increments `false_positive_count` for each matched signal's rule in `rule_stats`.
    ///   - Optionally mutes specified rule in `rule_stats` and active profile.
    pub fn review_event(
        &self,
        id: &str,
        action: &str,
        notes: Option<&str>,
        mute_rule: Option<&str>,
    ) -> Result<ReviewResult> {
        let event = self.get_event(id)?.ok_or_else(|| {
            DbError::NotFound(format!("Event '{}' not found for review", id))
        })?;

        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;

        conn.execute(
            "UPDATE security_events
             SET review_status = ?1, review_notes = ?2
             WHERE id = ?3",
            params![action, notes, id],
        )?;

        let mut vector_anchor_added = false;

        if action == "false_positive" {
            // Insert benign vector anchor
            let vector_id = format!("anchor-{}", Uuid::new_v4());
            conn.execute(
                "INSERT INTO vector_entries (id, text, category, polarity, embedding, created_at)
                 VALUES (?1, ?2, ?3, 'benign', NULL, ?4)",
                params![
                    vector_id,
                    event.raw_prompt,
                    event.primary_category.as_str(),
                    now,
                ],
            )?;
            vector_anchor_added = true;

            // Increment false positive counts for triggered rules
            for sig in &event.matched_signals {
                conn.execute(
                    "UPDATE rule_stats
                     SET false_positive_count = false_positive_count + 1
                     WHERE rule_id = ?1",
                    params![sig.rule_id],
                )?;
            }
        }

        // Mute rule if requested
        let mut muted_rule_id = None;
        if let Some(rule_id) = mute_rule {
            conn.execute(
                "UPDATE rule_stats
                 SET is_muted = 1
                 WHERE rule_id = ?1",
                params![rule_id],
            )?;
            muted_rule_id = Some(rule_id.to_string());
        }

        drop(conn);

        // Also add muted rule to active profile's muted_rule_ids if requested
        if let Some(rule_id) = mute_rule
            && let Ok(mut active) = self.get_active_profile()
            && !active.muted_rule_ids.contains(&rule_id.to_string())
        {
            active.muted_rule_ids.push(rule_id.to_string());
            let _ = self.update_profile(&active.id, &active);
        }

        Ok(ReviewResult {
            success: true,
            event_id: id.to_string(),
            review_status: action.to_string(),
            notes: notes.map(String::from),
            muted_rule_id,
            vector_anchor_added,
        })
    }

    // =========================================================================
    // Rule Statistics Management
    // =========================================================================

    pub fn get_rule_stats(&self) -> Result<Vec<RuleStat>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT rule_id, rule_name, category, trigger_count, false_positive_count, is_muted, last_triggered_at
             FROM rule_stats
             ORDER BY trigger_count DESC, rule_id ASC",
        )?;

        let iter = stmt.query_map([], |row| {
            let rule_id: String = row.get(0)?;
            let rule_name: String = row.get(1)?;
            let category: String = row.get(2)?;
            let trigger_count: i64 = row.get(3)?;
            let false_positive_count: i64 = row.get(4)?;
            let is_muted: i64 = row.get(5)?;
            let last_triggered_at: Option<String> = row.get(6)?;

            Ok(RuleStat {
                rule_id,
                rule_name,
                category,
                trigger_count,
                false_positive_count,
                is_muted: is_muted != 0,
                last_triggered_at,
            })
        })?;

        let mut stats = Vec::new();
        for s in iter {
            stats.push(s?);
        }
        Ok(stats)
    }

    pub fn record_rule_trigger(&self, rule_id: &str, rule_name: &str, category: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        let now = Utc::now().to_rfc3339();

        conn.execute(
            "INSERT INTO rule_stats (rule_id, rule_name, category, trigger_count, false_positive_count, is_muted, last_triggered_at)
             VALUES (?1, ?2, ?3, 1, 0, 0, ?4)
             ON CONFLICT(rule_id) DO UPDATE SET
                trigger_count = trigger_count + 1,
                last_triggered_at = ?4",
            params![rule_id, rule_name, category, now],
        )?;

        Ok(())
    }

    pub fn mute_rule(&self, rule_id: &str, muted: bool) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE rule_stats SET is_muted = ?1 WHERE rule_id = ?2",
            params![if muted { 1 } else { 0 }, rule_id],
        )?;
        Ok(())
    }

    // =========================================================================
    // Vector Entries CRUD (Database-backed dynamic anchors)
    // =========================================================================

    pub fn insert_vector_entry(&self, entry: &VectorEntry) -> Result<()> {
        let conn = self.lock_conn()?;
        let embedding_json = entry
            .embedding
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        conn.execute(
            "INSERT INTO vector_entries (id, text, category, polarity, embedding, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                text = excluded.text,
                category = excluded.category,
                polarity = excluded.polarity,
                embedding = excluded.embedding",
            params![
                entry.id,
                entry.text,
                entry.category.as_str(),
                entry.polarity,
                embedding_json,
                entry.created_at,
            ],
        )?;

        Ok(())
    }

    pub fn list_vector_entries(
        &self,
        polarity: Option<&str>,
        category: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<VectorEntry>> {
        let conn = self.lock_conn()?;
        let mut conditions = Vec::new();
        let mut param_values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(p) = polarity {
            conditions.push("polarity = ?");
            param_values.push(p.to_lowercase().into());
        }

        if let Some(cat) = category {
            conditions.push("category = ?");
            param_values.push(cat.to_lowercase().into());
        }

        if let Some(s) = search
            && !s.trim().is_empty()
        {
            conditions.push("text LIKE ?");
            param_values.push(format!("%{}%", s.trim()).into());
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let sql = format!(
            "SELECT id, text, category, polarity, embedding, created_at
             FROM vector_entries
             {}
             ORDER BY created_at DESC",
            where_clause
        );

        let mut stmt = conn.prepare(&sql)?;
        let iter = stmt.query_map(rusqlite::params_from_iter(param_values.iter()), |row| {
            let id: String = row.get(0)?;
            let text: String = row.get(1)?;
            let cat_str: String = row.get(2)?;
            let pol_str: String = row.get(3)?;
            let emb_str: Option<String> = row.get(4)?;
            let created_at: String = row.get(5)?;

            let category = ThreatCategory::from_category_str(&cat_str).unwrap_or(ThreatCategory::Benign);
            let embedding = emb_str
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<f32>>(s).ok());

            Ok(VectorEntry {
                id,
                text,
                category,
                polarity: pol_str,
                embedding,
                created_at,
            })
        })?;

        let mut entries = Vec::new();
        for e in iter {
            entries.push(e?);
        }
        Ok(entries)
    }

    pub fn get_vector_entry(&self, id: &str) -> Result<Option<VectorEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, text, category, polarity, embedding, created_at
             FROM vector_entries
             WHERE id = ?1
             LIMIT 1",
        )?;

        let entry = stmt
            .query_row(params![id], |row| {
                let id: String = row.get(0)?;
                let text: String = row.get(1)?;
                let cat_str: String = row.get(2)?;
                let pol_str: String = row.get(3)?;
                let emb_str: Option<String> = row.get(4)?;
                let created_at: String = row.get(5)?;

                let category = ThreatCategory::from_category_str(&cat_str).unwrap_or(ThreatCategory::Benign);
                let embedding = emb_str
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Vec<f32>>(s).ok());

                Ok(VectorEntry {
                    id,
                    text,
                    category,
                    polarity: pol_str,
                    embedding,
                    created_at,
                })
            })
            .optional()?;

        Ok(entry)
    }

    pub fn delete_vector_entry(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute(
            "DELETE FROM vector_entries WHERE id = ?1",
            params![id],
        )?;
        Ok(affected > 0)
    }

    // =========================================================================
    // Metrics Aggregation
    // =========================================================================

    pub fn get_metrics(&self) -> Result<MetricsSummary> {
        let conn = self.lock_conn()?;

        let total_requests: i64 = conn.query_row(
            "SELECT COUNT(*) FROM security_events",
            [],
            |r| r.get(0),
        )?;

        let blocked_requests: i64 = conn.query_row(
            "SELECT COUNT(*) FROM security_events WHERE verdict = 'BLOCKED'",
            [],
            |r| r.get(0),
        )?;

        let flagged_for_review_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM security_events WHERE flagged_for_review = 1",
            [],
            |r| r.get(0),
        )?;

        let avg_latency_ms: f64 = conn.query_row(
            "SELECT COALESCE(AVG(latency_ms), 0.0) FROM security_events",
            [],
            |r| r.get(0),
        )?;

        // Compute P95 latency from sorted latency values
        let mut p95_stmt = conn.prepare("SELECT latency_ms FROM security_events ORDER BY latency_ms ASC")?;
        let latencies: Vec<f64> = p95_stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<f64>, _>>()?;

        let p95_latency_ms = if latencies.is_empty() {
            0.0
        } else {
            let idx = ((latencies.len() as f64) * 0.95).floor() as usize;
            let clamped_idx = idx.min(latencies.len() - 1);
            latencies[clamped_idx]
        };
        drop(p95_stmt);

        // Category distribution with blocked counts & rates
        let mut cat_stmt = conn.prepare(
            "SELECT primary_category,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN verdict = 'BLOCKED' THEN 1 ELSE 0 END), 0)
             FROM security_events
             GROUP BY primary_category",
        )?;
        let cat_iter = cat_stmt.query_map([], |r| {
            let cat: String = r.get(0)?;
            let count: i64 = r.get(1)?;
            let blocked: i64 = r.get(2)?;
            let block_rate = if count > 0 {
                blocked as f64 / count as f64
            } else {
                0.0
            };
            Ok((
                cat,
                CategoryMetric {
                    count,
                    blocked,
                    block_rate,
                },
            ))
        })?;

        let mut category_stats = HashMap::new();
        for item in cat_iter {
            let (cat, metric) = item?;
            category_stats.insert(cat, metric);
        }
        drop(cat_stmt);

        // Minute-bucketed timeline (last 60 active buckets, chronological)
        let mut tl_stmt = conn.prepare(
            "SELECT strftime('%Y-%m-%dT%H:%M:00Z', created_at) AS bucket,
                    COALESCE(SUM(CASE WHEN verdict != 'BLOCKED' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN verdict = 'BLOCKED' THEN 1 ELSE 0 END), 0)
             FROM security_events
             GROUP BY bucket
             HAVING bucket IS NOT NULL
             ORDER BY bucket DESC
             LIMIT 60",
        )?;
        let mut timeline: Vec<TimelinePoint> = tl_stmt
            .query_map([], |r| {
                Ok(TimelinePoint {
                    timestamp: r.get(0)?,
                    passed: r.get(1)?,
                    blocked: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        timeline.reverse();
        drop(tl_stmt);
        drop(conn);

        let rule_stats = self.get_rule_stats()?;

        let block_rate = if total_requests > 0 {
            blocked_requests as f64 / total_requests as f64
        } else {
            0.0
        };

        Ok(MetricsSummary {
            total_requests,
            blocked_requests,
            block_rate,
            flagged_for_review_count,
            avg_latency_ms,
            p95_latency_ms,
            category_stats,
            rule_stats,
            timeline,
        })
    }
}

use crate::models::{
    CategoryMetric, DlpMode, EventFilter, MetricsSummary, ReviewResult, RiskProfile, RuleStat,
    SecurityEvent, ThreatCategory, TimelinePoint, Topic, TopicAction, TopicKind, TopicPolicy,
    TopicScope, VectorEntry, Verdict,
};
use chrono::Utc;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const DEFAULT_READ_POOL_SIZE: usize = 4;
const MAX_EVENT_PAGE_LIMIT: usize = 500;
const P95_LATENCY_WINDOW: i64 = 1000;

const PROFILE_COLS: &str = "id, name, description, is_active, is_builtin,
    soft_char_limit, hard_char_limit, block_threshold,
    vector_block_threshold, vector_flag_threshold, benign_suppression_threshold,
    category_weights, muted_rule_ids, dlp_mode, created_at, updated_at, topic_policy";

const EVENT_COLS: &str = "id, raw_prompt, normalized_prompt, verdict, confidence,
    risk_score, primary_category, matched_signals, vector_matches,
    normalization_flags, flagged_for_review, review_status,
    review_notes, profile_name, latency_ms, created_at, prompt_category,
    topic_matches, refusal_message";

const VECTOR_COLS: &str = "id, text, category, polarity, embedding, created_at";

const TOPIC_COLS: &str = "id, slug, name, kind, description, examples, counter_examples, keywords,
    threshold, action, scope, refusal_message, is_builtin,
    example_embeddings, counter_embeddings, created_at, updated_at";

#[derive(Debug, Clone)]
pub struct StoredTopicRecord {
    pub topic: Topic,
    pub example_embeddings: Option<Vec<Vec<f32>>>,
    pub counter_embeddings: Option<Vec<Vec<f32>>>,
}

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
    writer: Arc<Mutex<Connection>>,
    readers: Arc<Vec<Mutex<Connection>>>,
    reader_rr: Arc<AtomicUsize>,
    path: String,
}

impl Database {
    /// Initialize a new Database instance at the given path (or ":memory:")
    /// Configures SQLite in WAL mode with normalized synchrony, foreign keys,
    /// and a read-only connection pool for concurrent reads.
    pub fn new(path: &str) -> Result<Self> {
        Self::new_with_read_pool(path, DEFAULT_READ_POOL_SIZE)
    }

    /// Initialize a new Database instance with an explicit read-only connection pool size.
    /// In-memory databases (`:memory:`) or `read_pool_size == 0` fall back to the writer connection.
    pub fn new_with_read_pool(path: &str, read_pool_size: usize) -> Result<Self> {
        let writer = Connection::open(path)?;

        // Apply WAL mode and durability pragmas
        writer.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;

        let mut db = Self {
            writer: Arc::new(Mutex::new(writer)),
            readers: Arc::new(Vec::new()),
            reader_rr: Arc::new(AtomicUsize::new(0)),
            path: path.to_string(),
        };

        db.init_schema()?;
        db.seed_default_profiles()?;

        let is_memory = path == ":memory:" || path.contains(":memory:");
        if !is_memory && read_pool_size > 0 {
            let mut flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            if path.starts_with("file:") {
                flags |= OpenFlags::SQLITE_OPEN_URI;
            }
            let mut pool = Vec::with_capacity(read_pool_size);
            for _ in 0..read_pool_size {
                let reader = Connection::open_with_flags(path, flags)?;
                reader.execute_batch(
                    "PRAGMA query_only = ON;
                     PRAGMA busy_timeout = 5000;",
                )?;
                pool.push(Mutex::new(reader));
            }
            db.readers = Arc::new(pool);
        }

        Ok(db)
    }

    /// Return the path to the database file
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Lightweight database liveness check for readiness probes.
    pub fn ping(&self) -> Result<()> {
        let conn = self.lock_reader()?;
        let val: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
        if val != 1 {
            return Err(DbError::Validation(
                "Database ping returned unexpected value".to_string(),
            ));
        }
        Ok(())
    }

    fn lock_writer(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.writer
            .lock()
            .map_err(|e| DbError::LockError(format!("Writer mutex poisoned: {}", e)))
    }

    fn lock_reader(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        if self.readers.is_empty() {
            return self.lock_writer();
        }
        let len = self.readers.len();
        let start = self.reader_rr.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let slot = &self.readers[(start + offset) % len];
            match slot.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    return Err(DbError::LockError(format!("Reader mutex poisoned: {}", e)));
                }
            }
        }
        self.readers[start]
            .lock()
            .map_err(|e| DbError::LockError(format!("Reader mutex poisoned: {}", e)))
    }

    /// Creates all required tables if they don't already exist.
    pub fn init_schema(&self) -> Result<()> {
        let conn = self.lock_writer()?;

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
                dlp_mode TEXT NOT NULL DEFAULT 'off',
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
                created_at TEXT NOT NULL,
                prompt_category TEXT NOT NULL DEFAULT 'input'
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

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS seed_embedding_cache (
                text_hash TEXT NOT NULL,
                model_id TEXT NOT NULL,
                embedding BLOB NOT NULL,
                PRIMARY KEY (text_hash, model_id)
            );

            CREATE TABLE IF NOT EXISTS metrics_totals (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                total_requests INTEGER NOT NULL DEFAULT 0,
                blocked_requests INTEGER NOT NULL DEFAULT 0,
                flagged_for_review_count INTEGER NOT NULL DEFAULT 0,
                sum_latency_ms REAL NOT NULL DEFAULT 0.0
            );

            INSERT OR IGNORE INTO metrics_totals (id) VALUES (1);

            CREATE TABLE IF NOT EXISTS metrics_category_totals (
                primary_category TEXT PRIMARY KEY,
                count INTEGER NOT NULL DEFAULT 0,
                blocked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS metrics_minute_buckets (
                bucket TEXT PRIMARY KEY,
                passed INTEGER NOT NULL DEFAULT 0,
                blocked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS topics (
                id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                description TEXT NOT NULL,
                examples TEXT NOT NULL,
                counter_examples TEXT NOT NULL,
                keywords TEXT NOT NULL,
                threshold REAL NOT NULL DEFAULT 0.62,
                action TEXT NOT NULL DEFAULT 'block',
                scope TEXT NOT NULL DEFAULT 'both',
                refusal_message TEXT,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                example_embeddings TEXT,
                counter_embeddings TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_created_at ON security_events (created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_events_verdict ON security_events (verdict);
            CREATE INDEX IF NOT EXISTS idx_events_primary_category ON security_events (primary_category);
            CREATE INDEX IF NOT EXISTS idx_events_review_status ON security_events (review_status);
            CREATE INDEX IF NOT EXISTS idx_events_flagged_review ON security_events (created_at DESC) WHERE flagged_for_review = 1;
            CREATE INDEX IF NOT EXISTS idx_events_verdict_created ON security_events (verdict, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_vector_entries_polarity ON vector_entries (polarity);
            CREATE INDEX IF NOT EXISTS idx_vector_entries_category ON vector_entries (category);
            CREATE INDEX IF NOT EXISTS idx_topics_kind ON topics (kind);",
        )?;

        // Idempotent schema migration for pre-Phase-4 SQLite files missing `dlp_mode` or `topic_policy`
        let profile_cols: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(profiles)")?;
            stmt.query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !profile_cols.iter().any(|c| c == "dlp_mode") {
            conn.execute(
                "ALTER TABLE profiles ADD COLUMN dlp_mode TEXT NOT NULL DEFAULT 'off'",
                [],
            )?;
            conn.execute(
                "UPDATE profiles SET dlp_mode = 'redact' WHERE name = 'strict_enterprise'",
                [],
            )?;
        }
        if !profile_cols.iter().any(|c| c == "topic_policy") {
            conn.execute(
                "ALTER TABLE profiles ADD COLUMN topic_policy TEXT NOT NULL DEFAULT '{\"enabled\":false}'",
                [],
            )?;
        }

        // Idempotent schema migration for SQLite files missing `prompt_category`, `topic_matches`, or `refusal_message`
        let event_cols: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(security_events)")?;
            stmt.query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !event_cols.iter().any(|c| c == "prompt_category") {
            conn.execute(
                "ALTER TABLE security_events ADD COLUMN prompt_category TEXT NOT NULL DEFAULT 'input'",
                [],
            )?;
        }
        if !event_cols.iter().any(|c| c == "topic_matches") {
            conn.execute(
                "ALTER TABLE security_events ADD COLUMN topic_matches TEXT NOT NULL DEFAULT '[]'",
                [],
            )?;
        }
        if !event_cols.iter().any(|c| c == "refusal_message") {
            conn.execute(
                "ALTER TABLE security_events ADD COLUMN refusal_message TEXT",
                [],
            )?;
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_prompt_category ON security_events (prompt_category)",
            [],
        )?;

        Ok(())
    }

    /// Seeds built-in presets (`default`, `coding_assistant`, `strict_enterprise`, `guards_off`) if absent.
    fn seed_default_profiles(&self) -> Result<()> {
        let presets = [
            RiskProfile::default_preset(),
            RiskProfile::coding_assistant_preset(),
            RiskProfile::strict_enterprise_preset(),
            RiskProfile::guards_off_preset(),
        ];

        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for preset in &presets {
            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM profiles WHERE name = ?1 LIMIT 1",
                    params![preset.name],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if !exists {
                Self::insert_profile_tx(&tx, preset)?;
            }
        }

        let has_active: bool = tx
            .query_row(
                "SELECT 1 FROM profiles WHERE is_active = 1 LIMIT 1",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !has_active {
            tx.execute("UPDATE profiles SET is_active = 1 WHERE name = 'default'", [])?;
        }

        tx.commit()?;
        Ok(())
    }

    fn row_to_risk_profile(row: &rusqlite::Row<'_>) -> rusqlite::Result<RiskProfile> {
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

    fn row_to_security_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<SecurityEvent> {
        let verdict_str: String = row.get(3)?;
        let primary_cat_str: String = row.get(6)?;
        let matched_signals_str: String = row.get(7)?;
        let vector_matches_str: String = row.get(8)?;
        let norm_flags_str: String = row.get(9)?;
        let topic_matches_str: String = row
            .get::<_, Option<String>>(17)?
            .unwrap_or_else(|| "[]".to_string());

        Ok(SecurityEvent {
            id: row.get(0)?,
            raw_prompt: row.get(1)?,
            normalized_prompt: row.get(2)?,
            verdict: Verdict::from_verdict_str(&verdict_str),
            confidence: row.get::<_, f64>(4)? as f32,
            risk_score: row.get::<_, f64>(5)? as f32,
            primary_category: ThreatCategory::from_category_str(&primary_cat_str)
                .unwrap_or(ThreatCategory::Benign),
            matched_signals: serde_json::from_str(&matched_signals_str).unwrap_or_default(),
            vector_matches: serde_json::from_str(&vector_matches_str).unwrap_or_default(),
            normalization_flags: serde_json::from_str(&norm_flags_str).unwrap_or_default(),
            flagged_for_review: row.get::<_, i64>(10)? != 0,
            review_status: row.get(11)?,
            review_notes: row.get(12)?,
            profile_name: row.get(13)?,
            latency_ms: row.get(14)?,
            created_at: row.get(15)?,
            prompt_category: row.get::<_, String>(16).unwrap_or_else(|_| "input".to_string()),
            topic_matches: serde_json::from_str(&topic_matches_str).unwrap_or_default(),
            refusal_message: row.get(18)?,
        })
    }

    fn row_to_vector_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<VectorEntry> {
        let cat_str: String = row.get(2)?;
        let emb_str: Option<String> = row.get(4)?;

        Ok(VectorEntry {
            id: row.get(0)?,
            text: row.get(1)?,
            category: ThreatCategory::from_category_str(&cat_str).unwrap_or(ThreatCategory::Benign),
            polarity: row.get(3)?,
            embedding: emb_str
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<f32>>(s).ok()),
            created_at: row.get(5)?,
        })
    }

    fn insert_profile_tx(conn: &Connection, profile: &RiskProfile) -> Result<()> {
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

    // =========================================================================
    // Profile Management CRUD
    // =========================================================================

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

    // =========================================================================
    // Security Events Logging & Querying
    // =========================================================================

    pub fn insert_event(&self, event: &SecurityEvent) -> Result<()> {
        let matched_signals_json = serde_json::to_string(&event.matched_signals)?;
        let vector_matches_json = serde_json::to_string(&event.vector_matches)?;
        let norm_flags_json = serde_json::to_string(&event.normalization_flags)?;
        let topic_matches_json = serde_json::to_string(&event.topic_matches)?;

        let (stored_raw_prompt, stored_normalized_prompt) =
            if event.verdict == Verdict::Redacted {
                let scrub_prof = RiskProfile::strict_enterprise_preset();
                (
                    crate::engine::dlp::scan_dlp(&event.raw_prompt, &scrub_prof).redacted_text,
                    crate::engine::dlp::scan_dlp(&event.normalized_prompt, &scrub_prof)
                        .redacted_text,
                )
            } else {
                (event.raw_prompt.clone(), event.normalized_prompt.clone())
            };

        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        tx.execute(
            "INSERT INTO security_events (
                id, raw_prompt, normalized_prompt, verdict, confidence,
                risk_score, primary_category, matched_signals, vector_matches,
                normalization_flags, flagged_for_review, review_status,
                review_notes, profile_name, latency_ms, created_at, prompt_category,
                topic_matches, refusal_message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                event.id,
                stored_raw_prompt,
                stored_normalized_prompt,
                event.verdict.as_str(),
                event.confidence as f64,
                event.risk_score as f64,
                event.primary_category.as_str(),
                matched_signals_json,
                vector_matches_json,
                norm_flags_json,
                i64::from(event.flagged_for_review),
                event.review_status,
                event.review_notes,
                event.profile_name,
                event.latency_ms,
                event.created_at,
                event.prompt_category,
                topic_matches_json,
                event.refusal_message,
            ],
        )?;

        // Update rule trigger stats for matched signals
        for sig in &event.matched_signals {
            tx.execute(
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

        // Maintain O(1) greenfield metrics rollup tables inside the same transaction
        let is_blocked = i64::from(event.verdict == Verdict::Blocked);
        let is_passed = 1 - is_blocked;
        let is_flagged = i64::from(event.flagged_for_review);

        tx.execute(
            "UPDATE metrics_totals
             SET total_requests = total_requests + 1,
                 blocked_requests = blocked_requests + ?1,
                 flagged_for_review_count = flagged_for_review_count + ?2,
                 sum_latency_ms = sum_latency_ms + ?3
             WHERE id = 1",
            params![is_blocked, is_flagged, event.latency_ms],
        )?;

        tx.execute(
            "INSERT INTO metrics_category_totals (primary_category, count, blocked)
             VALUES (?1, 1, ?2)
             ON CONFLICT(primary_category) DO UPDATE SET
                 count = count + 1,
                 blocked = blocked + excluded.blocked",
            params![event.primary_category.as_str(), is_blocked],
        )?;

        let bucket_opt = if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&event.created_at) {
            Some(dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:00Z").to_string())
        } else {
            tx.query_row(
                "SELECT strftime('%Y-%m-%dT%H:%M:00Z', ?1)",
                params![event.created_at],
                |r| r.get::<_, Option<String>>(0),
            )?
        };
        if let Some(bucket) = bucket_opt {
            tx.execute(
                "INSERT INTO metrics_minute_buckets (bucket, passed, blocked)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(bucket) DO UPDATE SET
                     passed = passed + excluded.passed,
                     blocked = blocked + excluded.blocked",
                params![bucket, is_passed, is_blocked],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn get_event(&self, id: &str) -> Result<Option<SecurityEvent>> {
        let conn = self.lock_reader()?;
        let sql = format!(
            "SELECT {} FROM security_events WHERE id = ?1 LIMIT 1",
            EVENT_COLS
        );
        let mut stmt = conn.prepare(&sql)?;
        Ok(stmt
            .query_row(params![id], Self::row_to_security_event)
            .optional()?)
    }

    pub fn list_events(&self, filter: &EventFilter) -> Result<Vec<SecurityEvent>> {
        let (events, _) = self.list_events_paged(filter)?;
        Ok(events)
    }

    pub fn list_events_paged(&self, filter: &EventFilter) -> Result<(Vec<SecurityEvent>, usize)> {
        let conn = self.lock_reader()?;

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

        if let Some(pcat) = &filter.prompt_category
            && !pcat.trim().is_empty()
        {
            conditions.push("prompt_category = ?");
            param_values.push(pcat.trim().to_lowercase().into());
        }

        if let Some(flagged) = filter.flagged {
            conditions.push("flagged_for_review = ?");
            param_values.push(i64::from(flagged).into());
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

        let count_sql = format!("SELECT COUNT(*) FROM security_events {}", where_clause);
        let total: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(param_values.iter()),
            |r| r.get(0),
        )?;

        let limit = filter.limit.unwrap_or(50).clamp(1, MAX_EVENT_PAGE_LIMIT);
        let offset = filter.offset.unwrap_or(0);
        let sort_col = match filter.sort_by.as_deref() {
            Some("verdict") => "verdict",
            Some("risk_score") => "risk_score",
            Some("primary_category") => "primary_category",
            Some("prompt_category") => "prompt_category",
            Some("latency_ms") => "latency_ms",
            Some("review_status") => "review_status",
            _ => "created_at",
        };
        let sort_dir = match filter.sort_dir.as_deref() {
            Some(d) if d.eq_ignore_ascii_case("asc") => "ASC",
            _ => "DESC",
        };

        let query_sql = format!(
            "SELECT {} FROM security_events {} ORDER BY {} {} LIMIT ? OFFSET ?",
            EVENT_COLS, where_clause, sort_col, sort_dir
        );

        let mut query_params = param_values;
        query_params.push((limit as i64).into());
        query_params.push((offset as i64).into());

        let mut stmt = conn.prepare(&query_sql)?;
        let events = stmt
            .query_map(
                rusqlite::params_from_iter(query_params.iter()),
                Self::row_to_security_event,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok((events, total as usize))
    }

    // =========================================================================
    // False-Positive Refinement Loop
    // =========================================================================

    pub fn review_event(
        &self,
        id: &str,
        action: &str,
        notes: Option<&str>,
        mute_rule: Option<&str>,
    ) -> Result<ReviewResult> {
        self.review_event_with_anchor(id, action, notes, mute_rule, action == "false_positive")
    }

    pub fn review_event_with_anchor(
        &self,
        id: &str,
        action: &str,
        notes: Option<&str>,
        mute_rule: Option<&str>,
        add_vector_anchor: bool,
    ) -> Result<ReviewResult> {
        let now = Utc::now().to_rfc3339();
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let event_sql = format!(
            "SELECT {} FROM security_events WHERE id = ?1 LIMIT 1",
            EVENT_COLS
        );
        let event = tx
            .query_row(&event_sql, params![id], Self::row_to_security_event)
            .optional()?
            .ok_or_else(|| DbError::NotFound(format!("Event '{}' not found for review", id)))?;

        tx.execute(
            "UPDATE security_events
             SET review_status = ?1, review_notes = ?2
             WHERE id = ?3",
            params![action, notes, id],
        )?;

        let mut vector_anchor_added = false;
        let mut vector_entry_id = None;
        let is_hash_only = event.raw_prompt.starts_with("sha256:");

        if action == "false_positive" {
            if add_vector_anchor && !is_hash_only {
                let vector_id = format!("anchor-{}", Uuid::new_v4());
                tx.execute(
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
                vector_entry_id = Some(vector_id);
            }

            for sig in &event.matched_signals {
                tx.execute(
                    "UPDATE rule_stats
                     SET false_positive_count = false_positive_count + 1
                     WHERE rule_id = ?1",
                    params![sig.rule_id],
                )?;
            }
        }

        let mut muted_rule_id = None;
        if let Some(rule_id) = mute_rule {
            tx.execute(
                "UPDATE rule_stats SET is_muted = 1 WHERE rule_id = ?1",
                params![rule_id],
            )?;
            muted_rule_id = Some(rule_id.to_string());

            let prof_sql = format!(
                "SELECT {} FROM profiles WHERE id = ?1 OR name = ?1 LIMIT 1",
                PROFILE_COLS
            );
            let active_sql = format!(
                "SELECT {} FROM profiles WHERE is_active = 1 LIMIT 1",
                PROFILE_COLS
            );
            let target_prof = tx
                .query_row(&prof_sql, params![event.profile_name], Self::row_to_risk_profile)
                .optional()?
                .or_else(|| {
                    tx.query_row(&active_sql, [], Self::row_to_risk_profile)
                        .optional()
                        .ok()
                        .flatten()
                });
            if let Some(mut prof) = target_prof
                && !prof.muted_rule_ids.contains(&rule_id.to_string())
            {
                prof.muted_rule_ids.push(rule_id.to_string());
                let muted_json = serde_json::to_string(&prof.muted_rule_ids)?;
                tx.execute(
                    "UPDATE profiles SET muted_rule_ids = ?1, updated_at = ?2 WHERE id = ?3",
                    params![muted_json, now, prof.id],
                )?;
            }
        }

        tx.commit()?;

        Ok(ReviewResult {
            success: true,
            event_id: id.to_string(),
            review_status: action.to_string(),
            notes: notes.map(String::from),
            muted_rule_id,
            vector_anchor_added,
            vector_entry_id,
        })
    }

    // =========================================================================
    // Rule Statistics Management
    // =========================================================================

    fn query_rule_stats(conn: &Connection) -> Result<Vec<RuleStat>> {
        let mut stmt = conn.prepare(
            "SELECT rule_id, rule_name, category, trigger_count, false_positive_count, is_muted, last_triggered_at
             FROM rule_stats
             ORDER BY trigger_count DESC, rule_id ASC",
        )?;

        let stats = stmt
            .query_map([], |row| {
                Ok(RuleStat {
                    rule_id: row.get(0)?,
                    rule_name: row.get(1)?,
                    category: row.get(2)?,
                    trigger_count: row.get(3)?,
                    false_positive_count: row.get(4)?,
                    is_muted: row.get::<_, i64>(5)? != 0,
                    last_triggered_at: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(stats)
    }

    pub fn get_rule_stats(&self) -> Result<Vec<RuleStat>> {
        let conn = self.lock_reader()?;
        Self::query_rule_stats(&conn)
    }

    // =========================================================================
    // Vector Entries CRUD (Database-backed dynamic anchors)
    // =========================================================================

    pub fn insert_vector_entry(&self, entry: &VectorEntry) -> Result<()> {
        let conn = self.lock_writer()?;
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

    pub fn update_vector_embedding(&self, id: &str, embedding: &[f32]) -> Result<()> {
        let conn = self.lock_writer()?;
        let embedding_json = serde_json::to_string(embedding)?;
        conn.execute(
            "UPDATE vector_entries SET embedding = ?1 WHERE id = ?2",
            params![embedding_json, id],
        )?;
        Ok(())
    }

    pub fn list_vector_entries(
        &self,
        polarity: Option<&str>,
        category: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<VectorEntry>> {
        let conn = self.lock_reader()?;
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
            "SELECT {} FROM vector_entries {} ORDER BY created_at DESC",
            VECTOR_COLS, where_clause
        );

        let mut stmt = conn.prepare(&sql)?;
        let entries = stmt
            .query_map(
                rusqlite::params_from_iter(param_values.iter()),
                Self::row_to_vector_entry,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(entries)
    }

    pub fn get_vector_entry(&self, id: &str) -> Result<Option<VectorEntry>> {
        let conn = self.lock_reader()?;
        let sql = format!(
            "SELECT {} FROM vector_entries WHERE id = ?1 LIMIT 1",
            VECTOR_COLS
        );
        let mut stmt = conn.prepare(&sql)?;
        Ok(stmt
            .query_row(params![id], Self::row_to_vector_entry)
            .optional()?)
    }

    pub fn delete_vector_entry(&self, id: &str) -> Result<bool> {
        let conn = self.lock_writer()?;
        let affected = conn.execute("DELETE FROM vector_entries WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    // =========================================================================
    // Metrics Aggregation
    // =========================================================================

    pub fn get_metrics(&self) -> Result<MetricsSummary> {
        let conn = self.lock_reader()?;

        let (total_requests, blocked_requests, flagged_for_review_count, sum_latency_ms): (
            i64,
            i64,
            i64,
            f64,
        ) = conn.query_row(
            "SELECT total_requests, blocked_requests, flagged_for_review_count, sum_latency_ms
             FROM metrics_totals
             WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

        let avg_latency_ms = if total_requests > 0 {
            sum_latency_ms / total_requests as f64
        } else {
            0.0
        };

        // Compute P95 latency over a bounded recent window (last 1,000 events)
        let mut p95_stmt = conn.prepare(
            "SELECT latency_ms FROM security_events ORDER BY created_at DESC LIMIT ?1",
        )?;
        let mut latencies: Vec<f64> = p95_stmt
            .query_map(params![P95_LATENCY_WINDOW], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<f64>>>()?;
        drop(p95_stmt);

        let p95_latency_ms = if latencies.is_empty() {
            0.0
        } else {
            latencies.sort_by(f64::total_cmp);
            let idx = ((latencies.len() as f64) * 0.95).floor() as usize;
            latencies[idx.min(latencies.len() - 1)]
        };

        // Category distribution from O(1) rollup table
        let mut cat_stmt = conn.prepare(
            "SELECT primary_category, count, blocked FROM metrics_category_totals",
        )?;
        let category_stats = cat_stmt
            .query_map([], |r| {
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
            })?
            .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        drop(cat_stmt);

        // Minute-bucketed timeline from O(1) rollup table (last 60 active buckets, chronological)
        let mut tl_stmt = conn.prepare(
            "SELECT bucket, passed, blocked
             FROM metrics_minute_buckets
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
            .collect::<rusqlite::Result<Vec<_>>>()?;
        timeline.reverse();
        drop(tl_stmt);

        let rule_stats = Self::query_rule_stats(&conn)?;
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

    // -------------------------------------------------------------------------
    // Retention & WAL Maintenance
    // -------------------------------------------------------------------------

    /// Prune security events older than `retention_days` (when > 0) and trim oldest rows
    /// down to `max_rows` (when > 0) in bounded batches so writers are not starved.
    /// Returns the total number of deleted event rows.
    pub fn prune_events(
        &self,
        retention_days: u32,
        max_rows: usize,
        batch_size: usize,
    ) -> Result<usize> {
        let batch = batch_size.max(1);
        let mut total_deleted: usize = 0;

        if retention_days > 0 {
            let cutoff_dt = Utc::now() - chrono::Duration::days(i64::from(retention_days));
            let cutoff_iso = cutoff_dt.to_rfc3339();
            let cutoff_bucket = cutoff_dt.format("%Y-%m-%dT%H:%M:00Z").to_string();

            loop {
                let mut conn = self.lock_writer()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let deleted = tx.execute(
                    "DELETE FROM security_events WHERE id IN (
                        SELECT id FROM security_events WHERE created_at < ?1 ORDER BY created_at ASC LIMIT ?2
                    )",
                    params![cutoff_iso, batch as i64],
                )?;
                tx.commit()?;
                total_deleted += deleted;
                if deleted < batch {
                    break;
                }
            }

            let mut conn = self.lock_writer()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM metrics_minute_buckets
                 WHERE bucket < ?1
                   AND bucket NOT IN (SELECT bucket FROM metrics_minute_buckets ORDER BY bucket DESC LIMIT 60)",
                params![cutoff_bucket],
            )?;
            tx.commit()?;
        }

        if max_rows > 0 {
            loop {
                let mut conn = self.lock_writer()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let count: i64 =
                    tx.query_row("SELECT COUNT(*) FROM security_events", [], |r| r.get(0))?;
                if (count as usize) <= max_rows {
                    tx.commit()?;
                    break;
                }
                let to_delete = ((count as usize) - max_rows).min(batch);
                let deleted = tx.execute(
                    "DELETE FROM security_events WHERE id IN (
                        SELECT id FROM security_events ORDER BY created_at ASC LIMIT ?1
                    )",
                    params![to_delete as i64],
                )?;
                tx.commit()?;
                total_deleted += deleted;
                if deleted == 0 {
                    break;
                }
            }
        }

        if total_deleted > 0 {
            let conn = self.lock_writer()?;
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }

        Ok(total_deleted)
    }

    // -------------------------------------------------------------------------
    // Runtime Settings Key/Value Persistence
    // -------------------------------------------------------------------------

    pub fn get_settings_map(&self) -> Result<HashMap<String, String>> {
        let conn = self.lock_reader()?;
        let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
        let map = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        Ok(map)
    }

    pub fn upsert_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.lock_writer()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO settings (key, value, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now],
        )?;
        Ok(())
    }

    pub fn clear_all_settings(&self) -> Result<()> {
        let conn = self.lock_writer()?;
        conn.execute("DELETE FROM settings", [])?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Seed Embedding Cache (Precomputed Compact Binary Vectors)
    // -------------------------------------------------------------------------

    pub fn get_seed_embeddings(
        &self,
        model_id: &str,
        hashes: &[String],
    ) -> Result<HashMap<String, Vec<f32>>> {
        if hashes.is_empty() {
            return Ok(HashMap::new());
        }
        let wanted: std::collections::HashSet<&str> = hashes.iter().map(String::as_str).collect();
        let conn = self.lock_reader()?;
        let mut stmt = conn.prepare(
            "SELECT text_hash, embedding FROM seed_embedding_cache WHERE model_id = ?1",
        )?;
        let mut out = HashMap::with_capacity(wanted.len());
        let rows = stmt.query_map(params![model_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row_res in rows {
            let (hash, bytes) = row_res?;
            if wanted.contains(hash.as_str()) && bytes.len().is_multiple_of(4) && !bytes.is_empty()
            {
                let vec: Vec<f32> = bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|&c| f32::from_le_bytes(c))
                    .collect();
                out.insert(hash, vec);
            }
        }
        Ok(out)
    }

    pub fn put_seed_embeddings(
        &self,
        model_id: &str,
        entries: &[(String, Vec<f32>)],
    ) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO seed_embedding_cache (text_hash, model_id, embedding)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(text_hash, model_id) DO UPDATE SET embedding = excluded.embedding",
            )?;
            for (hash, vec) in entries {
                let mut bytes = Vec::with_capacity(vec.len() * 4);
                for &val in vec {
                    bytes.extend_from_slice(&val.to_le_bytes());
                }
                stmt.execute(params![hash, model_id, bytes])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    // =========================================================================
    // Topic Policy Library CRUD
    // =========================================================================

    fn row_to_stored_topic(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredTopicRecord> {
        let kind_str: String = row.get(3)?;
        let examples_str: String = row.get(5)?;
        let counter_examples_str: String = row.get(6)?;
        let keywords_str: String = row.get(7)?;
        let action_str: String = row.get(9)?;
        let scope_str: String = row.get(10)?;
        let example_embs_str: Option<String> = row.get(13)?;
        let counter_embs_str: Option<String> = row.get(14)?;

        Ok(StoredTopicRecord {
            topic: Topic {
                id: row.get(0)?,
                slug: row.get(1)?,
                name: row.get(2)?,
                kind: TopicKind::from_kind_str(&kind_str).unwrap_or_default(),
                description: row.get(4)?,
                examples: serde_json::from_str(&examples_str).unwrap_or_default(),
                counter_examples: serde_json::from_str(&counter_examples_str).unwrap_or_default(),
                keywords: serde_json::from_str(&keywords_str).unwrap_or_default(),
                threshold: row.get::<_, f64>(8)? as f32,
                action: TopicAction::from_action_str(&action_str).unwrap_or_default(),
                scope: TopicScope::from_scope_str(&scope_str).unwrap_or_default(),
                refusal_message: row.get(11)?,
                is_builtin: row.get::<_, i64>(12)? != 0,
                created_at: row.get(15)?,
                updated_at: row.get(16)?,
            },
            example_embeddings: example_embs_str
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<Vec<f32>>>(s).ok()),
            counter_embeddings: counter_embs_str
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<Vec<f32>>>(s).ok()),
        })
    }

    pub fn list_topics(&self, kind: Option<&str>, search: Option<&str>) -> Result<Vec<Topic>> {
        let conn = self.lock_reader()?;
        let mut conditions = Vec::new();
        let mut param_values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(k) = kind
            && !k.trim().is_empty()
        {
            conditions.push("kind = ?");
            param_values.push(k.trim().to_ascii_lowercase().into());
        }
        if let Some(s) = search
            && !s.trim().is_empty()
        {
            conditions.push("(name LIKE ? OR description LIKE ? OR slug LIKE ?)");
            let pat = format!("%{}%", s.trim());
            param_values.push(pat.clone().into());
            param_values.push(pat.clone().into());
            param_values.push(pat.into());
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let sql = format!(
            "SELECT {} FROM topics {} ORDER BY is_builtin DESC, kind DESC, name ASC",
            TOPIC_COLS, where_clause
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(
                rusqlite::params_from_iter(param_values.iter()),
                Self::row_to_stored_topic,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().map(|r| r.topic).collect())
    }

    pub fn list_stored_topics(&self) -> Result<Vec<StoredTopicRecord>> {
        let conn = self.lock_reader()?;
        let sql = format!(
            "SELECT {} FROM topics ORDER BY is_builtin DESC, kind DESC, name ASC",
            TOPIC_COLS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], Self::row_to_stored_topic)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_topic(&self, id_or_slug: &str) -> Result<Option<Topic>> {
        Ok(self.get_stored_topic(id_or_slug)?.map(|r| r.topic))
    }

    pub fn get_stored_topic(&self, id_or_slug: &str) -> Result<Option<StoredTopicRecord>> {
        let conn = self.lock_reader()?;
        let sql = format!(
            "SELECT {} FROM topics WHERE id = ?1 OR slug = ?1 LIMIT 1",
            TOPIC_COLS
        );
        let mut stmt = conn.prepare(&sql)?;
        Ok(stmt
            .query_row(params![id_or_slug], Self::row_to_stored_topic)
            .optional()?)
    }

    pub fn seed_topic_if_missing(&self, record: &StoredTopicRecord) -> Result<bool> {
        let t = &record.topic;
        let examples_json = serde_json::to_string(&t.examples)?;
        let counter_json = serde_json::to_string(&t.counter_examples)?;
        let keywords_json = serde_json::to_string(&t.keywords)?;
        let ex_emb_json = record
            .example_embeddings
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let counter_emb_json = record
            .counter_embeddings
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let conn = self.lock_writer()?;
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO topics (
                id, slug, name, kind, description, examples, counter_examples, keywords,
                threshold, action, scope, refusal_message, is_builtin,
                example_embeddings, counter_embeddings, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                t.id,
                t.slug,
                t.name,
                t.kind.as_str(),
                t.description,
                examples_json,
                counter_json,
                keywords_json,
                t.threshold as f64,
                t.action.as_str(),
                t.scope.as_str(),
                t.refusal_message,
                i64::from(t.is_builtin),
                ex_emb_json,
                counter_emb_json,
                t.created_at,
                t.updated_at,
            ],
        )?;
        Ok(inserted > 0)
    }

    pub fn upsert_topic(&self, record: &StoredTopicRecord) -> Result<Topic> {
        let now = Utc::now().to_rfc3339();
        let mut t = record.topic.clone();
        if t.created_at.is_empty() {
            t.created_at = now.clone();
        }
        t.updated_at = now;

        let examples_json = serde_json::to_string(&t.examples)?;
        let counter_json = serde_json::to_string(&t.counter_examples)?;
        let keywords_json = serde_json::to_string(&t.keywords)?;
        let ex_emb_json = record
            .example_embeddings
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let counter_emb_json = record
            .counter_embeddings
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let slug_conflict: Option<String> = tx
            .query_row(
                "SELECT id FROM topics WHERE slug = ?1 AND id != ?2 LIMIT 1",
                params![t.slug, t.id],
                |r| r.get(0),
            )
            .optional()?;
        if slug_conflict.is_some() {
            return Err(DbError::Validation(format!(
                "Topic slug '{}' already exists",
                t.slug
            )));
        }

        tx.execute(
            "INSERT INTO topics (
                id, slug, name, kind, description, examples, counter_examples, keywords,
                threshold, action, scope, refusal_message, is_builtin,
                example_embeddings, counter_embeddings, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
            ON CONFLICT(id) DO UPDATE SET
                slug = excluded.slug,
                name = excluded.name,
                kind = excluded.kind,
                description = excluded.description,
                examples = excluded.examples,
                counter_examples = excluded.counter_examples,
                keywords = excluded.keywords,
                threshold = excluded.threshold,
                action = excluded.action,
                scope = excluded.scope,
                refusal_message = excluded.refusal_message,
                example_embeddings = excluded.example_embeddings,
                counter_embeddings = excluded.counter_embeddings,
                updated_at = excluded.updated_at",
            params![
                t.id,
                t.slug,
                t.name,
                t.kind.as_str(),
                t.description,
                examples_json,
                counter_json,
                keywords_json,
                t.threshold as f64,
                t.action.as_str(),
                t.scope.as_str(),
                t.refusal_message,
                i64::from(t.is_builtin),
                ex_emb_json,
                counter_emb_json,
                t.created_at,
                t.updated_at,
            ],
        )?;
        tx.commit()?;
        Ok(t)
    }

    pub fn delete_topic(&self, id: &str) -> Result<bool> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT id, is_builtin FROM topics WHERE id = ?1 OR slug = ?1 LIMIT 1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((target_id, is_builtin)) = row else {
            return Ok(false);
        };
        if is_builtin != 0 {
            return Err(DbError::Validation(
                "Cannot delete a built-in topic".to_string(),
            ));
        }

        let affected = tx.execute("DELETE FROM topics WHERE id = ?1", params![target_id])?;
        if affected > 0 {
            let now = Utc::now().to_rfc3339();
            let mut stmt = tx.prepare("SELECT id, topic_policy FROM profiles")?;
            let prof_rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);

            for (prof_id, raw_policy) in prof_rows {
                if let Ok(mut policy) = serde_json::from_str::<TopicPolicy>(&raw_policy) {
                    let before_len = policy.restricted_topic_ids.len()
                        + policy.allowed_topic_ids.len()
                        + policy.per_topic_overrides.len();
                    policy.restricted_topic_ids.retain(|tid| tid != &target_id);
                    policy.allowed_topic_ids.retain(|tid| tid != &target_id);
                    policy.per_topic_overrides.remove(&target_id);
                    let after_len = policy.restricted_topic_ids.len()
                        + policy.allowed_topic_ids.len()
                        + policy.per_topic_overrides.len();
                    if after_len != before_len {
                        let updated_json = serde_json::to_string(&policy)?;
                        tx.execute(
                            "UPDATE profiles SET topic_policy = ?1, updated_at = ?2 WHERE id = ?3",
                            params![updated_json, now, prof_id],
                        )?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(affected > 0)
    }
}

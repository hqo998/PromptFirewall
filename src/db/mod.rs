use crate::models::RiskProfile;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

mod events;
mod profiles;
mod settings;
mod topics;
mod vectors;

pub use topics::StoredTopicRecord;

const DEFAULT_READ_POOL_SIZE: usize = 4;
pub(super) const MAX_EVENT_PAGE_LIMIT: usize = 500;
pub(super) const P95_LATENCY_WINDOW: i64 = 1000;

/// Escape SQL `LIKE` wildcard characters (`\`, `%`, `_`) for use with `ESCAPE '\'`.
pub(super) fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

pub(super) const PROFILE_COLS: &str = "id, name, description, is_active, is_builtin,
    soft_char_limit, hard_char_limit, block_threshold,
    vector_block_threshold, vector_flag_threshold, benign_suppression_threshold,
    category_weights, muted_rule_ids, dlp_mode, created_at, updated_at, topic_policy";

pub(super) const EVENT_COLS: &str = "id, raw_prompt, normalized_prompt, verdict, confidence,
    risk_score, primary_category, matched_signals, vector_matches,
    normalization_flags, flagged_for_review, review_status,
    review_notes, profile_name, latency_ms, created_at, prompt_category,
    topic_matches, refusal_message";

pub(super) const VECTOR_COLS: &str = "id, text, category, polarity, embedding, created_at";

pub(super) const TOPIC_COLS: &str = "id, slug, name, kind, description, examples, counter_examples, keywords,
    threshold, action, scope, refusal_message, is_builtin,
    example_embeddings, counter_embeddings, created_at, updated_at";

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
pub(super) struct ProfileCacheSnapshot {
    pub(super) profiles: Vec<RiskProfile>,
    pub(super) by_id: HashMap<String, usize>,
    pub(super) by_name: HashMap<String, usize>,
    pub(super) active_idx: Option<usize>,
}

#[derive(Clone)]
pub struct Database {
    writer: Arc<Mutex<Connection>>,
    readers: Arc<Vec<Mutex<Connection>>>,
    reader_rr: Arc<AtomicUsize>,
    path: String,
    pub(super) profile_cache: Arc<RwLock<Option<ProfileCacheSnapshot>>>,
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
            profile_cache: Arc::new(RwLock::new(None)),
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

    pub(super) fn invalidate_profile_cache(&self) {
        *self
            .profile_cache
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(super) fn lock_writer(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.writer
            .lock()
            .map_err(|e| DbError::LockError(format!("Writer mutex poisoned: {}", e)))
    }

    pub(super) fn lock_reader(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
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
                redacted_requests INTEGER NOT NULL DEFAULT 0,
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

        // Idempotent schema migration for `metrics_totals.redacted_requests`
        let metrics_cols: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(metrics_totals)")?;
            stmt.query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !metrics_cols.iter().any(|c| c == "redacted_requests") {
            conn.execute(
                "ALTER TABLE metrics_totals ADD COLUMN redacted_requests INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
            conn.execute(
                "UPDATE metrics_totals SET redacted_requests = (SELECT COUNT(*) FROM security_events WHERE verdict = 'REDACTED') WHERE id = 1",
                [],
            )?;
        }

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
}

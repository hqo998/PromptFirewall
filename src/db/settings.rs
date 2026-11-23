use super::{Database, Result};
use chrono::Utc;
use rusqlite::params;
use std::collections::HashMap;

impl Database {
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
}

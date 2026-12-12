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

    pub fn upsert_settings_batch(&self, pairs: &[(&str, String)]) -> Result<()> {
        if pairs.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO settings (key, value, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )?;
            for (key, value) in pairs {
                stmt.execute(params![key, value, &now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn clear_all_settings(&self) -> Result<()> {
        let conn = self.lock_writer()?;
        conn.execute("DELETE FROM settings", [])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_upsert_settings_batch_is_atomic() {
        let db = Database::new(":memory:").unwrap();
        db.upsert_settings_batch(&[
            ("upstream_llm_url", "https://api.example.com".to_string()),
            ("upstream_llm_api_key", "sk-test-123".to_string()),
        ])
        .unwrap();
        let map = db.get_settings_map().unwrap();
        assert_eq!(map.get("upstream_llm_url").map(String::as_str), Some("https://api.example.com"));
        assert_eq!(map.get("upstream_llm_api_key").map(String::as_str), Some("sk-test-123"));
    }
}

use super::{Database, Result, VECTOR_COLS};
use crate::models::{ThreatCategory, VectorEntry};
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;

impl Database {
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
            conditions.push(r"text LIKE ? ESCAPE '\'");
            param_values.push(format!("%{}%", super::escape_like(s.trim())).into());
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
}

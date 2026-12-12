use super::{Database, DbError, Result, TOPIC_COLS};
use crate::models::{Topic, TopicAction, TopicKind, TopicPolicy, TopicScope};
use chrono::Utc;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

#[derive(Debug, Clone)]
pub struct StoredTopicRecord {
    pub topic: Topic,
    pub example_embeddings: Option<Vec<Vec<f32>>>,
    pub counter_embeddings: Option<Vec<Vec<f32>>>,
}

impl Database {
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

    pub fn count_topics(&self) -> Result<usize> {
        let conn = self.lock_reader()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM topics", [], |r| r.get(0))?;
        Ok(count.max(0) as usize)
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
            conditions.push(r"(name LIKE ? ESCAPE '\' OR description LIKE ? ESCAPE '\' OR slug LIKE ? ESCAPE '\')");
            let pat = format!("%{}%", super::escape_like(s.trim()));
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
        self.upsert_topic_with_limit(record, None)
    }

    pub fn upsert_topic_with_limit(
        &self,
        record: &StoredTopicRecord,
        max_total_topics: Option<usize>,
    ) -> Result<Topic> {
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
        if let Some(max_topics) = max_total_topics {
            let exists_id: Option<String> = tx
                .query_row(
                    "SELECT id FROM topics WHERE id = ?1 LIMIT 1",
                    params![t.id],
                    |r| r.get(0),
                )
                .optional()?;
            if exists_id.is_none() {
                let total: i64 =
                    tx.query_row("SELECT COUNT(*) FROM topics", [], |r| r.get(0))?;
                if total.max(0) as usize >= max_topics {
                    return Err(DbError::Validation(format!(
                        "Maximum topic limit ({}) reached",
                        max_topics
                    )));
                }
            }
        }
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

    pub fn delete_topic(&self, id: &str) -> Result<Option<String>> {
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
            return Ok(None);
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
        if affected > 0 {
            self.invalidate_profile_cache();
        }
        Ok(if affected > 0 { Some(target_id) } else { None })
    }
}

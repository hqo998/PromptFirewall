use super::{
    Database, DbError, EVENT_COLS, MAX_EVENT_PAGE_LIMIT, P95_LATENCY_WINDOW, PROFILE_COLS, Result,
};
use crate::models::{
    CategoryMetric, EventFilter, MetricsSummary, ReviewResult, RiskProfile, RuleStat,
    SecurityEvent, ThreatCategory, TimelinePoint, Verdict,
};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::HashMap;
use uuid::Uuid;

impl Database {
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
            prompt_category: row
                .get::<_, String>(16)
                .unwrap_or_else(|_| "input".to_string()),
            topic_matches: serde_json::from_str(&topic_matches_str).unwrap_or_default(),
            refusal_message: row.get(18)?,
        })
    }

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
        let is_redacted = i64::from(event.verdict == Verdict::Redacted);
        let is_passed = 1 - is_blocked;
        let is_flagged = i64::from(event.flagged_for_review);

        tx.execute(
            "UPDATE metrics_totals
             SET total_requests = total_requests + 1,
                 blocked_requests = blocked_requests + ?1,
                 redacted_requests = redacted_requests + ?2,
                 flagged_for_review_count = flagged_for_review_count + ?3,
                 sum_latency_ms = sum_latency_ms + ?4
             WHERE id = 1",
            params![is_blocked, is_redacted, is_flagged, event.latency_ms],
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
            conditions.push(r"matched_signals LIKE ? ESCAPE '\'");
            param_values.push(format!("%\"{}\"%", super::escape_like(rule_id.trim())).into());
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
                r"(raw_prompt LIKE ? ESCAPE '\' OR id LIKE ? ESCAPE '\' OR primary_category LIKE ? ESCAPE '\' OR verdict LIKE ? ESCAPE '\' OR review_status LIKE ? ESCAPE '\' OR profile_name LIKE ? ESCAPE '\' OR matched_signals LIKE ? ESCAPE '\')",
            );
            let pattern = format!("%{}%", super::escape_like(search.trim()));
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
    // Metrics Aggregation
    // =========================================================================

    pub fn get_latest_event(&self) -> Result<Option<SecurityEvent>> {
        let conn = self.lock_reader()?;
        let mut stmt = conn.prepare(
            "SELECT id, raw_prompt, normalized_prompt, verdict, confidence,
                    risk_score, primary_category, matched_signals, vector_matches,
                    normalization_flags, flagged_for_review, review_status,
                    review_notes, profile_name, latency_ms, created_at, prompt_category,
                    topic_matches, refusal_message
             FROM security_events
             ORDER BY created_at DESC
             LIMIT 1",
        )?;
        stmt.query_row([], Self::row_to_security_event)
            .optional()
            .map_err(Into::into)
    }

    pub fn get_metrics(&self) -> Result<MetricsSummary> {
        let conn = self.lock_reader()?;

        let (
            total_requests,
            blocked_requests,
            redacted_requests,
            flagged_for_review_count,
            sum_latency_ms,
        ): (i64, i64, i64, i64, f64) = conn.query_row(
            "SELECT total_requests, blocked_requests, redacted_requests, flagged_for_review_count, sum_latency_ms
             FROM metrics_totals
             WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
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
            redacted_requests,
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
}

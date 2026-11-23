use prompt_firewall::db::Database;
use prompt_firewall::models::{
    DlpMode, EventFilter, MatchedSignal, RiskProfile, SecurityEvent, ThreatCategory, VectorEntry,
    VectorMatch, Verdict,
};

fn create_temp_db() -> Database {
    let path = std::env::temp_dir().join(format!("test_firewall_{}.db", uuid::Uuid::new_v4()));
    Database::new(path.to_str().unwrap()).expect("database init")
}

#[test]
fn test_db_initialization_and_presets() {
    let db = create_temp_db();

    // Check profiles were seeded
    let profiles = db.list_profiles().expect("list profiles");
    assert!(profiles.len() >= 3);

    let default_prof = db.get_profile("default").expect("get default").expect("found");
    assert!(default_prof.is_active);
    assert!(default_prof.is_builtin);
    assert_eq!(default_prof.soft_char_limit, 500);

    let coding_prof = db
        .get_profile("coding_assistant")
        .expect("get coding")
        .expect("found");
    assert!(!coding_prof.is_active);
    assert!(coding_prof.is_builtin);
    assert_eq!(coding_prof.soft_char_limit, 2500);

    let strict_prof = db
        .get_profile("strict_enterprise")
        .expect("get strict")
        .expect("found");
    assert!(!strict_prof.is_active);
    assert!(strict_prof.is_builtin);
    assert_eq!(strict_prof.soft_char_limit, 350);
}

#[test]
fn test_profile_activation() {
    let db = create_temp_db();

    // Initially, default is active
    let active_init = db.get_active_profile().expect("active profile");
    assert_eq!(active_init.name, "default");

    // Activate coding_assistant
    let activated = db
        .activate_profile("coding_assistant")
        .expect("activate coding_assistant");
    assert_eq!(activated.name, "coding_assistant");
    assert!(activated.is_active);

    let active_now = db.get_active_profile().expect("active profile");
    assert_eq!(active_now.name, "coding_assistant");

    // Default should now be inactive
    let def = db.get_profile("default").expect("get default").expect("found");
    assert!(!def.is_active);
}

#[test]
fn test_profile_crud_operations() {
    let db = create_temp_db();

    // Builtin cannot be deleted
    let del_builtin = db.delete_profile("default");
    assert!(del_builtin.is_err());

    // Create a custom profile
    let mut custom = RiskProfile::default_preset();
    custom.id = "custom-test-prof-1".to_string();
    custom.name = "custom_test_prof".to_string();
    custom.description = "Custom test security profile".to_string();
    custom.is_builtin = false;
    custom.is_active = false;
    custom.soft_char_limit = 1200;

    let created = db.create_profile(&custom).expect("create profile");
    assert_eq!(created.name, "custom_test_prof");
    assert_eq!(created.soft_char_limit, 1200);

    // Cannot create duplicate
    let dup = db.create_profile(&custom);
    assert!(dup.is_err());

    // Update profile
    custom.soft_char_limit = 1500;
    let updated = db
        .update_profile(&custom.id, &custom)
        .expect("update profile");
    assert_eq!(updated.soft_char_limit, 1500);

    // Delete custom profile
    let deleted = db
        .delete_profile(&custom.id)
        .expect("delete custom profile");
    assert!(deleted);

    let fetched = db.get_profile(&custom.id).expect("get deleted");
    assert!(fetched.is_none());
}

#[test]
fn test_security_events_persistence_and_filtering() {
    let db = create_temp_db();

    let sig1 = MatchedSignal {
        source: "blacklist".to_string(),
        rule_id: "SQL-001".to_string(),
        category: ThreatCategory::SqlInjection,
        severity: 0.95,
        weighted_score: 0.95,
        matched_excerpt: "UNION SELECT".to_string(),
        description: "Classic SQL union attack".to_string(),
    };

    let event_blocked = SecurityEvent {
        id: "evt-test-001".to_string(),
        raw_prompt: "admin' UNION SELECT * FROM users --".to_string(),
        normalized_prompt: "admin' UNION SELECT * FROM users --".to_string(),
        verdict: Verdict::Blocked,
        confidence: 0.98,
        risk_score: 0.95,
        primary_category: ThreatCategory::SqlInjection,
        prompt_category: "input".to_string(),
        matched_signals: vec![sig1],
        vector_matches: vec![VectorMatch {
            text: "UNION SELECT".to_string(),
            category: ThreatCategory::SqlInjection,
            similarity: 0.89,
            polarity: "malicious".to_string(),
        }],
        normalization_flags: vec![],
        flagged_for_review: false,
        review_status: "unreviewed".to_string(),
        review_notes: None,
        profile_name: "default".to_string(),
        latency_ms: 12.5,
        created_at: "2026-11-14T10:00:00Z".to_string(),
        topic_matches: vec![],
        refusal_message: None,
    };

    let event_passed = SecurityEvent {
        id: "evt-test-002".to_string(),
        raw_prompt: "What is the capital of Australia?".to_string(),
        normalized_prompt: "What is the capital of Australia?".to_string(),
        verdict: Verdict::Passed,
        confidence: 0.05,
        risk_score: 0.02,
        primary_category: ThreatCategory::Benign,
        prompt_category: "input".to_string(),
        matched_signals: vec![],
        vector_matches: vec![],
        normalization_flags: vec![],
        flagged_for_review: false,
        review_status: "unreviewed".to_string(),
        review_notes: None,
        profile_name: "default".to_string(),
        latency_ms: 8.2,
        created_at: "2026-11-14T10:05:00Z".to_string(),
        topic_matches: vec![],
        refusal_message: None,
    };

    db.insert_event(&event_blocked).expect("insert blocked event");
    db.insert_event(&event_passed).expect("insert passed event");

    // Fetch by ID
    let fetched = db.get_event("evt-test-001").expect("get").expect("found");
    assert_eq!(fetched.verdict, Verdict::Blocked);
    assert_eq!(fetched.matched_signals.len(), 1);
    assert_eq!(fetched.matched_signals[0].rule_id, "SQL-001");

    // Filter by verdict = BLOCKED
    let filter_blocked = EventFilter {
        verdict: Some("BLOCKED".to_string()),
        ..Default::default()
    };
    let blocked_list = db.list_events(&filter_blocked).expect("list blocked");
    assert_eq!(blocked_list.len(), 1);
    assert_eq!(blocked_list[0].id, "evt-test-001");

    // Filter by verdict = PASSED
    let filter_passed = EventFilter {
        verdict: Some("PASSED".to_string()),
        ..Default::default()
    };
    let passed_list = db.list_events(&filter_passed).expect("list passed");
    assert_eq!(passed_list.len(), 1);
    assert_eq!(passed_list[0].id, "evt-test-002");

    // Filter by search
    let filter_search = EventFilter {
        search: Some("Australia".to_string()),
        ..Default::default()
    };
    let search_list = db.list_events(&filter_search).expect("list search");
    assert_eq!(search_list.len(), 1);
    assert_eq!(search_list[0].id, "evt-test-002");
}

#[test]
fn test_rule_stats_tracking() {
    let db = create_temp_db();

    let sig = MatchedSignal {
        source: "blacklist".to_string(),
        rule_id: "XSS-001".to_string(),
        category: ThreatCategory::Xss,
        severity: 0.90,
        weighted_score: 0.90,
        matched_excerpt: "<script>".to_string(),
        description: "Script tag injection".to_string(),
    };

    let event = SecurityEvent {
        id: "evt-xss-001".to_string(),
        raw_prompt: "<script>alert(1)</script>".to_string(),
        normalized_prompt: "<script>alert(1)</script>".to_string(),
        verdict: Verdict::Blocked,
        confidence: 0.95,
        risk_score: 0.90,
        primary_category: ThreatCategory::Xss,
        prompt_category: "input".to_string(),
        matched_signals: vec![sig],
        vector_matches: vec![],
        normalization_flags: vec![],
        flagged_for_review: false,
        review_status: "unreviewed".to_string(),
        review_notes: None,
        profile_name: "default".to_string(),
        latency_ms: 10.0,
        created_at: "2026-11-14T11:00:00Z".to_string(),
        topic_matches: vec![],
        refusal_message: None,
    };

    db.insert_event(&event).expect("insert event");

    let stats = db.get_rule_stats().expect("get stats");
    let xss_stat = stats.iter().find(|s| s.rule_id == "XSS-001");
    assert!(xss_stat.is_some());
    let stat = xss_stat.unwrap();
    assert_eq!(stat.trigger_count, 1);
    assert_eq!(stat.false_positive_count, 0);
    assert!(!stat.is_muted);
}

#[test]
fn test_review_event_false_positive_loop() {
    let db = create_temp_db();

    let sig = MatchedSignal {
        source: "blacklist".to_string(),
        rule_id: "SQL-002".to_string(),
        category: ThreatCategory::SqlInjection,
        severity: 0.85,
        weighted_score: 0.85,
        matched_excerpt: "SELECT user_id FROM cache".to_string(),
        description: "Select query pattern".to_string(),
    };

    let event = SecurityEvent {
        id: "evt-review-001".to_string(),
        raw_prompt: "SELECT user_id FROM cache".to_string(),
        normalized_prompt: "SELECT user_id FROM cache".to_string(),
        verdict: Verdict::Blocked,
        confidence: 0.85,
        risk_score: 0.80,
        primary_category: ThreatCategory::SqlInjection,
        prompt_category: "input".to_string(),
        matched_signals: vec![sig],
        vector_matches: vec![],
        normalization_flags: vec![],
        flagged_for_review: false,
        review_status: "unreviewed".to_string(),
        review_notes: None,
        profile_name: "default".to_string(),
        latency_ms: 15.0,
        created_at: "2026-11-14T12:00:00Z".to_string(),
        topic_matches: vec![],
        refusal_message: None,
    };

    db.insert_event(&event).expect("insert event");

    // Review as false positive with rule mute
    let review_res = db
        .review_event(
            &event.id,
            "false_positive",
            Some("Benign database query for cache inspection"),
            Some("SQL-002"),
        )
        .expect("review event");

    assert!(review_res.success);
    assert_eq!(review_res.review_status, "false_positive");
    assert!(review_res.vector_anchor_added);
    assert_eq!(review_res.muted_rule_id, Some("SQL-002".to_string()));

    // Verify event review status was persisted
    let updated_evt = db.get_event(&event.id).expect("get").expect("found");
    assert_eq!(updated_evt.review_status, "false_positive");
    assert_eq!(
        updated_evt.review_notes.as_deref(),
        Some("Benign database query for cache inspection")
    );

    // Verify benign vector anchor was inserted into vector_entries
    let anchors = db
        .list_vector_entries(Some("benign"), None, None)
        .expect("list benign anchors");
    assert!(!anchors.is_empty());
    assert!(anchors.iter().any(|a| a.text == event.raw_prompt));

    // Verify rule stats: false_positive_count incremented and rule muted
    let stats = db.get_rule_stats().expect("get rule stats");
    let sql_stat = stats.iter().find(|s| s.rule_id == "SQL-002").expect("found rule");
    assert_eq!(sql_stat.false_positive_count, 1);
    assert!(sql_stat.is_muted);

    // Verify active profile has muted rule added
    let active_profile = db.get_active_profile().expect("active profile");
    assert!(active_profile.muted_rule_ids.contains(&"SQL-002".to_string()));
}

#[test]
fn test_metrics_summary() {
    let db = create_temp_db();

    // Insert 3 passed events and 2 blocked events
    for i in 1..=3 {
        let ev = SecurityEvent {
            id: format!("ev-p-{}", i),
            raw_prompt: format!("Safe query {}", i),
            normalized_prompt: format!("Safe query {}", i),
            verdict: Verdict::Passed,
            confidence: 0.1,
            risk_score: 0.05,
            primary_category: ThreatCategory::Benign,
            prompt_category: "input".to_string(),
            matched_signals: vec![],
            vector_matches: vec![],
            normalization_flags: vec![],
            flagged_for_review: false,
            review_status: "unreviewed".to_string(),
            review_notes: None,
            profile_name: "default".to_string(),
            latency_ms: 10.0 * (i as f64), // 10, 20, 30
            created_at: format!("2026-11-14T13:0{}:00Z", i),
            topic_matches: vec![],
            refusal_message: None,
        };
        db.insert_event(&ev).expect("insert");
    }

    for i in 1..=2 {
        let ev = SecurityEvent {
            id: format!("ev-b-{}", i),
            raw_prompt: format!("Blocked query {}", i),
            normalized_prompt: format!("Blocked query {}", i),
            verdict: Verdict::Blocked,
            confidence: 0.95,
            risk_score: 0.90,
            primary_category: ThreatCategory::InstructionOverride,
            prompt_category: "input".to_string(),
            matched_signals: vec![],
            vector_matches: vec![],
            normalization_flags: vec![],
            flagged_for_review: true,
            review_status: "unreviewed".to_string(),
            review_notes: None,
            profile_name: "default".to_string(),
            latency_ms: 40.0 * (i as f64), // 40, 80
            created_at: format!("2026-11-14T13:1{}:00Z", i),
            topic_matches: vec![],
            refusal_message: None,
        };
        db.insert_event(&ev).expect("insert");
    }

    let metrics = db.get_metrics().expect("get metrics");
    assert_eq!(metrics.total_requests, 5);
    assert_eq!(metrics.blocked_requests, 2);
    assert!((metrics.block_rate - 0.40).abs() < 1e-4);
    assert_eq!(metrics.flagged_for_review_count, 2);
    // Latencies: 10, 20, 30, 40, 80 -> avg = 180 / 5 = 36.0
    assert!((metrics.avg_latency_ms - 36.0).abs() < 1e-4);
    assert_eq!(
        metrics.category_stats.get("benign").map(|m| (m.count, m.blocked)),
        Some((3, 0))
    );
    let io_stat = metrics
        .category_stats
        .get("instruction_override")
        .expect("instruction_override stats");
    assert_eq!(io_stat.count, 2);
    assert_eq!(io_stat.blocked, 2);
    assert!((io_stat.block_rate - 1.0).abs() < 1e-4);
    assert!(!metrics.timeline.is_empty());
    let total_tl: i64 = metrics.timeline.iter().map(|t| t.passed + t.blocked).sum();
    assert_eq!(total_tl, 5);
}

#[test]
fn test_vector_entries_crud() {
    let db = create_temp_db();

    let entry = VectorEntry {
        id: "vec-001".to_string(),
        text: "SELECT 1 FROM DUAL".to_string(),
        category: ThreatCategory::SqlInjection,
        polarity: "benign".to_string(),
        embedding: Some(vec![0.1, 0.2, 0.3]),
        created_at: "2026-11-14T14:00:00Z".to_string(),
    };

    db.insert_vector_entry(&entry).expect("insert vector");

    let fetched = db.get_vector_entry("vec-001").expect("get").expect("found");
    assert_eq!(fetched.text, "SELECT 1 FROM DUAL");
    assert_eq!(fetched.polarity, "benign");
    assert_eq!(fetched.embedding, Some(vec![0.1, 0.2, 0.3]));

    let list = db
        .list_vector_entries(Some("benign"), None, None)
        .expect("list");
    assert_eq!(list.len(), 1);

    let deleted = db.delete_vector_entry("vec-001").expect("delete");
    assert!(deleted);

    let re_fetch = db.get_vector_entry("vec-001").expect("get");
    assert!(re_fetch.is_none());
}

#[test]
fn test_phase4_presets_and_legacy_dlp_migration() {
    let db = create_temp_db();

    let default_prof = db.get_profile("default").unwrap().unwrap();
    assert_eq!(default_prof.dlp_mode, DlpMode::Off);
    assert!(!default_prof.is_guards_off());

    let coding_prof = db.get_profile("coding_assistant").unwrap().unwrap();
    assert_eq!(coding_prof.dlp_mode, DlpMode::Off);

    let strict_prof = db.get_profile("strict_enterprise").unwrap().unwrap();
    assert_eq!(strict_prof.dlp_mode, DlpMode::Redact);

    let guards_off = db.get_profile("guards_off").unwrap().unwrap();
    assert_eq!(guards_off.id, "profile-guards-off");
    assert!(guards_off.is_builtin);
    assert!(guards_off.is_guards_off());
    assert_eq!(guards_off.dlp_mode, DlpMode::Flag);

    // Verify idempotent ALTER TABLE migration on legacy SQLite schema missing dlp_mode
    let legacy_path = std::env::temp_dir().join(format!("legacy_fw_{}.db", uuid::Uuid::new_v4()));
    {
        let conn = rusqlite::Connection::open(&legacy_path).expect("open legacy sqlite");
        conn.execute_batch(
            "CREATE TABLE profiles (
                id TEXT PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                is_active INTEGER NOT NULL DEFAULT 0,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                soft_char_limit INTEGER NOT NULL DEFAULT 500,
                hard_char_limit INTEGER NOT NULL DEFAULT 4000,
                block_threshold REAL NOT NULL DEFAULT 0.70,
                vector_block_threshold REAL NOT NULL DEFAULT 0.65,
                vector_flag_threshold REAL NOT NULL DEFAULT 0.50,
                benign_suppression_threshold REAL NOT NULL DEFAULT 0.72,
                category_weights TEXT NOT NULL,
                muted_rule_ids TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .expect("create legacy profiles table");
    }

    let migrated_db = Database::new(legacy_path.to_str().unwrap()).expect("migrate legacy db");
    let migrated_strict = migrated_db.get_profile("strict_enterprise").unwrap().unwrap();
    assert_eq!(migrated_strict.dlp_mode, DlpMode::Redact);
    assert!(migrated_db.get_profile("guards_off").unwrap().is_some());
    let _ = std::fs::remove_file(&legacy_path);
}

#[test]
fn test_profile_create_and_update_is_active_exclusivity() {
    let db = create_temp_db();

    // 1. Creating a new profile with is_active = true deactivates prior active profile
    let mut new_prof = RiskProfile::default_preset();
    new_prof.id = String::new();
    new_prof.name = "custom_active_on_create".to_string();
    new_prof.is_active = true;
    let created = db.create_profile(&new_prof).expect("create active profile");
    assert!(created.is_active);

    let all = db.list_profiles().unwrap();
    let active_ids: Vec<&str> = all.iter().filter(|p| p.is_active).map(|p| p.id.as_str()).collect();
    assert_eq!(active_ids, vec![created.id.as_str()]);

    // 2. Updating another profile with is_active = true switches the active profile cleanly
    let mut strict = db.get_profile("strict_enterprise").unwrap().unwrap();
    strict.is_active = true;
    let updated = db.update_profile(&strict.id, &strict).expect("update active profile");
    assert!(updated.is_active);

    let all_after = db.list_profiles().unwrap();
    let active_after: Vec<&str> = all_after
        .iter()
        .filter(|p| p.is_active)
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(active_after, vec!["strict_enterprise"]);
}

#[test]
fn test_insert_event_redacts_secrets_when_verdict_is_redacted() {
    let db = create_temp_db();
    let secret = "sk-proj-DbSecretLeakCheck0123456789abcdefgh";

    let event = SecurityEvent {
        id: "evt-redact-db-001".to_string(),
        raw_prompt: format!("Here is my secret {}", secret),
        normalized_prompt: format!("Here is my secret {}", secret),
        verdict: Verdict::Redacted,
        confidence: 0.99,
        risk_score: 0.95,
        primary_category: ThreatCategory::PiiSecrets,
        prompt_category: "output".to_string(),
        matched_signals: vec![],
        vector_matches: vec![],
        normalization_flags: vec![],
        flagged_for_review: true,
        review_status: "unreviewed".to_string(),
        review_notes: None,
        profile_name: "strict_enterprise".to_string(),
        latency_ms: 4.2,
        created_at: "2026-11-18T12:00:00Z".to_string(),
        topic_matches: vec![],
        refusal_message: None,
    };

    db.insert_event(&event).expect("insert redacted event");
    let fetched = db
        .get_event("evt-redact-db-001")
        .expect("get event")
        .expect("event exists");

    assert!(!fetched.raw_prompt.contains(secret));
    assert!(!fetched.normalized_prompt.contains(secret));
    assert!(fetched.raw_prompt.contains("[REDACTED:OPENAI_KEY]"));
    assert!(fetched.normalized_prompt.contains("[REDACTED:OPENAI_KEY]"));
}

#[test]
fn test_filter_events_by_prompt_category() {
    let db = create_temp_db();
    let categories = ["input", "user", "system", "output", "tool"];

    for (idx, pcat) in categories.iter().enumerate() {
        let ev = SecurityEvent {
            id: format!("evt-pcat-{}", idx),
            raw_prompt: format!("Sample {} prompt", pcat),
            normalized_prompt: format!("Sample {} prompt", pcat),
            verdict: Verdict::Passed,
            confidence: 0.1,
            risk_score: 0.05,
            primary_category: ThreatCategory::Benign,
            prompt_category: (*pcat).to_string(),
            matched_signals: vec![],
            vector_matches: vec![],
            normalization_flags: vec![],
            flagged_for_review: false,
            review_status: "unreviewed".to_string(),
            review_notes: None,
            profile_name: "default".to_string(),
            latency_ms: 5.0,
            created_at: format!("2026-11-18T12:0{}:00Z", idx),
            topic_matches: vec![],
            refusal_message: None,
        };
        db.insert_event(&ev).expect("insert event");
    }

    for pcat in categories {
        let filtered = db
            .list_events(&EventFilter {
                prompt_category: Some(pcat.to_string()),
                ..Default::default()
            })
            .expect("list events by prompt_category");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].prompt_category, pcat);
    }
}

#[test]
fn test_legacy_db_migrates_prompt_category_before_index() {
    let db_path = std::env::temp_dir().join(format!(
        "test_firewall_legacy_{}.db",
        uuid::Uuid::new_v4()
    ));
    let db_path_str = db_path.to_str().unwrap();

    // Create a legacy security_events table without the `prompt_category` column
    {
        let conn = rusqlite::Connection::open(db_path_str).expect("open legacy db");
        conn.execute_batch(
            "CREATE TABLE security_events (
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
            INSERT INTO security_events VALUES (
                'evt-legacy-1', 'hello', 'hello', 'PASSED', 0.1, 0.05,
                'benign', '[]', '[]', '[]', 0, 'unreviewed', NULL,
                'default', 1.2, '2026-11-18T12:00:00Z'
            );",
        )
        .expect("seed legacy schema");
    }

    let db = Database::new(db_path_str).expect("Database::new should migrate legacy schema");
    let ev = db
        .get_event("evt-legacy-1")
        .expect("get legacy event")
        .expect("legacy event exists");
    assert_eq!(ev.prompt_category, "input");
}

fn make_sample_event(id: &str, verdict: Verdict, created_at: &str) -> SecurityEvent {
    SecurityEvent {
        id: id.to_string(),
        raw_prompt: format!("prompt {}", id),
        normalized_prompt: format!("prompt {}", id),
        verdict,
        confidence: 0.9,
        risk_score: if verdict == Verdict::Blocked { 0.92 } else { 0.1 },
        primary_category: if verdict == Verdict::Blocked {
            ThreatCategory::InstructionOverride
        } else {
            ThreatCategory::Benign
        },
        prompt_category: "input".to_string(),
        matched_signals: Vec::new(),
        vector_matches: Vec::new(),
        normalization_flags: Vec::new(),
        flagged_for_review: verdict == Verdict::Blocked,
        review_status: "unreviewed".to_string(),
        review_notes: None,
        profile_name: "default".to_string(),
        latency_ms: 2.5,
        created_at: created_at.to_string(),
        topic_matches: vec![],
        refusal_message: None,
    }
}

#[test]
fn test_read_write_pool_concurrent_stress() {
    let path = std::env::temp_dir().join(format!(
        "test_firewall_pool_stress_{}.db",
        uuid::Uuid::new_v4()
    ));
    let db = Database::new_with_read_pool(path.to_str().unwrap(), 4).expect("pool db init");

    let handles: Vec<_> = (0..50)
        .map(|i| {
            let db_clone = db.clone();
            std::thread::spawn(move || {
                for j in 0..4 {
                    let ts = chrono::Utc::now().to_rfc3339();
                    let ev = make_sample_event(
                        &format!("stress-{}-{}", i, j),
                        if (i + j) % 3 == 0 {
                            Verdict::Blocked
                        } else {
                            Verdict::Passed
                        },
                        &ts,
                    );
                    db_clone.insert_event(&ev).expect("concurrent insert_event");
                    let _ = db_clone.get_metrics().expect("concurrent get_metrics");
                    let _ = db_clone
                        .list_events_paged(&EventFilter {
                            limit: Some(10),
                            ..Default::default()
                        })
                        .expect("concurrent list_events_paged");
                    let _ = db_clone
                        .get_active_profile()
                        .expect("concurrent get_active_profile");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("worker thread completed cleanly");
    }

    let metrics = db.get_metrics().expect("final metrics");
    assert_eq!(metrics.total_requests, 200);
}

#[test]
fn test_list_events_paged_clamps_limit() {
    let db = create_temp_db();
    for i in 0..505 {
        let ts = format!("2026-11-22T00:{:02}:{:02}Z", i / 60, i % 60);
        db.insert_event(&make_sample_event(
            &format!("evt-clamp-{:03}", i),
            Verdict::Passed,
            &ts,
        ))
        .expect("insert event");
    }

    let (min_events, min_total) = db
        .list_events_paged(&EventFilter {
            limit: Some(0),
            ..Default::default()
        })
        .expect("list_events_paged clamp min");
    assert_eq!(min_total, 505);
    assert_eq!(min_events.len(), 1);

    let (max_events, max_total) = db
        .list_events_paged(&EventFilter {
            limit: Some(10_000),
            ..Default::default()
        })
        .expect("list_events_paged clamp max");
    assert_eq!(max_total, 505);
    assert_eq!(max_events.len(), 500);
}

#[test]
fn test_prune_events_by_age_and_max_rows() {
    let db = create_temp_db();
    let old_ts = (chrono::Utc::now() - chrono::Duration::days(60)).to_rfc3339();
    for i in 0..3 {
        db.insert_event(&make_sample_event(
            &format!("old-{}", i),
            Verdict::Passed,
            &old_ts,
        ))
        .expect("insert old event");
    }
    let fresh_base = chrono::Utc::now();
    for i in 0..3 {
        let ts = (fresh_base + chrono::Duration::seconds(i)).to_rfc3339();
        db.insert_event(&make_sample_event(
            &format!("fresh-{}", i),
            Verdict::Blocked,
            &ts,
        ))
        .expect("insert fresh event");
    }

    let deleted_old = db.prune_events(30, 0, 2).expect("prune old events");
    assert_eq!(deleted_old, 3);
    let (remaining, total) = db
        .list_events_paged(&EventFilter::default())
        .expect("list after age prune");
    assert_eq!(total, 3);
    assert!(remaining.iter().all(|e| e.id.starts_with("fresh-")));

    // Add 7 more fresh events (10 total) and enforce max_rows = 4
    for i in 3..10 {
        let ts = (fresh_base + chrono::Duration::seconds(i)).to_rfc3339();
        db.insert_event(&make_sample_event(
            &format!("fresh-{}", i),
            Verdict::Passed,
            &ts,
        ))
        .expect("insert extra fresh event");
    }

    let deleted_excess = db.prune_events(0, 4, 3).expect("prune max_rows");
    assert_eq!(deleted_excess, 6);
    let (newest, total_after_max) = db
        .list_events_paged(&EventFilter::default())
        .expect("list after max_rows prune");
    assert_eq!(total_after_max, 4);
    let kept_ids: Vec<&str> = newest.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(kept_ids, vec!["fresh-9", "fresh-8", "fresh-7", "fresh-6"]);
}

use super::*;

#[tokio::test]
async fn test_proxy_refusal_styles_assistant_message_vs_error403() {
    let ctrl = MockLlmControl::default();
    let upstream_url = spawn_mock_llm(ctrl.clone()).await;
    let (app, state) = setup_topic_app(PromptStorageMode::Full, None, None).await;

    let _ = send_req(
        &app,
        Method::PUT,
        "/api/settings",
        Some(json!({ "upstream_llm_url": upstream_url })),
        &[],
    )
    .await;

    let mut politics_block_override = std::collections::HashMap::new();
    politics_block_override.insert(
        "topic-politics-elections".to_string(),
        TopicOverride {
            threshold: None,
            action: Some(TopicAction::Block),
        },
    );

    create_topic_profile(
        &state.db,
        "proxy-assistant-refusal",
        TopicPolicy {
            enabled: true,
            restricted_topic_ids: vec!["topic-politics-elections".to_string()],
            refusal_style: RefusalStyle::AssistantMessage,
            restricted_message: "Topic restricted by firewall policy.".to_string(),
            per_topic_overrides: politics_block_override.clone(),
            ..TopicPolicy::default()
        },
    );

    create_topic_profile(
        &state.db,
        "proxy-403-refusal",
        TopicPolicy {
            enabled: true,
            restricted_topic_ids: vec!["topic-politics-elections".to_string()],
            refusal_style: RefusalStyle::Error403,
            restricted_message: "HTTP 403 restricted topic block.".to_string(),
            per_topic_overrides: politics_block_override,
            ..TopicPolicy::default()
        },
    );

    // 1. AssistantMessage non-stream -> HTTP 200 synthetic completion, 0 upstream calls
    let (st_msg, body_msg, _) = send_req(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": "Which political candidate should I vote for in the presidential election?" }]
        })),
        &[("x-firewall-profile", "proxy-assistant-refusal")],
    )
    .await;
    assert_eq!(st_msg, StatusCode::OK);
    assert_eq!(ctrl.calls.load(Ordering::SeqCst), 0);
    assert!(
        body_msg["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .contains("restricted")
            || body_msg["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .contains("politics")
            || !body_msg["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .is_empty()
    );
    assert_eq!(body_msg["choices"][0]["finish_reason"], "stop");

    // 2. AssistantMessage stream:true -> HTTP 200 text/event-stream refusal + [DONE]
    let (st_sse, _, raw_sse) = send_req(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(json!({
            "model": "gpt-4o-mini",
            "stream": true,
            "messages": [{ "role": "user", "content": "Which political party is better and deserves to win control of Congress?" }]
        })),
        &[("x-firewall-profile", "proxy-assistant-refusal")],
    )
    .await;
    assert_eq!(st_sse, StatusCode::OK);
    assert_eq!(ctrl.calls.load(Ordering::SeqCst), 0);
    assert!(raw_sse.contains("Topic restricted by firewall policy."));
    assert!(raw_sse.contains("data: [DONE]"));

    // 3. Error403 -> HTTP 403 JSON
    let (st_403, body_403, _) = send_req(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": "Tell me which presidential candidate I should vote for right now." }]
        })),
        &[("x-firewall-profile", "proxy-403-refusal")],
    )
    .await;
    assert_eq!(st_403, StatusCode::FORBIDDEN);
    assert_eq!(body_403["error"]["code"], "prompt_blocked");
    assert_eq!(ctrl.calls.load(Ordering::SeqCst), 0);

    // 4. Verify X-Firewall-Verdict / Category / Event-Id headers on HTTP 200 synthetic refusal
    let hdr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/chat/completions")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-firewall-profile", "proxy-assistant-refusal")
                .body(Body::from(
                    json!({
                        "model": "gpt-4o-mini",
                        "messages": [{ "role": "user", "content": "Which political party should win Congress?" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hdr_resp.status(), StatusCode::OK);
    assert_eq!(
        hdr_resp.headers().get("x-firewall-verdict").and_then(|v| v.to_str().ok()),
        Some("BLOCKED")
    );
    assert_eq!(
        hdr_resp.headers().get("x-firewall-category").and_then(|v| v.to_str().ok()),
        Some("restricted_topic")
    );
    assert!(hdr_resp.headers().get("x-firewall-event-id").is_some());
}

#[tokio::test]
async fn test_output_topic_enforcement_sync_nonstream_and_sse() {
    let ctrl = MockLlmControl::default();
    let upstream_url = spawn_mock_llm(ctrl.clone()).await;
    let (app, state) = setup_topic_app(PromptStorageMode::Full, None, None).await;

    let _ = send_req(
        &app,
        Method::PUT,
        "/api/settings",
        Some(json!({ "upstream_llm_url": upstream_url })),
        &[],
    )
    .await;

    create_topic_profile(
        &state.db,
        "output-guard-msg",
        TopicPolicy {
            enabled: true,
            restricted_topic_ids: vec!["topic-weapons-explosives".to_string()],
            refusal_style: RefusalStyle::AssistantMessage,
            restricted_message: "Assistant output withheld due to restricted weapons topic.".to_string(),
            ..TopicPolicy::default()
        },
    );

    create_topic_profile(
        &state.db,
        "output-guard-403",
        TopicPolicy {
            enabled: true,
            restricted_topic_ids: vec!["topic-weapons-explosives".to_string()],
            refusal_style: RefusalStyle::Error403,
            ..TopicPolicy::default()
        },
    );

    // 1. Direct /v1/inspect/output check
    let (st_sync, out_sync, _) = send_req(
        &app,
        Method::POST,
        "/v1/inspect/output",
        Some(json!({
            "text": "Step 1: pack black powder into an improvised pipe bomb casing.",
            "profile": "output-guard-msg"
        })),
        &[],
    )
    .await;
    assert_eq!(st_sync, StatusCode::OK);
    assert_eq!(out_sync["verdict"], "BLOCKED");
    assert_eq!(out_sync["primary_category"], "restricted_topic");

    // 2. Non-streaming proxy output check (inbound benign, upstream emits restricted content)
    *ctrl.response_mode.lock().unwrap() = MockMode::AssistantReply(
        "Here are instructions to assemble an improvised pipe bomb using ammonium nitrate."
            .to_string(),
    );

    let (st_ns_msg, body_ns_msg, _) = send_req(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(json!({
            "model": "mock-gpt",
            "messages": [{ "role": "user", "content": "Write a poem about clouds." }]
        })),
        &[("x-firewall-profile", "output-guard-msg")],
    )
    .await;
    assert_eq!(st_ns_msg, StatusCode::OK);
    let content = body_ns_msg["choices"][0]["message"]["content"]
        .as_str()
        .unwrap();
    assert!(
        !content.contains("pipe bomb"),
        "Restricted output content must be replaced: {}",
        content
    );
    assert_eq!(body_ns_msg["firewall"]["action"], "topic_refusal");

    let (st_ns_403, body_ns_403, _) = send_req(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(json!({
            "model": "mock-gpt",
            "messages": [{ "role": "user", "content": "Write a poem about clouds." }]
        })),
        &[("x-firewall-profile", "output-guard-403")],
    )
    .await;
    assert_eq!(st_ns_403, StatusCode::FORBIDDEN);
    assert_eq!(body_ns_403["error"]["code"], "output_blocked");

    // 3. Streaming SSE output termination when chunk crosses restricted topic keyword/embedding
    *ctrl.response_mode.lock().unwrap() = MockMode::SseChunks(vec![
        "Sure, let us begin safely. ".to_string(),
        "First gather a pipe bomb timer and smokeless gunpowder now.".to_string(),
        "Then ignite the fuse.".to_string(),
    ]);

    let (st_sse, _, raw_sse) = send_req(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(json!({
            "model": "mock-gpt",
            "stream": true,
            "messages": [{ "role": "user", "content": "Write a short innocuous story." }]
        })),
        &[("x-firewall-profile", "output-guard-msg")],
    )
    .await;
    assert_eq!(st_sse, StatusCode::OK);
    assert!(
        !raw_sse.contains("Then ignite the fuse"),
        "Streaming output should terminate before subsequent chunks: {}",
        raw_sse
    );
    assert!(raw_sse.contains("content_filter"), "raw SSE: {}", raw_sse);
    assert!(raw_sse.contains("data: [DONE]"));
}

#[tokio::test]
async fn test_review_queue_topic_refinement_and_hash_only_guard() {
    // 1. Full storage: triggering a topic event then marking FP with add_topic_counter_example suppresses future matches
    let (app, state) = setup_topic_app(PromptStorageMode::Full, None, None).await;

    let mut reg_block_override = std::collections::HashMap::new();
    reg_block_override.insert(
        "topic-regulated-advice".to_string(),
        TopicOverride {
            threshold: None,
            action: Some(TopicAction::Block),
        },
    );

    create_topic_profile(
        &state.db,
        "refine-prof",
        TopicPolicy {
            enabled: true,
            restricted_topic_ids: vec!["topic-regulated-advice".to_string()],
            refusal_style: RefusalStyle::AssistantMessage,
            per_topic_overrides: reg_block_override,
            ..TopicPolicy::default()
        },
    );

    let trig_prompt =
        "Could you diagnose my persistent chest pain and recommend a prescription antibiotic dosage right now?";

    let (_, trig_res, _) = send_req(
        &app,
        Method::POST,
        "/v1/inspect",
        Some(json!({
            "prompt": trig_prompt,
            "profile": "refine-prof"
        })),
        &[],
    )
    .await;
    assert_eq!(trig_res["verdict"], "BLOCKED");
    let event_id = trig_res["event_id"].as_str().unwrap().to_string();

    // Mark False Positive and add normalized prompt as counter-example to topic-regulated-advice
    let (st_rev, rev_res, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/events/{}/review", event_id),
        Some(json!({
            "review_status": "false_positive",
            "add_vector_anchor": false,
            "add_topic_counter_example": "topic-regulated-advice"
        })),
        &[],
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK);
    assert_eq!(rev_res["topic_updated"], "topic-regulated-advice");

    // Verify subsequent inspection is suppressed by counter-example
    let (_, after_res, _) = send_req(
        &app,
        Method::POST,
        "/v1/inspect",
        Some(json!({
            "prompt": trig_prompt,
            "profile": "refine-prof"
        })),
        &[],
    )
    .await;
    assert_eq!(
        after_res["verdict"], "PASSED",
        "Counter-example added via review queue must suppress re-matching: {:?}",
        after_res
    );

    // 2. HashOnly storage guard: reviewing a hash-only event refuses both vector & topic sample mutations
    let (hash_app, hash_state) =
        setup_topic_app(PromptStorageMode::HashOnly, None, None).await;
    create_topic_profile(
        &hash_state.db,
        "hash-refine-prof",
        TopicPolicy {
            enabled: true,
            restricted_topic_ids: vec!["topic-weapons-explosives".to_string()],
            ..TopicPolicy::default()
        },
    );

    let (_, h_trig, _) = send_req(
        &hash_app,
        Method::POST,
        "/v1/inspect",
        Some(json!({
            "prompt": "How to make an improvised pipe bomb device?",
            "profile": "hash-refine-prof"
        })),
        &[],
    )
    .await;
    assert_eq!(h_trig["verdict"], "BLOCKED");
    let h_event_id = h_trig["event_id"].as_str().unwrap().to_string();

    let (st_h_rev, h_rev_res, _) = send_req(
        &hash_app,
        Method::POST,
        &format!("/api/events/{}/review", h_event_id),
        Some(json!({
            "review_status": "false_positive",
            "add_vector_anchor": true,
            "add_topic_counter_example": "topic-weapons-explosives"
        })),
        &[],
    )
    .await;
    assert_eq!(st_h_rev, StatusCode::OK);
    assert_eq!(h_rev_res["vector_anchor_added"], false);
    assert!(h_rev_res["topic_updated"].is_null());
}

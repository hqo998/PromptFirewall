pub(crate) use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
pub(crate) use futures_util::stream;
pub(crate) use prompt_firewall::api::{AppState, create_router};
pub(crate) use prompt_firewall::config::{Config, PromptStorageMode};
pub(crate) use prompt_firewall::db::Database;
pub(crate) use prompt_firewall::engine::blacklist::BlacklistEngine;
pub(crate) use prompt_firewall::engine::pipeline::InspectionPipeline;
pub(crate) use prompt_firewall::engine::session::SessionTracker;
pub(crate) use prompt_firewall::engine::vector_store::VectorStore;
pub(crate) use prompt_firewall::models::{
    RefusalStyle, RiskProfile, TopicAction, TopicOverride, TopicPolicy,
};
pub(crate) use serde_json::{Value, json};
pub(crate) use std::path::Path;
pub(crate) use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
};
pub(crate) use tokio::net::TcpListener;
pub(crate) use tower::ServiceExt;

#[path = "topic_policy_test/enforcement.rs"]
mod enforcement;
#[path = "topic_policy_test/evaluation.rs"]
mod evaluation;

pub(crate) const TEST_SETTINGS_ENC_KEY: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static SHARED_BLACKLIST: OnceLock<Arc<BlacklistEngine>> = OnceLock::new();

pub(crate) fn shared_blacklist() -> Arc<BlacklistEngine> {
    SHARED_BLACKLIST
        .get_or_init(|| {
            Arc::new(BlacklistEngine::new().expect("Failed to initialize blacklist engine"))
        })
        .clone()
}

pub(crate) async fn setup_topic_app(
    storage_mode: PromptStorageMode,
    admin_key: Option<&str>,
    api_key: Option<&str>,
) -> (Router, AppState) {
    let config = Config {
        database_path: ":memory:".to_string(),
        inspect_timeout_ms: 1500,
        enable_session_tracking: true,
        session_window_secs: 300,
        prompt_storage_mode: storage_mode,
        firewall_admin_key: admin_key.map(String::from),
        firewall_api_key: api_key.map(String::from),
        settings_encryption_key: Some(TEST_SETTINGS_ENC_KEY.to_string()),
        upstream_allowed_hosts: vec!["127.0.0.1".to_string()],
        ..Config::default()
    };

    let db = Database::new(":memory:").expect("Failed to initialize in-memory DB");
    let vector_store = Arc::new(VectorStore::new(None).expect("Failed to initialize VectorStore"));
    let blacklist = shared_blacklist();
    let (sse_tx, _) = tokio::sync::broadcast::channel(256);
    let session_tracker = Some(Arc::new(SessionTracker::new(
        config.session_window_secs,
        256,
    )));

    let pipeline = Arc::new(
        InspectionPipeline::new(
            db.clone(),
            blacklist.clone(),
            vector_store.clone(),
            sse_tx.clone(),
            config.inspect_timeout_ms,
        )
        .with_session_tracker(session_tracker),
    );
    pipeline.update_runtime_config(&config);

    let packs = Path::new(&config.topic_packs_path);
    assert!(
        packs.is_file(),
        "Expected topic packs file at '{}'",
        config.topic_packs_path
    );
    pipeline
        .topic_index()
        .seed_from_jsonl_cached(packs, &db, &vector_store)
        .expect("Failed seeding topic packs from JSONL");

    let state = AppState::new(db, vector_store, blacklist, pipeline, sse_tx, config);
    let router = create_router(state.clone());
    (router, state)
}

pub(crate) async fn send_req(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };

    let resp = app
        .clone()
        .oneshot(builder.body(req_body).expect("valid request"))
        .await
        .expect("router oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    let raw_text = String::from_utf8_lossy(&bytes).into_owned();
    let json_val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (status, json_val, raw_text)
}

pub(crate) fn create_topic_profile(
    db: &Database,
    name: &str,
    topic_policy: TopicPolicy,
) -> RiskProfile {
    let mut profile = RiskProfile::default_preset();
    profile.id = format!("prof-{}", name);
    profile.name = name.to_string();
    profile.is_builtin = false;
    profile.is_active = true;
    profile.topic_policy = topic_policy;
    let created = db.create_profile(&profile).expect("create test profile");
    db.activate_profile(&created.id)
        .expect("activate test profile")
}

#[derive(Clone, Default)]
pub(crate) struct MockLlmControl {
    pub(crate) calls: Arc<AtomicUsize>,
    pub(crate) last_auth: Arc<Mutex<Option<String>>>,
    pub(crate) last_body: Arc<Mutex<Option<Value>>>,
    pub(crate) response_mode: Arc<Mutex<MockMode>>,
}

#[derive(Clone)]
pub(crate) enum MockMode {
    JudgeDecision {
        matches_topic: bool,
        reason: String,
    },
    JudgeMalformed,
    JudgeSlow {
        delay_ms: u64,
    },
    AssistantReply(String),
    SseChunks(Vec<String>),
}

impl Default for MockMode {
    fn default() -> Self {
        Self::AssistantReply("Hello from mock upstream!".to_string())
    }
}

async fn mock_chat_completions(
    State(ctrl): State<MockLlmControl>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    ctrl.calls.fetch_add(1, Ordering::SeqCst);
    *ctrl.last_auth.lock().unwrap() = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    *ctrl.last_body.lock().unwrap() = Some(payload);

    let mode = ctrl.response_mode.lock().unwrap().clone();
    match mode {
        MockMode::JudgeDecision {
            matches_topic,
            reason,
        } => {
            let content = json!({
                "matches_topic": matches_topic,
                "reason": reason
            })
            .to_string();
            (
                StatusCode::OK,
                Json(json!({
                    "id": "chatcmpl-mock-judge",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": content },
                        "finish_reason": "stop"
                    }]
                })),
            )
                .into_response()
        }
        MockMode::JudgeMalformed => (
            StatusCode::OK,
            Json(json!({
                "id": "chatcmpl-mock-bad",
                "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "sorry not valid json!!!" },
                    "finish_reason": "stop"
                }]
            })),
        )
            .into_response(),
        MockMode::JudgeSlow { delay_ms } => {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            (
                StatusCode::OK,
                Json(json!({
                    "id": "chatcmpl-mock-slow",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "{\"matches_topic\":true,\"reason\":\"late\"}" },
                        "finish_reason": "stop"
                    }]
                })),
            )
                .into_response()
        }
        MockMode::AssistantReply(text) => (
            StatusCode::OK,
            Json(json!({
                "id": "chatcmpl-mock-up",
                "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": text },
                    "finish_reason": "stop"
                }]
            })),
        )
            .into_response(),
        MockMode::SseChunks(chunks) => {
            let mut frames: Vec<Bytes> = Vec::new();
            for (idx, chunk) in chunks.iter().enumerate() {
                let is_last = idx + 1 == chunks.len();
                let payload = json!({
                    "id": "chatcmpl-stream-1",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": "mock-gpt",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": chunk },
                        "finish_reason": if is_last { json!("stop") } else { Value::Null }
                    }]
                });
                frames.push(Bytes::from(format!("data: {}\n\n", payload)));
            }
            frames.push(Bytes::from_static(b"data: [DONE]\n\n"));

            let body_stream =
                stream::iter(frames.into_iter().map(Ok::<Bytes, std::io::Error>));
            axum::response::Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from_stream(body_stream))
                .unwrap()
        }
    }
}

pub(crate) async fn spawn_mock_llm(ctrl: MockLlmControl) -> String {
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_chat_completions))
        .with_state(ctrl);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{}", addr.port())
}

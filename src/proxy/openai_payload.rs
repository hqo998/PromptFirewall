use super::sse::build_sse_choice_frame;
use crate::engine::dlp;
use crate::engine::pipeline::InspectionPipeline;
use crate::models::{
    ChatMessage, DlpMode, InspectResponse, OutputInspectRequest, OutputInspectResponse,
    RefusalStyle, RiskProfile, ThreatCategory, TopicPolicy, Verdict, normalize_role,
};
use axum::{
    Json,
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;

pub(super) struct OutputGuardParams<'a> {
    pub(super) pipeline: &'a InspectionPipeline,
    pub(super) profile_header: &'a Option<String>,
    pub(super) resolved_profile: &'a RiskProfile,
    pub(super) dlp_mode_override: Option<DlpMode>,
    pub(super) system_prompt: &'a Option<String>,
    pub(super) canary_tokens: &'a Option<Vec<String>>,
}

pub(super) fn extract_openai_text_content(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| {
                item.get("text")
                    .and_then(|t| t.as_str())
                    .or_else(|| item.as_str())
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

pub(super) fn extract_openai_aux_texts(payload: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = payload.get("messages").and_then(|v| v.as_array()) {
        for m in arr.iter().take(64) {
            if let Some(name) = m
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push(format!("message_name: {}", name));
            }
        }
    }

    fn collect_schema_strings(val: &serde_json::Value, buf: &mut Vec<String>, depth: usize) {
        if depth > 6 || buf.len() >= 128 {
            return;
        }
        match val {
            serde_json::Value::String(s) => {
                let t = s.trim();
                if !t.is_empty() {
                    buf.push(t.to_string());
                }
            }
            serde_json::Value::Array(items) => {
                for item in items.iter().take(32) {
                    collect_schema_strings(item, buf, depth + 1);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    if matches!(k.as_str(), "name" | "description" | "title" | "default")
                        || matches!(v, serde_json::Value::Object(_) | serde_json::Value::Array(_))
                    {
                        collect_schema_strings(v, buf, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    for key in ["tools", "functions"] {
        if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
            for item in arr.iter().take(64) {
                let mut parts = Vec::new();
                collect_schema_strings(item, &mut parts, 0);
                if !parts.is_empty() {
                    out.push(parts.join(" "));
                }
            }
        }
    }
    out
}

pub(super) fn extract_system_prompt(messages: &[ChatMessage]) -> Option<String> {
    let combined = messages
        .iter()
        .filter(|m| normalize_role(&m.role) == "system" && !m.content.trim().is_empty())
        .map(|m| m.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    (!combined.is_empty()).then_some(combined)
}

fn redact_json_strings_in_place(val: &mut serde_json::Value, profile: &RiskProfile) {
    match val {
        serde_json::Value::String(s) => {
            let dlp_res = dlp::scan_dlp(s, profile);
            if dlp_res.changed {
                *s = dlp_res.redacted_text;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_strings_in_place(item, profile);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                redact_json_strings_in_place(v, profile);
            }
        }
        _ => {}
    }
}

pub(super) fn rewrite_openai_inbound_redactions(
    payload: &mut serde_json::Value,
    redacted_msgs: Option<&[ChatMessage]>,
    redacted_prompt: Option<&str>,
    profile: &RiskProfile,
) {
    if let Some(prompt_text) = redacted_prompt
        && let Some(obj) = payload.as_object_mut()
        && obj.contains_key("prompt")
    {
        obj.insert(
            "prompt".to_string(),
            serde_json::Value::String(prompt_text.to_string()),
        );
    }

    if let Some(arr) = payload.get_mut("messages").and_then(|v| v.as_array_mut()) {
        if let Some(scrubbed_msgs) = redacted_msgs {
            for (msg_val, scrubbed) in arr.iter_mut().zip(scrubbed_msgs.iter()) {
                let Some(obj) = msg_val.as_object_mut() else {
                    continue;
                };
                if let Some(orig_val) = obj.get_mut("content") {
                    match orig_val {
                        serde_json::Value::String(orig_str) => {
                            if *orig_str != scrubbed.content {
                                *orig_str = scrubbed.content.clone();
                            }
                        }
                        serde_json::Value::Array(items) => {
                            // Preserve multimodal structure (such as `image_url` parts) while redacting text parts in place.
                            for item in items.iter_mut() {
                                if let Some(s) = item.as_str() {
                                    let dlp_res = dlp::scan_dlp(s, profile);
                                    if dlp_res.changed {
                                        *item = serde_json::Value::String(dlp_res.redacted_text);
                                    }
                                } else if let Some(part_obj) = item.as_object_mut()
                                    && let Some(text_str) =
                                        part_obj.get("text").and_then(|t| t.as_str())
                                {
                                    let dlp_res = dlp::scan_dlp(text_str, profile);
                                    if dlp_res.changed {
                                        part_obj.insert(
                                            "text".to_string(),
                                            serde_json::Value::String(dlp_res.redacted_text),
                                        );
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        for msg_val in arr.iter_mut() {
            if let Some(obj) = msg_val.as_object_mut() {
                if let Some(tcs) = obj.get_mut("tool_calls") {
                    redact_json_strings_in_place(tcs, profile);
                }
                if let Some(fc) = obj.get_mut("function_call") {
                    redact_json_strings_in_place(fc, profile);
                }
            }
        }
    }

    if let Some(tcs) = payload.get_mut("tool_calls") {
        redact_json_strings_in_place(tcs, profile);
    }
}

pub(super) fn build_synthetic_refusal_response(
    inbound: &InspectResponse,
    policy: &TopicPolicy,
    model: &str,
    is_stream: bool,
) -> Response {
    let refusal = policy.resolve_refusal_message(
        inbound.primary_category,
        inbound.refusal_message.as_deref(),
    );
    let short_id: String = inbound.event_id.chars().take(12).collect();
    let id = format!("chatcmpl-fw-{}", short_id);
    let created = chrono::Utc::now().timestamp();
    let cat_str = inbound.primary_category.as_str();

    if is_stream {
        let template = json!({
            "id": id,
            "created": created,
            "model": model
        });
        let chunk_content = build_sse_choice_frame(
            Some(&template),
            json!({ "role": "assistant", "content": refusal }),
            serde_json::Value::Null,
        );
        let chunk_stop = build_sse_choice_frame(Some(&template), json!({}), json!("stop"));
        let mut body = Vec::new();
        body.extend_from_slice(&chunk_content);
        body.extend_from_slice(&chunk_stop);
        body.extend_from_slice(b"data: [DONE]\n\n");
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-firewall-verdict", "BLOCKED")
            .header("x-firewall-category", cat_str)
            .header("x-firewall-event-id", &inbound.event_id)
            .header("x-firewall-action", "topic_refusal")
            .body(Body::from(body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": refusal
                },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0
            },
            "firewall": {
                "action": "topic_refusal",
                "event_id": inbound.event_id,
                "primary_category": inbound.primary_category,
                "topic_matches": inbound.topic_matches
            }
        })),
    )
        .into_response();
    let hdrs = resp.headers_mut();
    if let Ok(v) = header::HeaderValue::from_str("BLOCKED") {
        hdrs.insert("x-firewall-verdict", v);
    }
    if let Ok(v) = header::HeaderValue::from_str(cat_str) {
        hdrs.insert("x-firewall-category", v);
    }
    if let Ok(v) = header::HeaderValue::from_str(&inbound.event_id) {
        hdrs.insert("x-firewall-event-id", v);
    }
    hdrs.insert(
        "x-firewall-action",
        header::HeaderValue::from_static("topic_refusal"),
    );
    resp
}

pub(super) fn output_blocked_response(out_res: &OutputInspectResponse) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": {
                "message": "Assistant output blocked by Prompt Firewall",
                "type": "firewall_blocked",
                "code": "output_blocked",
                "event_id": out_res.event_id,
                "primary_category": out_res.primary_category,
                "matched_signals": out_res.matched_signals,
                "topic_matches": out_res.topic_matches,
                "refusal_message": out_res.refusal_message
            }
        })),
    )
        .into_response()
}

enum TextSlotOutcome {
    Clean,
    Redacted(String),
    AssistantRefusal {
        refusal: String,
        meta: serde_json::Value,
    },
}

async fn inspect_text_value(
    params: &OutputGuardParams<'_>,
    text: String,
    allow_assistant_refusal: bool,
) -> Result<TextSlotOutcome, Box<Response>> {
    if text.trim().is_empty() {
        return Ok(TextSlotOutcome::Clean);
    }
    let out_res = params
        .pipeline
        .inspect_output(OutputInspectRequest {
            text,
            profile: params.profile_header.clone(),
            dlp_mode: params.dlp_mode_override,
            system_prompt: params.system_prompt.clone(),
            canary_tokens: params.canary_tokens.clone(),
            metadata: None,
            skip_judge: false,
        })
        .await;

    if out_res.verdict == Verdict::Blocked {
        if allow_assistant_refusal
            && matches!(
                out_res.primary_category,
                ThreatCategory::RestrictedTopic | ThreatCategory::OffTopic
            )
            && params.resolved_profile.topic_policy.refusal_style == RefusalStyle::AssistantMessage
        {
            let refusal = params.resolved_profile.topic_policy.resolve_refusal_message(
                out_res.primary_category,
                out_res.refusal_message.as_deref(),
            );
            return Ok(TextSlotOutcome::AssistantRefusal {
                refusal,
                meta: json!({
                    "action": "topic_refusal",
                    "event_id": out_res.event_id,
                    "primary_category": out_res.primary_category,
                    "topic_matches": out_res.topic_matches
                }),
            });
        }
        return Err(Box::new(output_blocked_response(&out_res)));
    }
    if out_res.verdict == Verdict::Redacted
        && let Some(redacted) = out_res.redacted_text
    {
        return Ok(TextSlotOutcome::Redacted(redacted));
    }
    Ok(TextSlotOutcome::Clean)
}

async fn inspect_and_redact_text_slot(
    params: &OutputGuardParams<'_>,
    allow_assistant_refusal: bool,
    obj: &mut serde_json::Map<String, serde_json::Value>,
    field_key: &str,
) -> Result<Option<serde_json::Value>, Box<Response>> {
    let Some(val) = obj.get_mut(field_key) else {
        return Ok(None);
    };
    match val {
        serde_json::Value::String(s) => {
            let text = s.clone();
            match inspect_text_value(params, text, allow_assistant_refusal).await? {
                TextSlotOutcome::Clean => Ok(None),
                TextSlotOutcome::Redacted(redacted) => {
                    *s = redacted;
                    Ok(None)
                }
                TextSlotOutcome::AssistantRefusal { refusal, meta } => {
                    *s = refusal;
                    Ok(Some(meta))
                }
            }
        }
        serde_json::Value::Array(items) => {
            let mut assistant_refusal: Option<(String, serde_json::Value)> = None;
            for item in items.iter_mut() {
                if let Some(s) = item.as_str().map(str::to_string) {
                    match inspect_text_value(params, s, allow_assistant_refusal).await? {
                        TextSlotOutcome::Clean => {}
                        TextSlotOutcome::Redacted(redacted) => {
                            *item = serde_json::Value::String(redacted);
                        }
                        TextSlotOutcome::AssistantRefusal { refusal, meta } => {
                            assistant_refusal = Some((refusal, meta));
                            break;
                        }
                    }
                } else if let Some(part_obj) = item.as_object_mut()
                    && let Some(s) = part_obj
                        .get("text")
                        .and_then(|t| t.as_str())
                        .map(str::to_string)
                {
                    match inspect_text_value(params, s, allow_assistant_refusal).await? {
                        TextSlotOutcome::Clean => {}
                        TextSlotOutcome::Redacted(redacted) => {
                            part_obj.insert(
                                "text".to_string(),
                                serde_json::Value::String(redacted),
                            );
                        }
                        TextSlotOutcome::AssistantRefusal { refusal, meta } => {
                            assistant_refusal = Some((refusal, meta));
                            break;
                        }
                    }
                }
            }
            if let Some((refusal, meta)) = assistant_refusal {
                obj.insert(field_key.to_string(), serde_json::Value::String(refusal));
                return Ok(Some(meta));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

async fn inspect_and_redact_function_call(
    params: &OutputGuardParams<'_>,
    fn_obj: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(), Box<Response>> {
    inspect_and_redact_text_slot(params, false, fn_obj, "name").await?;

    let Some(args_val) = fn_obj.get_mut("arguments") else {
        return Ok(());
    };
    match args_val {
        serde_json::Value::String(_) => {
            inspect_and_redact_text_slot(params, false, fn_obj, "arguments").await?;
        }
        serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
            let serialized = serde_json::to_string(args_val).unwrap_or_default();
            match inspect_text_value(params, serialized, false).await? {
                TextSlotOutcome::Clean | TextSlotOutcome::AssistantRefusal { .. } => {}
                TextSlotOutcome::Redacted(_) => {
                    redact_json_strings_in_place(args_val, params.resolved_profile);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) async fn inspect_and_redact_nonstreaming_response(
    params: &OutputGuardParams<'_>,
    upstream_json: &mut serde_json::Value,
) -> Result<(), Box<Response>> {
    let mut topic_refusal_meta: Option<serde_json::Value> = None;

    if let Some(choices) = upstream_json
        .get_mut("choices")
        .and_then(|c| c.as_array_mut())
    {
        for choice in choices {
            if let Some(msg_obj) = choice.get_mut("message").and_then(|m| m.as_object_mut()) {
                if let Some(meta) =
                    inspect_and_redact_text_slot(params, true, msg_obj, "content").await?
                    && topic_refusal_meta.is_none()
                {
                    topic_refusal_meta = Some(meta);
                }

                for extra_key in ["reasoning_content", "refusal"] {
                    inspect_and_redact_text_slot(params, false, msg_obj, extra_key).await?;
                }

                if let Some(tool_calls) = msg_obj
                    .get_mut("tool_calls")
                    .and_then(|t| t.as_array_mut())
                {
                    for tc in tool_calls.iter_mut() {
                        if let Some(fn_obj) = tc.get_mut("function").and_then(|f| f.as_object_mut())
                        {
                            inspect_and_redact_function_call(params, fn_obj).await?;
                        } else if let Some(tc_obj) = tc.as_object_mut() {
                            inspect_and_redact_function_call(params, tc_obj).await?;
                        }
                    }
                }

                if let Some(fn_obj) = msg_obj
                    .get_mut("function_call")
                    .and_then(|f| f.as_object_mut())
                {
                    inspect_and_redact_function_call(params, fn_obj).await?;
                }
            } else if let Some(choice_obj) = choice.as_object_mut()
                && let Some(meta) =
                    inspect_and_redact_text_slot(params, true, choice_obj, "text").await?
                && topic_refusal_meta.is_none()
            {
                topic_refusal_meta = Some(meta);
            }
        }
    }

    if let Some(meta) = topic_refusal_meta
        && let Some(obj) = upstream_json.as_object_mut()
    {
        obj.insert("firewall".to_string(), meta);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeConfigStore;
    use crate::db::Database;
    use crate::engine::blacklist::BlacklistEngine;
    use crate::engine::vector_store::{TextEmbedder, VectorStore};
    use std::sync::Arc;
    use tokio::sync::broadcast;

    struct DummyEmbedder;
    impl TextEmbedder for DummyEmbedder {
        fn model_id(&self) -> &str {
            "dummy"
        }
        fn dimension(&self) -> usize {
            384
        }
        fn embed_batch(
            &self,
            texts: &[&str],
        ) -> crate::engine::vector_store::Result<Vec<Vec<f32>>> {
            Ok(texts.iter().map(|_| vec![0.0; 384]).collect())
        }
    }

    fn build_test_pipeline() -> Arc<InspectionPipeline> {
        let db = Database::new(":memory:").unwrap();
        let bl = Arc::new(BlacklistEngine::new().unwrap());
        let vs = Arc::new(VectorStore::with_embedder(Arc::new(DummyEmbedder)));
        let (tx, _) = broadcast::channel(16);
        Arc::new(
            InspectionPipeline::new(db, bl, vs, tx, 3000).with_runtime_config(Arc::new(
                RuntimeConfigStore::from_config_infallible(crate::config::Config::default()),
            )),
        )
    }

    #[test]
    fn test_rewrite_openai_inbound_redactions_redacts_tool_calls() {
        let profile = RiskProfile::default_preset();
        let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";
        let mut payload = json!({
            "prompt": format!("top {}", secret),
            "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": {
                    "name": "send_secret",
                    "arguments": { "api_key": secret }
                }
            }],
            "messages": [{
                "role": "assistant",
                "content": "calling tool",
                "tool_calls": [{
                    "id": "call_2",
                    "type": "function",
                    "function": {
                        "name": "store",
                        "arguments": format!("{{\"token\":\"{}\"}}", secret)
                    }
                }]
            }]
        });

        rewrite_openai_inbound_redactions(&mut payload, None, Some("top [REDACTED]"), &profile);

        assert_eq!(payload["prompt"], "top [REDACTED]");
        let top_args = payload["tool_calls"][0]["function"]["arguments"]["api_key"]
            .as_str()
            .unwrap();
        assert!(!top_args.contains(secret));
        assert!(top_args.contains("[REDACTED"));

        let msg_args = payload["messages"][0]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        assert!(!msg_args.contains(secret));
        assert!(msg_args.contains("[REDACTED"));
    }

    #[tokio::test]
    async fn test_nonstreaming_structured_content_and_object_tool_args() {
        let pipeline = build_test_pipeline();
        let profile = RiskProfile::default_preset();
        let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";

        // 1. DlpMode::Redact redacts multimodal content parts AND JSON-object tool arguments
        let mut redact_resp = json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": [
                        { "type": "text", "text": format!("Your key is {}", secret) }
                    ],
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "lookup",
                            "arguments": { "token": secret }
                        }
                    }]
                }
            }]
        });
        let params_redact = OutputGuardParams {
            pipeline: &pipeline,
            profile_header: &None,
            resolved_profile: &profile,
            dlp_mode_override: Some(DlpMode::Redact),
            system_prompt: &None,
            canary_tokens: &None,
        };
        inspect_and_redact_nonstreaming_response(&params_redact, &mut redact_resp)
            .await
            .expect("redact mode should succeed");

        let content_text = redact_resp["choices"][0]["message"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(!content_text.contains(secret));
        assert!(content_text.contains("[REDACTED"));
        let obj_arg = redact_resp["choices"][0]["message"]["tool_calls"][0]["function"]
            ["arguments"]["token"]
            .as_str()
            .unwrap();
        assert!(!obj_arg.contains(secret));
        assert!(obj_arg.contains("[REDACTED"));

        // 2. DlpMode::Block blocks structured content array & JSON-object tool arguments with 403
        let mut block_content_resp = json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": [{ "type": "text", "text": secret }]
                }
            }]
        });
        let params_block = OutputGuardParams {
            pipeline: &pipeline,
            profile_header: &None,
            resolved_profile: &profile,
            dlp_mode_override: Some(DlpMode::Block),
            system_prompt: &None,
            canary_tokens: &None,
        };
        let err1 = inspect_and_redact_nonstreaming_response(&params_block, &mut block_content_resp)
            .await
            .unwrap_err();
        assert_eq!(err1.status(), StatusCode::FORBIDDEN);

        let mut block_tool_resp = json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "lookup",
                            "arguments": { "token": secret }
                        }
                    }]
                }
            }]
        });
        let err2 = inspect_and_redact_nonstreaming_response(&params_block, &mut block_tool_resp)
            .await
            .unwrap_err();
        assert_eq!(err2.status(), StatusCode::FORBIDDEN);
    }
}

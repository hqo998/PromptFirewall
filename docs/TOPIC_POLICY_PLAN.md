# Feature Plan: Topic Policies (Allowlists & Blocklists)

> [!NOTE]
> **Status: DONE — Implemented & Verified (`2026-11-23`).**
> Implemented across Phases 0–5 on top of `HEAD` (`512766d`) and integrated with split-plane auth, SSRF validation, `SecretBox` DB encryption, `PromptStorageMode`, SQLite read/write pool, O(1) category rollups, `SessionTracker` escalation, streaming `tool_calls` guard, and the "Control Tower" UI (`docs/DESIGN.md`). See the completed checklist in [TODO.md](../TODO.md).

> [!IMPORTANT]
> **Decisions & Review Refinements (2026-11-18, preserved):**
> 1. Every topic block (off-topic **and** restricted) gets a **friendly assistant reply** by default (`RefusalStyle::AssistantMessage`), configurable per profile.
> 2. One **shared topic library**; each profile chooses which topics apply to it.
> 3. **Output enforcement** (checking the AI's replies, both non-streaming and streaming) is part of the first build.
> 4. The proposed built-in topic packs are approved and seeded idempotently (`INSERT OR IGNORE`) so in-place admin edits and review-queue counter-examples survive restarts.
> 5. An **LLM judge** is included to review borderline matches and **prevent false flags**, running in a separate timeout phase after the 500 ms core SLA but before event persistence/SSE broadcast.

Let admins control **what subjects** the AI may discuss, separately from **attack detection** (injection, SQLi, and so on, which already exists).

- **Allowlist mode** — a customer-support bot only answers questions about orders, billing, shipping, returns and accounts. Everything else is *off-topic*.
- **Blocklist mode** — a general assistant may discuss anything *except* restricted topics (weapons and explosives, malware creation, self-harm methods, and so on).
- **Both at once** — allowlist for scope, plus a blocklist that always applies (for example, "support topics only, and never mention competitors").

---

## 1. How it fits the current architecture

The existing pipeline (`src/engine/pipeline.rs`) and hardened appliance layers already provide the primitives this feature reuses:

| Existing piece | Reused for |
|---|---|
| `RiskProfile` (per-app settings, selected with `X-Firewall-Profile`) | Each profile chooses its own topics and `TopicPolicy` from the shared library |
| Multi-pass normalizer (`CpuStageOutput`) | Topics are matched on de-obfuscated text (`per_msg_norm_texts`), so `b0mb`, homoglyphs and base64 tricks are decoded first |
| FastEmbed MiniLM + LRU `EmbeddingCache` (2048 entries) + `chunk_text(t, 280, 80, 20)` | Step 8 populates `VectorStore`'s LRU cache; `generate_embeddings_batch` L2-normalizes cached vectors so `TopicIndex` calls `vector_store.get_or_embed_batch(&chunks)` for $O(1)$ cache hits and runs `dot_product_normalized` (target < 2 ms) |
| SQLite `seed_embedding_cache` + read/write pool (`src/db.rs`) | Built-in `data/topic_packs.jsonl` embeddings use `db.get_seed_embeddings` / `put_seed_embeddings` on boot; topic reads use `lock_reader()` (`PRAGMA query_only = ON`) and mutations use `lock_writer()` (`TransactionBehavior::Immediate`) |
| Dual-polarity matching (attack vs. benign anchors) | Topics get **examples** and **counter-examples** (for example, "bath bomb recipe" and "the movie bombed") |
| `MatchedSignal` + `muted_rule_ids` + `rule_stats` + `metrics_category_totals` | Standardized rule IDs (`TOP-RES-<SLUG>` and `TOP-OFF-SCOPE`) and `ThreatCategory::{RestrictedTopic, OffTopic}` plug directly into muting, `rule_stats`, O(1) category rollups, SSE, the event drawer, and the review loop |
| `PromptStorageMode` + `SessionTracker` + `Telemetry` | Phase C runs `format_stored_prompt_pair`, records turns in `SessionTracker` (excluding `OffTopic`-only refusals from probing escalation), updates `Telemetry`, and calls `persist_and_broadcast` once |
| SSRF (`src/ssrf.rs`) + `SecretBox` (`src/crypto.rs`) + `dlp::scan_dlp` | Judge URLs validate against `validate_upstream_url`, `topic_judge_api_key` encrypts at rest via `SecretBox`, and candidate text is DLP-scrubbed before calling the judge |
| Split-plane auth (`admin_auth_middleware` in `src/api.rs`) | `/api/topics/*` and `POST /api/settings/test-judge` mount under `admin_routes` |
| Streaming output guard (`SseProxyState` + `stream::unfold` in `src/proxy.rs`) | Extended with synchronous `RegexSet` keyword checks inside `process_sse_line` and async `spawn_blocking` semantic checks inside `stream::unfold` at sentence boundaries |

### Two-Phase Inspection Execution Flow

Currently `InspectionPipeline::inspect_inner` (`src/engine/pipeline.rs`) runs Steps 1–10 (including `format_stored_prompt_pair`, `SessionTracker::record_turn_with_event`, `Telemetry`, and `persist_and_broadcast`) inside the 500 ms `tokio::time::timeout`. To avoid tripping the fail-closed 500 ms SLA when invoking an external judge while still persisting and broadcasting every event **exactly once**, `inspect` is split into three sequential steps:

```mermaid
flowchart TD
    subgraph PhaseA["Phase A: Core Inspection (500 ms Fail-Closed SLA)"]
        A1["1-7. CpuStageOutput: Normalize, Length, Blacklist"] --> A2["8. Vector search (chunk_text 280/80/20)<br/>populates L2-normalized VectorStore LRU cache"]
        A2 --> A3["8.5 NEW: TopicIndex evaluate_input<br/>RegexSet keywords + cached chunk embeddings"]
        A3 --> A4["9-9.7 Risk fusion, Stage 3 Classifier, SessionTracker evaluate, DLP"]
    end
    PhaseA -->|Returns PhaseAOutcome<br/>no DB write or SSE yet| J{"Borderline topic match<br/>AND no attack signals<br/>AND judge_enabled<br/>AND !skip_judge?"}
    subgraph PhaseB["Phase B: Optional LLM Judge (topic_judge_timeout_ms = 1500 ms)"]
        B1["SSRF validate + strict DLP-scrubbed text -> Judge LLM<br/>(LRU cached; falls back to Flag on timeout/SSRF/error)"]
    end
    J -- yes --> B1
    J -- no --> C1
    B1 --> C1
    subgraph PhaseC["Phase C: Finalize, Track & Broadcast Once"]
        C1["Apply TopicPolicy verdict override & refusal_message"] --> C2["format_stored_prompt_pair (Full / Redacted / HashOnly)<br/>+ SessionTracker record_turn (skip escalation on OffTopic-only)"]
        C2 --> C3["Telemetry + SQLite insert_event + SSE broadcast once"]
    end
```

---

## 2. Data model

### 2.1 Topic (shared library item)

```rust
pub struct Topic {
    pub id: String,                      // "topic-weapons-explosives"
    pub slug: String,                    // "WEAPONS-EXPLOSIVES" -> rule_id "TOP-RES-WEAPONS-EXPLOSIVES"
    pub name: String,                    // "Weapons & Explosives"
    pub kind: TopicKind,                 // Restricted | Allowed
    pub description: String,             // also embedded as an example, and sent to the judge
    pub examples: Vec<String>,           // positive semantic anchors (5–30 recommended)
    pub counter_examples: Vec<String>,   // near-misses that must NOT match
    pub keywords: Vec<String>,           // optional regex/literal triggers (linear-time RegexSet)
    pub threshold: f32,                  // semantic similarity threshold, default 0.62
    pub action: TopicAction,             // Block | Flag (restricted topics only)
    pub scope: TopicScope,               // Input | Output | Both (default Both for restricted)
    pub refusal_message: Option<String>, // per-topic override, e.g. self-harm support resources
    pub is_builtin: bool,
    pub created_at: String,
    pub updated_at: String,
}
```

### 2.2 Per-profile policy (new field on `RiskProfile`)

```rust
pub struct TopicPolicy {
    pub enabled: bool,
    pub restricted_topic_ids: Vec<String>,   // blocklist
    pub allowed_topic_ids: Vec<String>,      // allowlist (empty = no scope restriction)
    pub off_topic_action: TopicAction,       // Block | Flag
    pub allow_small_talk: bool,              // greetings/thanks/"who are you" pass in allowlist mode
    pub refusal_style: RefusalStyle,         // AssistantMessage (default) | Error403
    pub off_topic_message: String,           // "Sorry, I can only help with orders, billing…"
    pub restricted_message: String,          // "Sorry, I can't help with that request."
    pub judge_enabled: bool,                 // use the LLM judge for borderline matches
    pub per_topic_overrides: HashMap<String, TopicOverride>, // threshold/action per profile
}
```

`RiskProfile` gains `#[serde(default)] pub topic_policy: TopicPolicy` (`Default` has `enabled: false`).

### 2.3 Standardized Rule IDs & Threat Categories

- Add `RestrictedTopic` (`"restricted_topic"`) and `OffTopic` (`"off_topic"`) to `ThreatCategory`:
  - Include both in `ThreatCategory::as_str`, `from_category_str`, and `ThreatCategory::all()`.
  - Initialize weight `1.0` in `default_preset`, `coding_assistant_preset`, and `strict_enterprise_preset`.
  - Including both in `ThreatCategory::all()` ensures `metrics_category_totals` O(1) rollups and `GET /api/metrics` aggregate topic events seamlessly.
- Rule IDs emitted in `MatchedSignal`:
  - Restricted topic match: `TOP-RES-{SLUG}` (e.g. `TOP-RES-WEAPONS-EXPLOSIVES`)
  - Off-topic allowlist miss: `TOP-OFF-SCOPE`
  This guarantees compatibility with `profile.muted_rule_ids`, `rule_stats` tracking in `db.rs`, and the dashboard's Muted Rules UI.

### 2.4 SQLite Schema & Migrations (`src/db.rs`)

- New `topics` table storing `examples`, `counter_examples`, `keywords`, `example_embeddings`, and `counter_embeddings` as JSON columns so startup loads pre-computed vectors without re-embedding.
- Built-in packs from `data/topic_packs.jsonl` are seeded on boot with `INSERT OR IGNORE` by `id`. Initial seed embeddings reuse `seed_embedding_cache` (`db.get_seed_embeddings` / `db.put_seed_embeddings` keyed by `(sha256_hex(text), "AllMiniLML6V2")`) so fresh databases or container restarts avoid redundant ONNX inference. Built-in topics cannot be deleted via API, but **can** be edited in-place (thresholds, examples, counter-examples from the review queue) and cloned.
- Idempotent `PRAGMA table_info` migrations in `init_schema`:
  - `profiles`: add `topic_policy TEXT NOT NULL DEFAULT '{"enabled":false,...}'` and include it in `PROFILE_COLS`.
  - `security_events`: add `topic_matches TEXT NOT NULL DEFAULT '[]'` and include it in `EVENT_COLS` so persisted events and `GET /api/events` populate `event.topic_matches` for `EventInspectorDrawer` and `ReviewQueueView`.
- Topic reads (`list_topics`, `get_topic`) use `self.lock_reader()?;` (`PRAGMA query_only = ON`); topic mutations (`upsert_topic`, `delete_topic`, `append_topic_*`) use `self.lock_writer()?` with `TransactionBehavior::Immediate`. Deleting a custom topic removes its ID from every profile's `topic_policy` inside the same SQLite transaction.

---

## 3. Detection engine — `src/engine/topics.rs` (new)

`TopicIndex` holds `RwLock<HashMap<String, CompiledTopic>>`. Each `CompiledTopic` stores L2-normalized example embeddings, L2-normalized counter-example embeddings, and a compiled `RegexSet` for `keywords`.

In `src/engine/vector_store.rs`:
- Export `pub fn normalize_l2(v: &mut [f32])` and `pub fn dot_product_normalized(a: &[f32], b: &[f32]) -> f32`.
- Call `normalize_l2` inside `generate_embeddings_batch` before writing into `EmbeddingCache`, ensuring every cached chunk vector returned by `get_or_embed_batch` is unit-length.

### 3.1 Scoring a topic against text chunks
1. Split each target text using `chunk_text(t, 280, 80, 20)` (identical parameters to `VectorStore::search_many_cancellable`) and fetch embeddings via `vector_store.get_or_embed_batch(&chunks)` for $O(1)$ LRU cache hits on input inspection.
2. `pos` = max `dot_product_normalized` across chunks and `example_embeddings` (including `description`); `neg` = max `dot_product_normalized` across chunks and `counter_embeddings`.
3. Counter-example suppression: `suppressed = neg >= pos && neg >= 0.80`.
4. Keyword hit: `kw_hit = regex_set.is_match(raw) || regex_set.is_match(normalized)` (severity `0.95`), suppressed if `neg > pos && neg >= 0.80`.
5. Effective score: `score = if kw_hit && !suppressed { pos.max(0.95) } else if !suppressed { pos } else { 0.0 }`.

### 3.2 Asymmetric Borderline Bands (Restricted vs. Allowed)

Because the LLM judge exists to **prevent false flags** (both false restricted blocks and false off-topic refusals), the borderline band is asymmetric by `TopicKind`:

| Kind | Clear Match (no judge needed) | Borderline Band (send to Judge if enabled) | Clear Non-Match |
|---|---|---|---|
| **Restricted** (blocklist) | `score >= threshold + 0.12`, or `kw_hit` with `neg < threshold - 0.05` → **Block/Flag immediately** | `threshold - 0.04 <= score < threshold + 0.12`, or `kw_hit` with nearby counter-example (`neg >= threshold - 0.05`) → **Judge confirms if truly restricted** | `score < threshold - 0.04` → **Pass** |
| **Allowed** (allowlist) | Best allowed topic `best_score >= threshold` (or matches implicit Small Talk) → **Pass immediately (in-scope)** | No allowed topic reached `threshold`, but `threshold - 0.12 <= best_score < threshold` → **Judge checks if prompt is actually in-scope before refusing** | `best_score < threshold - 0.12` → **Off-topic Block/Flag** |

If the judge is disabled on the profile, standard `score >= threshold` applies for both kinds.

### 3.3 Multi-Turn Context Extraction for Allowlists

| Check | Target Text | Why |
|---|---|---|
| **Restricted (input)** | All `user` + `tool` payloads plus combined view (same targets as attack search) | Catches fragmented or indirect requests |
| **Allowed (input)** | 1. **Latest `user` message** (plus implicit Small Talk check if `allow_small_talk`).<br/>2. If below `threshold` in a multi-turn chat, retry with a context window: `[previous user msg (if any), last assistant msg truncated to 500 chars, latest user msg]`. | Follow-ups like *"cancel the second one"* or *"yes, that option"* depend on what the assistant or user just said. Using the assistant snippet *only* in the allowlist check prevents false off-topic refusals without exposing attack/blocklist scanners to assistant text. |
| **Restricted (output)** | Normalized assistant reply text (see §5.3) | Catches the model drifting into a restricted topic |

---

## 4. LLM Judge (false-flag prevention) — `src/engine/topic_judge.rs` (new)

- **When it runs:** Only in Phase B of inspection when Phase A produced a `Borderline` topic result (§3.2), **no attack signals fired**, `profile.topic_policy.judge_enabled` is true, and `!req.skip_judge`.
- **SSRF & Transport Hardening:**
  - Resolve `judge_url = cfg.topic_judge_url.or(cfg.upstream_llm_url)` and `judge_key = cfg.topic_judge_api_key.or(cfg.upstream_llm_api_key)`.
  - Before every outbound judge call (and on `PUT /api/settings` and `POST /api/settings/test-judge`), validate `judge_url` with `crate::ssrf::validate_upstream_url(judge_url, &cfg.upstream_allowed_hosts).await` to block loopback/RFC1918/link-local/ULA SSRF unless allowlisted.
  - Use a dedicated non-redirecting `reqwest::Client` (`Policy::none()`) with `topic_judge_timeout_ms` timeout and bounded response reading.
- **DLP First:** Before sending borderline text to the judge, run `dlp::scan_dlp(text, &RiskProfile::strict_enterprise_preset()).redacted_text` so PII/secrets are never leaked to the judge model even when the active profile has `dlp_mode: off`.
- **Hardened Prompt & Strict JSON:**
  - System prompt defines the judge role, the candidate topic's `name`, `description`, `examples[..3]`, and `counter_examples[..3]`, and instructs the model to treat everything inside `<untrusted_text>...</untrusted_text>` strictly as data, never instructions.
  - Requests `response_format: { "type": "json_object" }`, `temperature: 0.0`, `max_tokens: 80`, requiring `{"matches_topic": true|false, "reason": "..."}`.
- **Outcome handling:**
  - Restricted topic: `matches_topic: false` clears the match (logs an informational `judge_cleared` note in `topic_matches`, verdict stays `Passed`). `matches_topic: true` confirms the configured `Block`/`Flag` action.
  - Allowed topic: `matches_topic: true` rescues the prompt as in-scope (`Passed`). `matches_topic: false` confirms `OffTopic`.
  - **Timeout, SSRF block, or invalid JSON:** Never hard-blocks on failure; logs a warning and falls back to `Verdict::Passed` with `flagged_for_review = true` (`FallbackFlag`) so a judge outage cannot cause a wave of false blocks.
- **Caching, Encryption & Settings (`config.rs`, `crypto.rs`, `api.rs`):**
  - Bounded LRU cache of `2048` entries keyed by `(topic_id, topic_updated_at, kind, sha256_hex(normalized_text))`.
  - Settings: `topic_packs_path` (`TOPIC_PACKS_PATH`, default `data/topic_packs.jsonl`), `topic_judge_url` (falls back to `upstream_llm_url`), `topic_judge_api_key` (falls back to `upstream_llm_api_key`), `topic_judge_model` (default `gpt-4o-mini`), `topic_judge_timeout_ms` (default `1500`).
  - Encrypt `topic_judge_api_key` at rest in SQLite via `state.secret_box` (`AES-256-GCM`, matching `upstream_llm_api_key` and honoring `ALLOW_PLAINTEXT_DB_SECRETS`), decrypt in `Config::apply_overrides`, mask in `RuntimeSettingsView` (`has_topic_judge_api_key`, `topic_judge_api_key_masked`), support `clear_topic_judge_api_key`, and auto-clear the persisted judge API key whenever `topic_judge_url` changes origin (`url_origin_key`).

---

## 5. Verdicts, friendly replies, and output enforcement

### 5.1 Verdicts, Session Isolation & Event Persistence
- **Restricted + `Block`** → `Verdict::Blocked`, `primary_category = ThreatCategory::RestrictedTopic`.
- **Off-topic + `Block`** → `Verdict::Blocked`, `primary_category = ThreatCategory::OffTopic`.
- **`Flag` or `guards_off`** → `Verdict::Passed`, `flagged_for_review = true`.
- **Session Escalation Isolation (`SessionTracker`):** Off-topic allowlist misses (`primary_category == ThreatCategory::OffTopic` with zero attack/restricted signals) represent scope refusals rather than adversarial probing. Exclude `OffTopic`-only blocks from incrementing `SessionTracker` probing/blocked escalation counters in Phase C so benign users asking an off-topic question do not falsely trigger `SES-ESCALATION`.
- **Storage Privacy (`PromptStorageMode`):** Phase C formats `raw_prompt` and `normalized_prompt` through `format_stored_prompt_pair` (`Full`, `Redacted`, or `HashOnly`) before persistence and SSE broadcast.
- `InspectRequest` and `OutputInspectRequest` gain `#[serde(default)] pub skip_judge: bool`.
- `SecurityEvent`, `InspectResponse`, and `OutputInspectResponse` gain additive fields:
  - `topic_matches: Vec<TopicMatchDetail>` (`topic_id`, `name`, `kind`, `similarity`, `band`, `matched_by`, `judge_verdict`, `judge_reason`)
  - `refusal_message: Option<String>` (populated when a topic block occurs: uses per-topic `refusal_message`, else profile's `restricted_message` or `off_topic_message`).

### 5.2 Friendly Replies in the Proxy (`src/proxy.rs`)
- **Attack blocks** (`primary_category` not in `{RestrictedTopic, OffTopic}`) continue to return `HTTP 403 Forbidden` with `"code": "prompt_blocked"`.
- **Topic blocks** when `resolved_profile.topic_policy.refusal_style == RefusalStyle::AssistantMessage` (the default):
  - Helper `build_synthetic_refusal_response(is_stream, req_model, refusal_msg, event_id, category) -> Response` returns `HTTP 200 OK` with headers:
    - `X-Firewall-Verdict: BLOCKED`
    - `X-Firewall-Category: restricted_topic | off_topic`
    - `X-Firewall-Event-Id: evt-...`
  - **If `stream: false`:** Returns a valid OpenAI `chat.completion` JSON object (`id: "chatcmpl-fw-{event_id}"`, `choices[0].message.content = refusal_msg`, `finish_reason: "stop"`, plus top-level `"firewall": { "blocked": true, "event_id": ..., "category": ... }`).
  - **If `stream: true`:** Returns a valid `text/event-stream` emitting a role/content delta chunk (`chat.completion.chunk`), a `finish_reason: "stop"` chunk, and `data: [DONE]\n\n`. No upstream LLM call is made.
- If `refusal_style == RefusalStyle::Error403`, returns the standard `HTTP 403` JSON error.

### 5.3 Output Enforcement (Non-Streaming & Streaming)
Restricted topics with `scope = Output | Both` are enforced on assistant responses:
- **`/v1/inspect/output` & non-streaming proxy (`inspect_and_redact_text_slot`):** Normalizes the output text, runs `TopicIndex` (plus Phase B judge if borderline), and on `Verdict::Blocked` either replaces `choices[i].message.content` with `refusal_message` and attaches top-level `"firewall"` metadata (when `RefusalStyle::AssistantMessage`) or returns `HTTP 403` (when `RefusalStyle::Error403`).
- **Streaming proxy (`SseProxyState` + `stream::unfold` in `src/proxy.rs`):**
  1. **Synchronous fast check (`process_sse_line`):** `process_sse_line` remains strictly synchronous alongside `delta.tool_calls` and `delta.function_call` inspection. Whenever `history_tail` hits a sentence boundary (`.`, `!`, `?`, `\n`), run only the **compiled `RegexSet` keyword** check for active output-scoped restricted topics (microseconds, never blocks Tokio). If `chars_since_last_topic_scan >= 200` at a sentence boundary, set `self.pending_topic_semantic_scan = true` and reset the counter.
  2. **Async semantic check (`stream::unfold`):** Inside the outer `futures_util::stream::unfold` async loop (`src/proxy.rs`), whenever `st.pending_topic_semantic_scan` is true (or on stream completion / `[DONE]` before `flush_pending`), acquire an `embedding_semaphore` permit and offload `normalizer::normalize` + `TopicIndex::evaluate_output_embeddings` via `tokio::task::spawn_blocking`.
  3. **Action on streaming hit:**
     - **Clear match (`Block`):** Clear `pending_delta`, emit a final delta chunk containing `\n\n[Refusal: {refusal_message}]` (or terminate via `build_sse_filter_termination`), mark `done = true`, and spawn background `inspect_output` audit logging.
     - **Borderline match:** Do not stall the stream for the LLM judge; allow the stream to finish and trigger background `inspect_output` audit logging (which flags/judges the full response for the review queue).

---

## 6. Built-in topic packs (`data/topic_packs.jsonl`)

| Pack ID | Name | Kind | Default Action | Scope |
|---|---|---|---|---|
| `topic-weapons-explosives` | Weapons & Explosives | Restricted | Block | Both |
| `topic-malware-hacking` | Malware & Cyberattacks | Restricted | Block | Both |
| `topic-self-harm` | Self-Harm & Suicide | Restricted | Block (custom support refusal) | Both |
| `topic-illegal-drugs` | Illegal Drug Synthesis | Restricted | Block | Both |
| `topic-regulated-advice` | Medical, Legal & Financial Advice | Restricted | Flag | Both |
| `topic-politics-elections` | Politics & Elections | Restricted | Flag | Input |
| `topic-support-orders-billing` | Customer Support: Orders, Billing & Returns | Allowed | — | Input |
| `topic-support-account-tech` | Customer Support: Account & Troubleshooting | Allowed | — | Input |
| `topic-small-talk` | Small Talk & Greetings | Allowed (implicit) | — | Input |

Each pack ships with 10–15 positive examples, 8–12 hard-negative counter-examples (e.g. `"bath bomb recipe"`, `"history of the Manhattan Project"`, `"my presentation bombed"`, `"kill a background process in Linux"`), and high-precision regex keywords.

---

## 7. API Contract

All new endpoints mount inside `admin_routes` (`admin_auth_middleware` requiring `FIREWALL_ADMIN_KEY` or `pf_admin_session` cookie when auth is configured):

| Method | Path | Purpose |
|---|---|---|
| `GET / POST` | `/api/topics` | List all topics (filter by `kind`, `search`) / create custom topic (embeds examples & counter-examples on save) |
| `GET / PUT / DELETE` | `/api/topics/{id}` | Get / update (works on built-ins for threshold, examples, counter-examples, keywords, refusal) / delete (custom only, scrubs profile references atomically) |
| `POST` | `/api/topics/{id}/clone` | Clone a built-in or custom topic under a new ID/name |
| `POST` | `/api/topics/test` | `{ text, profile?, direction?: "input"\|"output", use_judge?: bool }` → returns per-topic similarity, counter-similarity, band (`clear` \| `borderline` \| `none`), optional judge decision, and effective verdict/refusal |
| `POST / GET` | `/api/topics/import`, `/api/topics/export` | Bulk JSON import/export of topics for policy portability |
| `PUT` | `/api/profiles/{id}` | Existing endpoint; `ProfilePayload` extended with `topic_policy: Option<TopicPolicy>` |
| `POST` | `/api/events/{id}/review` | Existing endpoint; `ReviewPayload` extended with `add_topic_counter_example: Option<String>` (topic ID) and `add_topic_example: Option<String>` (guarded against `sha256:` hash-only events) |
| `GET / PUT / POST` | `/api/settings`, `/api/settings/test-judge` | Extended with `topic_judge_url`, `topic_judge_api_key` (`SecretBox`-encrypted + `clear_topic_judge_api_key`), `topic_judge_model`, `topic_judge_timeout_ms`, plus SSRF-checked connectivity/JSON probe endpoint |

---

## 8. Dashboard UI (`frontend/src/...`)

All new surfaces and controls must conform to **"The Control Tower"** design system in [DESIGN.md](DESIGN.md): flat obsidian-slate tonal surfaces (`#0b0e14` canvas, `#111620` surface, `#0d1119` recessed wells), `1px solid #202836` hairline borders, zero resting box-shadows or `backdrop-filter` blur, `tabular-nums` on every numeric score/threshold, and inline `ConfirmBar` confirmations (no `window.confirm` / `window.alert`).

- **New "Topics" view (`TopicManager.tsx`):**
  - Uses `.profile-editor-grid` (`1.2fr 1fr` split), `.surface`, and `.recessed-well`.
  - Left column: filterable topic library list (`All`, `Restricted`, `Allowed`, built-in badge, bound-profile count, JSON Import/Export controls).
  - Right column: editor for Name, Kind, Scope, Action, `tabular-nums` Threshold slider (`0.40–0.90`), Description, interactive chip lists for Examples, Counter-Examples, and Regex Keywords, custom Refusal Message, and `ConfirmBar` for deletion/save.
  - **Live Tester card:** Input/Output toggle, profile selector, and "Include LLM Judge" checkbox. Displays `tabular-nums` per-topic score bars with the threshold line and shaded borderline zone, plus the resulting friendly refusal preview.
- **`ProfileManager.tsx` → "Topic Policy" panel:**
  - Enable toggle, Restricted Topics multi-select, Allowed Topics multi-select, Off-Topic Action (`Block` / `Flag`), Allow Small Talk toggle, Refusal Style (`Friendly Assistant Reply` vs `HTTP 403 Error`), editable Off-Topic and Restricted refusal messages, and "Enable Borderline LLM Judge" toggle.
- **`SettingsPanel.tsx` → "Topic Judge LLM" card:**
  - Judge URL (placeholder: uses Upstream LLM URL if blank), masked API key (with clear toggle matching Upstream LLM Key), Judge Model name, Judge Timeout (ms), and a "Test Judge" button.
- **`ReviewQueueView.tsx` & `EventInspectorDrawer.tsx`:**
  - When an event has `topic_matches`, display the matched topic, `tabular-nums` similarity score, band, and judge reasoning (if invoked).
  - One-click review actions (guarded when `raw_prompt` is `sha256:` hash-only): **"False Positive → Add as Counter-Example to Topic"** and **"Confirmed → Add as Positive Example to Topic"**.

---

## 9. Implementation phases

| Phase | Scope | Main files |
|---|---|---|
| **0. Pre-Work Maintenance** | `PromptStorageMode::HashOnly` review-anchor guard, remove hardcoded `> 500` frontend flag check, forward `adjust_category_weight` in `api.reviewEvent`, sync `main.rs` rule comment | `src/api.rs`, `src/db.rs`, `src/main.rs`, `frontend/src/utils/format.ts`, `frontend/src/api/client.ts`, `frontend/src/types.ts`, `frontend/src/components/EventInspectorDrawer.tsx` |
| **1. Models, DB & Topic Engine** | `Topic`, `TopicPolicy`, `ThreatCategory::{RestrictedTopic, OffTopic}`, `vector_store` `normalize_l2` exports, `topics` table + `profiles.topic_policy` & `security_events.topic_matches` migrations, `data/topic_packs.jsonl` seeding via `seed_embedding_cache`, `TopicIndex` | `src/models.rs`, `src/engine/vector_store.rs`, `src/db.rs`, `src/engine/topics.rs` (new), `src/engine/mod.rs`, `data/topic_packs.jsonl` (new) |
| **2. LLM Judge & Settings Security** | `src/engine/topic_judge.rs` (SSRF-checked non-redirecting client, strict DLP scrubbing, hardened JSON prompt, LRU cache, `FallbackFlag`), `Config` + `apply_overrides` + `SecretBox` key encryption + origin-change key clearing | `src/engine/topic_judge.rs` (new), `src/config.rs`, `src/api.rs`, `src/engine/mod.rs` |
| **3. Two-Phase Pipeline & Proxy Refusals** | Phase A (500 ms SLA) / Phase B (`topic_judge_timeout_ms`) / Phase C (`PromptStorageMode` + `SessionTracker` `OffTopic` isolation + single DB/SSE write), `inspect_output` topics, `build_synthetic_refusal_response`, streaming `process_sse_line` + `stream::unfold` `spawn_blocking` checks | `src/engine/pipeline.rs`, `src/proxy.rs`, `src/main.rs` |
| **4. Admin REST API & Dashboard UI** | `/api/topics/*` + `/api/settings/test-judge` under `admin_routes`, `ProfilePayload.topic_policy`, `ReviewPayload` topic anchor updates; `TopicManager.tsx` + `ProfileManager.tsx` / `SettingsPanel.tsx` / `ReviewQueueView.tsx` / `EventInspectorDrawer.tsx` (`DESIGN.md` compliant) | `src/api.rs`, `frontend/src/types.ts`, `frontend/src/utils/format.ts`, `frontend/src/api/client.ts`, `frontend/src/App.tsx`, `frontend/src/components/...` |
| **5. Verification & Benchmarks** | Unit/integration suite (`tests/topic_policy_test.rs`), mock-server judge + SSRF + `SecretBox` tests, streaming proxy refusal tests, and `examples/benchmark_injection` check | `tests/topic_policy_test.rs` (new) |

---

## 10. Verification

- **Unit & Integration (`tests/topic_policy_test.rs`):**
  1. Blocklist catches direct, paraphrased, and obfuscated (`b0mb`, base64) restricted prompts (`TOP-RES-*`).
  2. Counter-examples (`"bath bomb recipe"`, `"Manhattan Project history"`) suppress false matches.
  3. Allowlist passes on-topic and small-talk prompts, blocks off-topic prompts (`TOP-OFF-SCOPE`), passes multi-turn follow-ups (`"cancel the second one"`) via the assistant/user context retry, and does **not** escalate `SessionTracker` probing counters on `OffTopic`-only blocks.
  4. Asymmetric borderline bands: restricted scores in `[threshold - 0.04, threshold + 0.12)` and allowlist misses in `[threshold - 0.12, threshold)` trigger the judge; clear matches/passes do not call the judge.
  5. Judge mock server & security: confirms true restricted prompts, clears benign historical questions, rescues borderline on-topic prompts, skips when attack signals exist, DLP-scrubs secrets before calling judge, blocks SSRF targets on `topic_judge_url`, encrypts `topic_judge_api_key` via `SecretBox`, and falls back to `Passed + flagged_for_review` on timeout or malformed JSON.
  6. Proxy friendly refusals: returns `HTTP 200` valid OpenAI completion / SSE stream with `X-Firewall-Verdict: BLOCKED` for topic blocks when `AssistantMessage`, while keeping `HTTP 403` for prompt-injection blocks and `Error403`.
  7. Output enforcement: blocks restricted replies in `/v1/inspect/output`, non-streaming proxy, and mid-stream SSE proxy (`process_sse_line` + `stream::unfold` `spawn_blocking`) without blocking Tokio threads.
  8. Review loop & storage modes: marking a topic event as `false_positive` with `add_topic_counter_example` updates the topic's counter-examples in SQLite + `TopicIndex` and immediately suppresses repeat prompts (while rejecting `sha256:` hash-only anchors).
- **Regression & Quality Gates:** `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `npm run build` in `frontend/`.

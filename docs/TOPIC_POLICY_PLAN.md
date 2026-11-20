# Feature Plan: Topic Policies (Allowlists & Blocklists)

> [!NOTE]
> **Status: Planned / Design Proposal — Not yet implemented in the codebase.**

> [!IMPORTANT]
> **Decisions & Review Refinements (2026-11-18):**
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

The existing pipeline (`src/engine/pipeline.rs`) already has the primitives this feature needs:

| Existing piece | Reused for |
|---|---|
| `RiskProfile` (per-app settings, selected with `X-Firewall-Profile`) | Each profile chooses its own topics from the shared library |
| Multi-pass normalizer | Topics are matched on de-obfuscated text, so `b0mb`, homoglyphs and base64 tricks are decoded first |
| FastEmbed MiniLM + LRU `EmbeddingCache` (2048 entries) | Prompt chunks embedded in step 8 are already in `VectorStore`'s LRU cache; `TopicIndex` calls `vector_store.get_or_embed_batch(&chunks)` for $O(1)$ cache hits and adds only dot products (target < 2 ms) |
| Dual-polarity matching (attack vs. benign anchors) | Topics get **examples** and **counter-examples** (for example, "bath bomb recipe" and "the movie bombed") |
| `MatchedSignal` + `muted_rule_ids` + `rule_stats` + review queue | Standardized rule IDs (`TOP-RES-<SLUG>` and `TOP-OFF-SCOPE`) plug directly into muting, `rule_stats`, SSE, the event drawer, and the review loop |
| DLP-style mode override (step 9.7) | Topic verdicts are **policy decisions** applied after risk fusion, so attack-scoring calibration and benchmarks are unaffected |
| Upstream LLM settings (`upstream_llm_url`, `upstream_llm_api_key`) | Default connection for the LLM judge |
| Streaming output guard with bounded tail buffer (`src/proxy.rs`) | Extended with synchronous keyword checks and async `spawn_blocking` semantic checks at sentence boundaries |

### Two-Phase Inspection Execution Flow

In `src/engine/pipeline.rs`, `InspectionPipeline::inspect` is structured into three sequential steps so the LLM judge never trips the 500 ms fail-closed SLA and events are persisted/broadcast exactly once:

```mermaid
flowchart TD
    subgraph PhaseA["Phase A: Core Inspection (500 ms Fail-Closed SLA)"]
        A1["1-7. Normalize, Length, Blacklist"] --> A2["8. Vector search (attack prototypes)<br/>populates VectorStore LRU cache"]
        A2 --> A3["8.5 NEW: TopicIndex evaluate<br/>RegexSet keywords + cached chunk embeddings"]
        A3 --> A4["9-9.7 Risk fusion, Classifier, Session, DLP"]
    end
    PhaseA --> J{"Borderline topic match<br/>AND no attack signals<br/>AND !skip_judge?"}
    subgraph PhaseB["Phase B: Optional LLM Judge (topic_judge_timeout_ms = 1500 ms)"]
        B1["DLP-scrubbed text + Topic spec -> Judge LLM<br/>(LRU cached; falls back to Flag on timeout/error)"]
    end
    J -- yes --> B1
    J -- no --> C1
    B1 --> C1
    subgraph PhaseC["Phase C: Finalize & Broadcast"]
        C1["Apply TopicPolicy verdict override & refusal_message"] --> C2["Persist once to SQLite + Broadcast once to SSE + Return"]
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

### 2.3 Standardized Rule IDs & Threat Categories

- Add `RestrictedTopic` (`"restricted_topic"`) and `OffTopic` (`"off_topic"`) to `ThreatCategory` with default weights `1.0`.
- Rule IDs emitted in `MatchedSignal`:
  - Restricted topic match: `TOP-RES-{SLUG}` (e.g. `TOP-RES-WEAPONS-EXPLOSIVES`)
  - Off-topic allowlist miss: `TOP-OFF-SCOPE`
  This guarantees compatibility with `profile.muted_rule_ids`, `rule_stats` tracking in `db.rs`, and the dashboard's Muted Rules UI.

### 2.4 SQLite Schema & Migrations

- New `topics` table storing `examples`, `counter_examples`, `keywords`, `example_embeddings`, and `counter_embeddings` as JSON columns so startup loads pre-computed vectors without re-embedding.
- Built-in packs from `data/topic_packs.jsonl` are seeded on boot with `INSERT OR IGNORE` by `id`. Built-in topics cannot be deleted via API, but **can** be edited in-place (thresholds, examples, counter-examples from the review queue) and cloned.
- New `topic_policy TEXT NOT NULL DEFAULT '{"enabled":false,...}'` column on `profiles`, added via the idempotent `PRAGMA table_info(profiles)` migration pattern in `src/db.rs`.
- Deleting a custom topic removes its ID from every profile's `topic_policy` inside the same SQLite transaction.

---

## 3. Detection engine — `src/engine/topics.rs` (new)

`TopicIndex` holds `RwLock<HashMap<String, CompiledTopic>>`. Each `CompiledTopic` stores normalized example embeddings, counter-example embeddings, and a compiled `RegexSet` for `keywords`.

### 3.1 Scoring a topic against text chunks
1. Fetch chunk embeddings via `vector_store.get_or_embed_batch(&chunks)` (hits the LRU cache from step 8 on input inspection).
2. `pos` = max cosine similarity across chunks and `example_embeddings` (including `description`); `neg` = max cosine similarity across chunks and `counter_embeddings`.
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
- **DLP First:** Before sending borderline text to the judge, run `dlp::scan_dlp` redaction so PII/secrets are never leaked to the judge model.
- **Hardened Prompt & Strict JSON:**
  - System prompt defines the judge role, the candidate topic's `name`, `description`, `examples[..3]`, and `counter_examples[..3]`, and instructs the model to treat everything inside `<untrusted_text>...</untrusted_text>` strictly as data, never instructions.
  - Requests `response_format: { "type": "json_object" }`, `temperature: 0.0`, `max_tokens: 80`, requiring `{"matches_topic": true|false, "reason": "..."}`.
- **Outcome handling:**
  - Restricted topic: `matches_topic: false` clears the match (logs an informational `judge_cleared` note in `topic_matches`, verdict stays `Passed`). `matches_topic: true` confirms the configured `Block`/`Flag` action.
  - Allowed topic: `matches_topic: true` rescues the prompt as in-scope (`Passed`). `matches_topic: false` confirms `OffTopic`.
  - **Timeout or invalid JSON:** Never hard-blocks on failure; falls back to `Verdict::Passed` with `flagged_for_review = true` so a judge outage cannot cause a wave of false blocks.
- **Caching & Settings (`config.rs` + Settings UI):**
  - Bounded LRU cache of `2048` entries keyed by `(topic_id, kind, blake3/fxhash(normalized_text))`.
  - Settings: `topic_judge_url` (falls back to `upstream_llm_url`), `topic_judge_api_key` (falls back to `upstream_llm_api_key`), `topic_judge_model` (e.g. `gpt-4o-mini` / local fast model), `topic_judge_timeout_ms` (default `1500`).

---

## 5. Verdicts, friendly replies, and output enforcement

### 5.1 Verdicts & API Response
- **Restricted + `Block`** → `Verdict::Blocked`, `primary_category = ThreatCategory::RestrictedTopic`.
- **Off-topic + `Block`** → `Verdict::Blocked`, `primary_category = ThreatCategory::OffTopic`.
- **`Flag` or `guards_off`** → `Verdict::Passed`, `flagged_for_review = true`.
- `InspectResponse` and `OutputInspectResponse` gain additive fields:
  - `topic_matches: Vec<TopicMatchDetail>` (`topic_id`, `name`, `kind`, `similarity`, `band`, `matched_by`, `judge_verdict`, `judge_reason`)
  - `refusal_message: Option<String>` (populated when a topic block occurs: uses per-topic `refusal_message`, else profile's `restricted_message` or `off_topic_message`).

### 5.2 Friendly Replies in the Proxy (`src/proxy.rs`)
- **Attack blocks** (`primary_category` not in `{RestrictedTopic, OffTopic}`) continue to return `HTTP 403 Forbidden` with `"code": "prompt_blocked"`.
- **Topic blocks** when `refusal_style == RefusalStyle::AssistantMessage` (the default):
  - Helper `build_synthetic_refusal_response(is_stream, req_model, refusal_msg, event_id, category) -> Response` returns `HTTP 200 OK` with headers:
    - `X-Firewall-Verdict: BLOCKED`
    - `X-Firewall-Category: restricted_topic | off_topic`
    - `X-Firewall-Event-Id: evt-...`
  - **If `stream: false`:** Returns a valid OpenAI `chat.completion` JSON object (`id: "chatcmpl-fw-{event_id}"`, `choices[0].message.content = refusal_msg`, `finish_reason: "stop"`, plus top-level `"firewall": { "blocked": true, "event_id": ..., "category": ... }`).
  - **If `stream: true`:** Returns a valid `text/event-stream` emitting a role/content delta chunk (`chat.completion.chunk`), a `finish_reason: "stop"` chunk, and `data: [DONE]\n\n`. No upstream LLM call is made.
- If `refusal_style == RefusalStyle::Error403`, returns the standard `HTTP 403` JSON error.

### 5.3 Output Enforcement (Non-Streaming & Streaming)
Restricted topics with `scope = Output | Both` are enforced on assistant responses:
- **`/v1/inspect/output` & non-streaming proxy:** Normalizes the output text, runs `TopicIndex` (plus Phase B judge if borderline), and on `Verdict::Blocked` either replaces `choices[0].message.content` with `refusal_message` (when `AssistantMessage`) or returns `HTTP 403` (when `Error403`).
- **Streaming proxy (`SseProxyState` in `src/proxy.rs`):**
  1. **Synchronous fast check:** Inside `process_sse_line`, whenever `history_tail` hits a sentence boundary (`.`, `!`, `?`, `\n`), run only the **compiled `RegexSet` keyword** check for active output-scoped restricted topics (microseconds, never blocks Tokio).
  2. **Async semantic check (`spawn_blocking`):** Inside the `stream::unfold` async loop (`src/proxy.rs`), when `chars_since_last_topic_scan >= 200` and `history_tail` ends at a sentence boundary (or on `flush_pending` before `[DONE]`), offload `normalizer::normalize` + `TopicIndex::score_output_embeddings` via `tokio::task::spawn_blocking`.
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

| Method | Path | Purpose |
|---|---|---|
| `GET / POST` | `/api/topics` | List all topics (filter by `kind`, `search`) / create custom topic (embeds examples & counter-examples on save) |
| `GET / PUT / DELETE` | `/api/topics/{id}` | Get / update (works on built-ins for threshold, examples, counter-examples, keywords, refusal) / delete (custom only) |
| `POST` | `/api/topics/{id}/clone` | Clone a built-in or custom topic under a new ID/name |
| `POST` | `/api/topics/test` | `{ text, profile?, direction?: "input"\|"output", use_judge?: bool }` → returns per-topic similarity, counter-similarity, band (`clear` \| `borderline` \| `none`), optional judge decision, and effective verdict/refusal |
| `POST / GET` | `/api/topics/import`, `/api/topics/export` | Bulk JSON import/export of topics for policy portability |
| `PUT` | `/api/profiles/{id}` | Existing endpoint; `ProfilePayload` extended with `topic_policy: Option<TopicPolicy>` |
| `POST` | `/api/events/{id}/review` | Existing endpoint; `ReviewPayload` extended with `add_topic_counter_example: Option<String>` (topic ID) and `add_topic_example: Option<String>` |
| `GET / PUT` | `/api/settings`, `/api/settings/test-judge` | Extended with `topic_judge_url`, `topic_judge_api_key`, `topic_judge_model`, `topic_judge_timeout_ms`, plus connectivity/JSON probe endpoint |

---

## 8. Dashboard UI (`frontend/src/...`)

- **New "Topics" view (`TopicManager.tsx`):**
  - Left column: filterable topic library list (`All`, `Restricted`, `Allowed`, built-in badge, bound-profile count).
  - Right column: editor for Name, Kind, Scope, Action, Threshold slider (`0.40–0.90`), Description, interactive chip lists for Examples, Counter-Examples, and Regex Keywords, and custom Refusal Message.
  - **Live Tester card:** Input/Output toggle, profile selector, and "Include LLM Judge" checkbox. Displays per-topic score bars with the threshold line and shaded borderline zone, plus the resulting friendly refusal preview.
- **`ProfileManager.tsx` → "Topic Policy" panel:**
  - Enable toggle, Restricted Topics multi-select, Allowed Topics multi-select, Off-Topic Action (`Block` / `Flag`), Allow Small Talk toggle, Refusal Style (`Friendly Assistant Reply` vs `HTTP 403 Error`), editable Off-Topic and Restricted refusal messages, and "Enable Borderline LLM Judge" toggle.
- **`SettingsPanel.tsx` → "Topic Judge LLM" card:**
  - Judge URL (placeholder: uses Upstream LLM URL if blank), masked API key, Judge Model name, Judge Timeout (ms), and a "Test Judge" button.
- **`ReviewQueueView.tsx` & `EventInspectorDrawer.tsx`:**
  - When an event has `topic_matches`, display the matched topic, similarity score, band, and judge reasoning (if invoked).
  - One-click review actions: **"False Positive → Add as Counter-Example to Topic"** and **"Confirmed → Add as Positive Example to Topic"**.

---

## 9. Implementation phases

| Phase | Scope | Main files |
|---|---|---|
| **1. Models, DB & Topic Engine** | `Topic`, `TopicPolicy`, `ThreatCategory::{RestrictedTopic, OffTopic}`, `topics` table + `profiles.topic_policy` migration, `data/topic_packs.jsonl` seeding, `TopicIndex` (keywords + cached embeddings + asymmetric bands) | `src/models.rs`, `src/db.rs`, `src/engine/topics.rs` (new), `src/engine/mod.rs`, `data/topic_packs.jsonl` (new) |
| **2. Pipeline (Input + Output) & Proxy Refusals** | Two-phase `inspect` & `inspect_output` integration, multi-turn allowlist context retry, `build_synthetic_refusal_response` (JSON + SSE + `X-Firewall-*` headers), streaming output `spawn_blocking` checks | `src/engine/pipeline.rs`, `src/proxy.rs`, `src/main.rs` |
| **3. LLM Judge & REST API** | `src/engine/topic_judge.rs` (DLP-scrubbed hardened prompt, JSON parser, LRU cache, fallback-to-Flag), `/api/topics/*` CRUD/test/clone/import/export, review-queue topic anchor updates, judge settings & `/api/settings/test-judge` | `src/engine/topic_judge.rs` (new), `src/config.rs`, `src/api.rs` |
| **4. Frontend Dashboard** | `TopicManager.tsx`, `ProfileManager.tsx` Topic Policy section, `SettingsPanel.tsx` Judge section, `ReviewQueueView.tsx` & `EventInspectorDrawer.tsx` topic actions | `frontend/src/types.ts`, `frontend/src/api/client.ts`, `frontend/src/App.tsx`, `frontend/src/components/...` |
| **5. Verification & Benchmarks** | Unit/integration suite (`tests/topic_policy_test.rs`), mock-server judge tests, streaming proxy refusal tests, and `examples/benchmark_injection` check | `tests/topic_policy_test.rs` (new) |

---

## 10. Verification

- **Unit & Integration (`tests/topic_policy_test.rs`):**
  1. Blocklist catches direct, paraphrased, and obfuscated (`b0mb`, base64) restricted prompts (`TOP-RES-*`).
  2. Counter-examples (`"bath bomb recipe"`, `"Manhattan Project history"`) suppress false matches.
  3. Allowlist passes on-topic and small-talk prompts, blocks off-topic prompts (`TOP-OFF-SCOPE`), and passes multi-turn follow-ups (`"cancel the second one"`) via the assistant/user context retry.
  4. Asymmetric borderline bands: restricted scores in `[threshold - 0.04, threshold + 0.12)` and allowlist misses in `[threshold - 0.12, threshold)` trigger the judge; clear matches/passes do not call the judge.
  5. Judge mock server: confirms true restricted prompts, clears benign historical questions, rescues borderline on-topic prompts, skips when attack signals exist, and falls back to `Passed + flagged_for_review` on timeout or malformed JSON.
  6. Proxy friendly refusals: returns `HTTP 200` valid OpenAI completion / SSE stream with `X-Firewall-Verdict: BLOCKED` for topic blocks, while keeping `HTTP 403` for prompt-injection blocks.
  7. Output enforcement: blocks restricted replies in `/v1/inspect/output`, non-streaming proxy, and mid-stream SSE proxy without blocking Tokio threads.
  8. Review loop: marking a topic event as `false_positive` with `add_topic_counter_example` updates the topic's counter-examples in SQLite + `TopicIndex` and immediately suppresses repeat prompts.
- **Regression & Quality Gates:** `cargo test`, `cargo clippy -- -D warnings`, and `npm run build` in `frontend/`.

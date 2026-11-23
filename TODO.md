# TODO — Prompt Firewall

Re-planned against `HEAD` (`512766d`). All items from the earlier Nov 15 dashboard/metrics list and Nov 18 security-audit list have already been shipped and verified.

---

## Track A — Current Codebase Maintenance & Bug Fixes (Phase 0)

- [x] **A1. Guard vector anchor creation when `PROMPT_STORAGE_MODE=hash_only`**
  - **Files:** `src/api.rs` (`review_event_handler`), `src/db.rs` (`review_event_with_anchor`), `frontend/src/components/EventInspectorDrawer.tsx`
  - **Problem:** Under `PromptStorageMode::HashOnly`, `event.raw_prompt` is stored as `"sha256:<64-hex>"`. Reviewing an event with `add_vector_anchor: true` embeds and persists the literal `"sha256:..."` string into `VectorStore` and `vector_entries`.
  - **Implementation:** Check `!event.raw_prompt.starts_with("sha256:")` in both `review_event_with_anchor` and `review_event_handler` before adding a vector anchor; return `vector_anchor_added: false` with a clear review note when raw text was not retained, and disable the vector-anchor checkboxes in `EventInspectorDrawer.tsx` for `sha256:` hash-only events.

- [x] **A2. Remove hardcoded `> 500` char threshold in frontend review detection**
  - **Files:** `frontend/src/utils/format.ts` (`isEventFlagged`)
  - **Problem:** `isEventFlagged` evaluates `Boolean(ev.flagged_for_review) || (ev.raw_prompt?.length ?? 0) > 500`. Under `coding_assistant` (`soft_char_limit = 2500`) or `guards_off` (`soft_char_limit = 100000`), benign prompts of 501–2500 characters arrive with `flagged_for_review = false` from the backend yet appear as pending review in the UI and live SSE badge count.
  - **Implementation:** Rely strictly on `Boolean(ev.flagged_for_review)`, since `InspectionPipeline` already computes `DF-SOFT-LIMIT` and `flagged_for_review` using the active profile's `soft_char_limit`.

- [x] **A3. Forward `adjust_category_weight` in `api.reviewEvent`**
  - **Files:** `frontend/src/types.ts` (`ReviewEventRequest`), `frontend/src/api/client.ts` (`reviewEvent`), `frontend/src/components/EventInspectorDrawer.tsx`
  - **Problem:** `POST /api/events/{id}/review` (`src/api.rs`) already accepts `adjust_category_weight`, but `client.ts` strips it and `EventInspectorDrawer.tsx` issues an extra `PUT /api/profiles/{id}` request to attenuate category weights.
  - **Implementation:** Add `adjust_category_weight?: { category: ThreatCategory; new_weight: number }` to `ReviewEventRequest` in `types.ts`, pass it through `api.reviewEvent` in `client.ts`, and let `EventInspectorDrawer.tsx` send it in the single review request (only issuing `PUT /api/profiles/{id}` when muting additional rules beyond `mute_rule_id`).

- [x] **A4. Sync stale code comment & doc counts**
  - **Files:** `src/main.rs` (line 109 comment), `docs/PRODUCT.md`, `docs/TEST_INFRA.md`, `docs/TEST_READY.md`
  - **Implementation:** Update `src/main.rs` line 109 comment from `88 rules` to `124 rules` during Phase 0 code changes (doc counts in `PRODUCT.md`, `TEST_INFRA.md`, and `TEST_READY.md` updated upfront: `9` SQLite tables, `129` fast Rust tests / `130` total Rust tests, and full component list). Optionally extract `AppState` into its own module to remove the `src/api.rs <-> src/proxy.rs` import cycle.

---

## Track B — Topic Policies (Allowlists & Blocklists)

Full specification and architecture in [docs/TOPIC_POLICY_PLAN.md](docs/TOPIC_POLICY_PLAN.md).

- [x] **Phase 1: Data Models, SQLite Schema, Seed Packs & `TopicIndex` Engine**
  - **Files:** `src/models.rs`, `src/engine/vector_store.rs`, `src/db.rs`, `src/engine/topics.rs` (new), `src/engine/mod.rs`, `data/topic_packs.jsonl` (new)
  - **Scope:**
    - Add `ThreatCategory::{RestrictedTopic, OffTopic}` (included in `ThreatCategory::all()` and preset weights at `1.0`), `Topic`, `TopicKind`, `TopicAction`, `TopicScope`, `RefusalStyle`, `TopicOverride`, `TopicPolicy`, `TopicBand`, and `TopicMatchDetail`.
    - Add `topic_policy: TopicPolicy` to `RiskProfile`, `skip_judge: bool` to `InspectRequest` / `OutputInspectRequest`, and `topic_matches` / `refusal_message` to `SecurityEvent`, `InspectResponse`, and `OutputInspectResponse`.
    - Export `pub fn normalize_l2` and `pub fn dot_product_normalized` in `src/engine/vector_store.rs` and normalize vectors in `generate_embeddings_batch` before `EmbeddingCache` insertion.
    - Add `topics` table plus idempotent `PRAGMA table_info` migrations for `profiles.topic_policy` and `security_events.topic_matches` in `src/db.rs`; use `lock_reader()`/`lock_writer()` and `seed_embedding_cache` (`get_seed_embeddings` / `put_seed_embeddings`).
    - Author `data/topic_packs.jsonl` (9 built-in packs) and implement `TopicIndex` (`RegexSet` + chunked cached cosine scoring + counter-example suppression + asymmetric borderline bands + multi-turn allowlist context retry).

- [x] **Phase 2: LLM Judge Engine, Config & Settings Security**
  - **Files:** `src/config.rs`, `src/api.rs`, `src/engine/topic_judge.rs` (new), `src/engine/mod.rs`
  - **Scope:**
    - Add `topic_packs_path`, `topic_judge_url`, `topic_judge_api_key`, `topic_judge_model`, and `topic_judge_timeout_ms` (default `1500`) to `Config`, `apply_overrides`, `RuntimeSettingsView`, and `RuntimeSettingsPatch` (including `has_topic_judge_api_key`, `topic_judge_api_key_masked`, `clear_topic_judge_api_key`).
    - Enforce `crate::ssrf::validate_upstream_url` on `topic_judge_url` in `update_settings_handler`, `test_judge_handler`, and outbound judge calls; encrypt `topic_judge_api_key` in SQLite via `state.secret_box` and auto-clear on origin change via `url_origin_key`.
    - Implement `TopicJudge` with a non-redirecting `reqwest::Client`, `2048`-entry LRU cache, DLP scrubbing via `RiskProfile::strict_enterprise_preset()`, hardened `<untrusted_text>` JSON prompt, and fail-safe `FallbackFlag` on timeout/SSRF/error/malformed JSON.

- [x] **Phase 3: Two-Phase Inspection Pipeline & Proxy Friendly Refusals / Streaming Guard**
  - **Files:** `src/engine/pipeline.rs`, `src/proxy.rs`, `src/main.rs`
  - **Scope:**
    - Split `InspectionPipeline::inspect` into Phase A (500ms fail-closed SLA returning `PhaseAOutcome` with `TopicEvalResult`, no DB/SSE write yet), Phase B (optional `topic_judge_timeout_ms` LLM judge outside the 500ms SLA when borderline & zero attack signals), and Phase C (apply topic verdict/refusal override, `format_stored_prompt_pair`, `SessionTracker::record_turn_with_event` excluding `OffTopic`-only blocks from probing escalation, `Telemetry`, and single `persist_and_broadcast`).
    - Extend `inspect_output` for output-scoped restricted topics (`TopicScope::{Output, Both}`) + optional Phase B judge.
    - Add `build_synthetic_refusal_response` in `src/proxy.rs` returning `HTTP 200 OK` (JSON `chat.completion` or 3-frame SSE `chat.completion.chunk`) with `X-Firewall-Verdict: BLOCKED`, `X-Firewall-Category`, and `X-Firewall-Event-Id` when `RefusalStyle::AssistantMessage`, while keeping `HTTP 403` for attack blocks and `RefusalStyle::Error403`.
    - Extend `SseProxyState`: run `RegexSet` topic keyword checks synchronously inside `process_sse_line` on sentence boundaries, flag `pending_topic_semantic_scan` every `>= 200` chars, and await `tokio::task::spawn_blocking` semantic scoring in the outer `stream::unfold` async loop.

- [x] **Phase 4: Admin REST Endpoints & Operator Console UI**
  - **Files:** `src/api.rs`, `frontend/src/types.ts`, `frontend/src/utils/format.ts`, `frontend/src/api/client.ts`, `frontend/src/App.tsx`, `frontend/src/components/TopicManager.tsx` (new), `ProfileManager.tsx`, `SettingsPanel.tsx`, `EventInspectorDrawer.tsx`, `ReviewQueueView.tsx`
  - **Scope:**
    - Mount `/api/topics/*` (`GET/POST /api/topics`, `GET/PUT/DELETE /api/topics/{id}`, `POST /api/topics/{id}/clone`, `POST /api/topics/test`, `POST /api/topics/import`, `GET /api/topics/export`) and `POST /api/settings/test-judge` under `admin_routes` (`admin_auth_middleware`).
    - Extend `ProfilePayload` with `topic_policy` and `ReviewPayload` with `add_topic_counter_example` / `add_topic_example`.
    - Build `TopicManager.tsx` (library browser, editor, live tester) and integrate topic controls into `ProfileManager.tsx`, `SettingsPanel.tsx`, `EventInspectorDrawer.tsx`, and `ReviewQueueView.tsx`, strictly following `docs/DESIGN.md` ("The Control Tower" surfaces, hairlines, `tabular-nums`, inline `ConfirmBar`).

- [x] **Phase 5: Verification & Regression Suite**
  - **Files:** `tests/topic_policy_test.rs` (new)
  - **Scope:**
    - Add comprehensive integration tests for blocklist/allowlist matching, counter-example suppression, multi-turn allowlist context retry without `SES-ESCALATION`, asymmetric borderline judge flows, SSRF/encryption/DLP judge hardening, proxy `HTTP 200` vs `403` refusals, streaming/non-streaming output enforcement, and review-queue topic refinement.
    - Run `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `npm run build` in `frontend/`.

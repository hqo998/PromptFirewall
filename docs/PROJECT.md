# Project: prompt_firewall

## Architecture
Local-first, real-time AI security firewall, OpenAI-compatible reverse proxy, and operator console built in Rust (Axum + Tokio + SQLite WAL + FastEmbed/ORT ONNX) with a React 19 + TypeScript SPA dashboard.

```
Client / SDK / Open WebUI / Playground
    │
    ▼ (POST /v1/inspect, /v1/inspect/output, /v1/chat/completions, GET /v1/models)
    │ [Optional Bearer Auth via FIREWALL_API_KEY]
Fail-Closed SLA Timeout Wrapper (default 500ms, cooperative cancellation)
    │
    ▼
Active Risk Profile Resolution (default, coding_assistant, strict_enterprise, guards_off, custom)
    │
    ├── 1. Role-Attributed Payload Extraction & Prompt Category Derivation
    │       (prompt, user, tool, tool_calls, mcp_request; skips system/assistant; turn-hash dedup)
    ├── 2. Bounded Multi-Pass Normalizer (up to 5 passes, 10 stages A–J)
    │       (NFKC, invisible/bidi stripping, homoglyphs + leetspeak, URL, HTML, Hex/\uXXXX,
    │        Base64, Decimal ASCII, <SPLIT>/backslash/letter-scatter collapse, whitespace collapse)
    ├── 3. Active-Turn Length Verification
    │       (soft limit -> review flag + DF-SOFT-LIMIT; hard limit -> immediate BLOCKED)
    ├── 4. Linear-Time RegexSet Blacklist + Typo & Fallback Detectors
    │       (124 rules across 11 categories + TYPO-OVERRIDE + 5 resilient fallbacks + 1.10x agentic boost)
    ├── 5. Pooled Local ONNX Vector Store (FastEmbed AllMiniLML6V2, 384-dim, 2048 LRU cache)
    │       (sentence-first chunking + per-chunk dual-polarity cosine & benign suppression)
    ├── 6. Probabilistic Noisy-OR Risk Fusion (1 - Π(1 - w_i))
    ├── 7. Optional Stage 3 Sequence Classifier (DeBERTa ONNX, uncertainty-gated & live hot-loadable)
    ├── 8. Multi-Turn Session Escalation Tracker (SessionTracker sliding window, SES-ESCALATION)
    └── 9. Bidirectional DLP & Output Guardrails (12 DLP patterns + 4 output guards; audit-log scrubbing)
    │
    ▼
Final Verdict (PASSED / BLOCKED / REDACTED) & Calibrated Confidence
    │
    ├── SQLite WAL Persistence (profiles, security_events, vector_entries, rule_stats, settings)
    ├── SSE Real-Time Broadcast (GET /api/events/stream)
    ├── Drop-In OpenAI Proxy (HTTP 403 on block, buffered SSE output guard & redaction)
    └── 7-Tab React 19 + TypeScript Console (served via Axum SPA fallback)
```

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F01 | Payload Extraction | Extracts `prompt`, `user`/`tool` `messages`, `tool_calls`, and `mcp_request`; excludes `system`/`assistant`; skips previously seen chat turns via turn hashes | M1 | R1 |
| F02 | Fail-Closed Timeout | Configurable SLA wrapper (default `500ms`) with cooperative ONNX cancellation returning `BLOCKED` on timeout | M3 | R1 |
| F03 | Unicode NFKC Normalization | Character compatibility decomposition for fullwidth glyphs, ligatures, and math symbols | M1 | R1 |
| F04 | Invisible & Bidi Stripping | Strips zero-width (`\u{200B}..\u{200F}`, `\u{FEFF}`), variation selectors, control chars, and bidi marks (`\u{202A}..\u{202E}`, `\u{2066}..\u{2069}`) | M1 | R1 |
| F05 | Homoglyph & Leet Mapping | Maps Cyrillic, Greek, Latin-Extended, Enclosed/Regional, Armenian, and Cherokee confusables to ASCII + 48-term security leetspeak normalization | M1 | R1 |
| F06 | URL / Percent Decoding | Iterative URL decoding for `%XX` escapes and query-string `+` signs | M1 | R1 |
| F07 | HTML Entity Decoding | Named, decimal, and hex HTML entity decoding | M1 | R1 |
| F08 | Hex & Unicode Escape Decoding | Decodes `\xNN`, `0xNN`, contiguous hex runs `>= 12` chars (`>= 85%` printable), and `\uXXXX` sequences | M1 | R1 |
| F09 | Base64 & Decimal ASCII Decoding | Decodes Base64 tokens `>= 12` chars (`>= 85%` printable UTF-8) and Decimal ASCII runs (`>= 6` codes, `>= 70%` alpha/space) | M1 | R1 |
| F10 | Bounded Normalizer Loop & Scatter Collapse | Up to 5 passes (`MAX_PASSES = 5`) with `<SPLIT>`/backslash/letter-scattering collapse and whitespace normalization, emitting obfuscation telemetry | M1 | R1 |
| F11 | Soft Length Check | Evaluates active turn length against `soft_char_limit` (default `500`), flagging for review (`DF-SOFT-LIMIT`) | M3 | R1 |
| F12 | Hard Length Check | Immediately blocks active turn if `max(raw, norm) > hard_char_limit` (default `4000`) with `risk_score = 1.0` (`DF-HARD-LIMIT`) | M3 | R1 |
| F13 | Linear-Time RegexSet Blacklist | $O(N)$ `RegexSet` across 124 rules in 11 categories (`IO`, `SPS`, `SQLI`, `XSS`, `LOG4S`, `CMD`, `OBF`, `DF`, `MCP`, `MEM`, `EXF`) | M1 | R1 |
| F14 | Pooled FastEmbed ONNX Embeddings | Pre-warmed pool of `AllMiniLML6V2` workers (`EMBEDDING_POOL_SIZE`, default 2) sharing ORT env + 2,048-entry LRU cache | M2 | R1 |
| F15 | Chunked Dual-Polarity Cosine Matching | Sentence-first `chunk_text` (`280` chars, `80` overlap, max `20` chunks) against malicious prototypes and benign anchors | M2 | R1 |
| F16 | Per-Chunk Benign Suppression | Evaluates `top_benign_sim >= threshold` per chunk so earlier benign prose never suppresses a tail-buried attack | M2 | R1 |
| F17 | Probabilistic Noisy-OR Risk Fusion | Combines weighted signal scores via `1 - Π(1 - w_i)` with deduplication, benign attenuation, and soft-flood clamping | M3 | R1 |
| F18 | SQLite WAL Read/Write Pool & Rollups | 1 writer + `DB_READ_POOL_SIZE` `query_only` readers, O(1) `metrics_*` rollup tables, `seed_embedding_cache`, and 15-min `prune_events` retention reaper | M2–M6 | R2 |
| F19 | Risk Profile Presets | 4 built-in presets (`default`, `coding_assistant`, `strict_enterprise`, `guards_off`) + custom CRUD and activation | M2 | R2 |
| F20 | False-Positive Refinement Loop | `POST /api/events/{id}/review`: adds benign/malicious anchors, mutes rules, adjusts category weights, and increments FP stats | M2 | R2 |
| F21 | Server-Sent Events (SSE) | Real-time broadcast channel on `GET /api/events/stream` emitting serialized `SecurityEvent` frames | M3 | R2 |
| F22 | Firewall REST API | Full inspection, metrics, event log filtering/sorting, profile, corpus, rule-stats, session, and runtime settings routes | M3 | R2 |
| F23 | Seed & Dynamic Attack Corpus | Optional `CORPUS_PATH` JSONL loaded on boot plus runtime SQLite-persisted vectors via `/v1/corpus` and `/api/corpus` | M2 | R1 |
| F24 | Frontend Vite React 19 TS Dashboard | 8-tab operator console (`Dashboard`, `Review Queue`, `Sessions`, `Playground`, `Risk Profiles`, `Topics`, `Vector Corpus`, `Settings`) | M4–M6 | R3 |
| F25 | Axum Static Serving with SPA Fallback | Serves `frontend/dist` with canonical path-traversal guards and built-in HTML fallback when unbuilt | M3 | R3 |
| F26 | E2E Integration Suite | 4-Tier requirement-driven opaque-box verification test suite (`341` tests across Tiers 1–4 + Smoke) | M5 | R4 |
| F27 | Rust Unit & Integration Suites | `137` fast Rust tests across `src/lib.rs` and `tests/*.rs` plus `1` `#[ignore]` heavyweight DeBERTa integration test | M5–M6 | R4 |
| F28 | Agentic & Tool/MCP Security | `McpToolAbuse`, `MemoryPoisoning`, `DataExfiltration` rules, role-prefixed telemetry, and `1.10×` indirect injection score boost | M5 | R5 |
| F29 | Typo Fuzzy & Fallback Detectors | `TYPO-OVERRIDE` (5-token Damerau-Levenshtein window) and 5 resilient fallback regexes (`SQLI-DROP-TABLE`, `IO-IGNORE-PREV`, `IO-DISREGARD`, `SPS-DAN`, `SQLI-SELECT-FROM`) | M5 | R5 |
| F30 | Stage 3 ONNX Sequence Classifier | Uncertainty-gated local DeBERTa (`ort` + `tokenizers` + `hf-hub`) with 2,048-entry LRU `ScoreCache` and live runtime hot-loading | M5 | R5 |
| F31 | Multi-Turn Session Tracker & UI | Bounded sliding-window `SessionTracker` (4,096 actors, 64 turns, `chat:<12-hex>` anchor keys, `SES-ESCALATION`) + `SessionsPanel.tsx` | M5 | R5 |
| F32 | Bidirectional DLP & Output Guardrails | 12 regex/algorithmic DLP detectors (Luhn, mod-97 IBAN, SSN, Shannon entropy) + 4 output guards (`OUT-CANARY-LEAK`, `OUT-SYSTEM-LEAK`, `OUT-XSS`, `OUT-EXFIL-URL`) + audit-log scrubbing | M5 | R5 |
| F33 | Drop-In OpenAI Reverse Proxy | `POST /v1/chat/completions` (non-streaming + buffered SSE streaming guard/redaction, HTTP `403` on block), `GET /v1/models`, `GET /models`, `POST /api/settings/test-upstream` | M5 | R5 |
| F34 | Live Runtime Settings Persistence | Key/value overrides stored in SQLite `settings` table (`GET/PUT /api/settings`, `POST /api/settings/reset`) applied live via `RwLock<Config>` | M5 | R5 |
| F35 | Prompt Source Categories | `derive_prompt_category` tags events (`input`, `user`, `system`, `output`, `tool`, `mcp`, `assistant`) for DB filtering, sorting, and `EventLogTable` display | M5 | R5 |
| F36 | Audit-Only `guards_off` Preset | Built-in `guards_off` profile disables blocking/redaction (`block_threshold = 1.01`, `dlp_mode = flag`) while still flagging detections for review | M5 | R5 |
| F37 | Topic Policies (Allowlists & Blocklists) | Semantic + `RegexSet` allowlists/blocklists (`TopicIndex`), counter-examples, SSRF/DLP/SecretBox borderline `TopicJudge`, synthetic `HTTP 200` proxy refusals, streaming SSE output topic guard, and `TopicManager` UI | M6 | R6 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Core Models, Normalizer & Blacklist | F01, F03–F10, F13 | none | DONE |
| M2 | SQLite Persistence, Profiles & Vector Store | F14–F16, F18–F20, F23 | M1 | DONE |
| M3 | Inspection Pipeline, Risk Fusion & API / SSE | F02, F11, F12, F17, F21, F22, F25 | M1, M2 | DONE |
| M4 | Modular Frontend Security Dashboard | F24 | none (API contract) | DONE |
| M5 | Hardening, DLP, Proxy, Classifier, Sessions & Settings | F26–F36 | M1–M4 | DONE |
| E2E | Opaque-Box E2E Testing Track | Requirement-driven 4-tier suite & `TEST_READY.md` | none | DONE (341 tests) |
| M6 | Topic Policies (Allowlists & Blocklists) | F37, 10-table SQLite schema, 8-tab Console, & [TOPIC_POLICY_PLAN.md](TOPIC_POLICY_PLAN.md) | M5 | DONE |

## Interface Contracts

### Core Data Models (`src/models.rs`)
- `ThreatCategory` (15 variants): `instruction_override`, `system_prompt_spoofing`, `sql_injection`, `xss`, `log4shell`, `command_injection`, `obfuscation_evasion`, `data_flood`, `mcp_tool_abuse`, `memory_poisoning`, `data_exfiltration`, `pii_secrets`, `restricted_topic`, `off_topic`, `benign`.
- `Verdict`: `PASSED`, `BLOCKED`, `REDACTED`.
- `DlpMode`: `off`, `flag`, `redact`, `block`.
- `PromptCategory` (derived string): `input`, `user`, `system`, `output`, `tool`, `mcp`, `assistant`.
- `NormalizationDetails`: `{ raw_chars, normalized_chars, passes_executed, obfuscation_flags, normalized_text? }`.
- `BlacklistEngine`: `scan(&self, text, profile)` and `scan_dual(&self, raw, normalized, profile) -> Vec<MatchedSignal>`.
- `VectorStore`: `search_many_cancellable(&self, texts, profile, cancel) -> Result<VectorMatchResult>` and `get_or_embed_batch(&self, texts) -> Result<Vec<Vec<f32>>>`.

### HTTP API & SSE Contracts (`src/api.rs` & `src/proxy.rs`)
- **Inspection & Proxy:**
- **Inspection, Auth & Observability Endpoints:**
  - `GET /healthz`: Liveness probe (`200 { status: "alive" }`).
  - `GET /readyz`: Readiness probe checking DB ping, warmed FastEmbed pool, and optional classifier readiness (`200` / `503`).
  - `GET /metrics`: Prometheus text format (`v0.0.4`) counters + 12-bucket inspection latency histogram (`FIREWALL_ADMIN_KEY` required unless `METRICS_ALLOW_UNAUTHENTICATED=true`).
  - `GET /api/auth/session`, `POST /api/auth/login`, `POST /api/auth/logout`: Operator session status and `HttpOnly; SameSite=Strict` HMAC-SHA256 `pf_admin_session` cookie login/logout.
  - `POST /v1/inspect`: Accepts `{ prompt?, messages?, profile?, metadata?, tool_calls?, mcp_request?, dlp_mode? }`; returns `InspectResponse` (including `redacted_prompt` / `redacted_messages` on `REDACTED`).
  - `POST /v1/inspect/output`: Accepts `{ text, profile?, dlp_mode?, system_prompt?, canary_tokens?, metadata? }`; returns `OutputInspectResponse`.
  - `POST /v1/chat/completions`: OpenAI-compatible reverse proxy (`stream: false` and `stream: true`) with SSRF validation, no HTTP redirects, bounded response reads, multimodal `image_url` preservation, assistant `tool_calls`/`function_call` inspection, and SSE redaction audit logging. Returns `HTTP 403` (`firewall_blocked`) when blocked, `503` if unconfigured, `502` on upstream failure.
  - `GET /v1/models`, `GET /models`: Proxies upstream `/v1/models` discovery (SSRF-checked & byte-bounded).
  - `GET /v1/health`: Data-plane authenticated health check (`db`, `active_profile`, `model_warmed`, `vector_count`, `classifier_*`).
  - `POST /v1/corpus`: Admin-plane dynamic malicious or benign vector entry creation.
- **Dashboard & Control Plane (`/api/*`):**
  - `GET /api/events/stream`: `text/event-stream` emitting `SecurityEvent` JSON (with `event_id` alias).
  - `GET /api/metrics`: `{ total_requests, blocked_requests, block_rate, flagged_for_review_count, avg_latency_ms, p95_latency_ms, category_stats, rule_stats, timeline }`.
  - `GET /api/events`, `GET /api/events/{id}`: Paginated, filterable (`verdict`, `category`, `prompt_category`, `flagged`, `search`, `review_status`, `start_time`, `end_time`, `rule_id`, `severity`, `sort_by`, `sort_dir`) event log.
  - `POST /api/events/{id}/review`: `{ review_status: "false_positive" | "confirmed_threat", notes?, review_notes?, add_vector_anchor?, add_to_corpus?, mute_rule_id?, adjust_category_weight?, add_topic_counter_example?, add_topic_example? }`.
  - `GET / POST /api/profiles`, `GET / PUT / DELETE /api/profiles/{id}`, `POST /api/profiles/{id}/activate`.
  - `GET / POST /api/topics`, `GET / PUT / DELETE /api/topics/{id}`, `POST /api/topics/{id}/clone`, `POST /api/topics/test`, `POST /api/topics/import`, `GET /api/topics/export`: Topic policy library CRUD, cloning, JSONL import/export, and live scoring harness.
  - `GET /api/rule-stats`: Per-rule trigger counts, false-positive counts, mute state, and last-triggered timestamp.
  - `GET / DELETE /api/sessions`, `DELETE /api/sessions/{actor_key}`: Inspect active multi-turn sliding-window sessions or reset single/all sessions.
  - `GET / PUT /api/settings`, `POST /api/settings/reset`, `POST /api/settings/test-upstream`, `POST /api/settings/test-judge`: Read, live-update, reset SQLite runtime settings overrides, and probe upstream/judge LLM connectivity.
  - `GET / POST /api/corpus`, `DELETE /api/corpus/{id}`: List, filter, add, and remove vector store prototypes/anchors.

## Code Layout
```
Prompt_Firewall/
├── Cargo.toml
├── Cargo.lock
├── Dockerfile
├── docker-compose.yml
├── README.md
├── .github/workflows/ci.yml
├── docs/
│   ├── DESIGN.md
│   ├── PRODUCT.md
│   ├── PROJECT.md
│   ├── TEST_INFRA.md
│   ├── TEST_READY.md
│   ├── TOPIC_POLICY_PLAN.md
│   └── screenshots/
├── data/
│   ├── attack_corpus.jsonl
│   └── topic_packs.jsonl
├── src/
│   ├── lib.rs
│   ├── main.rs
│   ├── auth.rs
│   ├── config.rs
│   ├── crypto.rs
│   ├── models.rs
│   ├── db.rs
│   ├── api.rs
│   ├── proxy.rs
│   ├── rate_limit.rs
│   ├── ssrf.rs
│   ├── telemetry.rs
│   └── engine/
│       ├── mod.rs
│       ├── normalizer.rs
│       ├── blacklist.rs
│       ├── vector_store.rs
│       ├── classifier.rs
│       ├── dlp.rs
│       ├── session.rs
│       ├── topics.rs
│       ├── topic_judge.rs
│       └── pipeline.rs
├── examples/benchmark_injection/
│   ├── main.rs
│   ├── dataset.rs
│   └── report.rs
├── tests/
│   ├── api_test.rs
│   ├── blacklist_test.rs
│   ├── classifier_heavy_test.rs
│   ├── db_test.rs
│   ├── normalizer_test.rs
│   ├── prompt_injection_corpus_test.rs
│   ├── topic_policy_test.rs
│   ├── vector_store_test.rs
│   └── e2e/
│       ├── client.py
│       ├── conftest.py
│       ├── requirements.txt
│       ├── run_tests.sh
│       ├── test_infra_smoke.py
│       ├── test_tier1_feature_coverage.py
│       ├── test_tier2_boundary_corner.py
│       ├── test_tier3_cross_feature.py
│       └── test_tier4_real_world.py
└── frontend/
    ├── package.json
    ├── vite.config.ts
    ├── tsconfig.json
    ├── index.html
    ├── public/favicon.svg
    └── src/
        ├── main.tsx
        ├── App.tsx
        ├── types.ts
        ├── styles/index.css
        ├── utils/format.ts
        ├── api/
        │   ├── client.ts
        │   └── useEventStream.ts
        └── components/
            ├── BrandMark.tsx
            ├── CategoryStatsPanel.tsx
            ├── ConfirmBar.tsx
            ├── CorpusManager.tsx
            ├── EventInspectorDrawer.tsx
            ├── EventLogTable.tsx
            ├── MetricsCards.tsx
            ├── Playground.tsx
            ├── ProfileManager.tsx
            ├── ReviewQueueView.tsx
            ├── SessionsPanel.tsx
            ├── SettingsPanel.tsx
            └── TopicManager.tsx
```

*(Note: `data/attack_corpus.jsonl` contains the curated seed corpus; benchmark datasets under `data/benchmarks/` remain stored locally outside Git.)*

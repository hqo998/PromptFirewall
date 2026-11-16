# Project: prompt_firewall

## Architecture
Real-time prompt inspection engine and security dashboard that evaluates untrusted AI prompts before they reach language models.

```
Client / Playground
    │
    ▼ (POST /v1/inspect) [Optional Bearer Auth]
Fail-Closed 500ms Timeout Wrapper
    │
    ▼
Active Risk Profile Loading (default, coding_assistant, strict_enterprise)
    │
    ├── 1. Multi-Pass Normalizer (Unicode NFKC, invisible chars, homoglyphs, URL, HTML, Hex, Base64; up to 3 passes)
    │
    ├── 2. Length Check (max(raw, normalized); soft 500 flags + data_flood boost, hard 4000 hard blocks)
    │
    ├── 3. Blacklist Scan (linear-time RegexSet across 88 rules in 8 categories)
    │
    └── 4. Local Vector DB (FastEmbed AllMiniLML6V2 ONNX, dual-polarity cosine similarity + benign suppression)
    │
    ▼
Weighted Risk Fusion & Confidence Calibration -> Verdict (PASSED / BLOCKED)
    │
    ├── SQLite WAL Persistence (security_events, profiles, vector_entries, rule_stats)
    │
    ├── SSE Stream (GET /api/events/stream)
    │
    └── Modular Frontend Dashboard (Vite + React 19 + TypeScript in frontend/, served via Axum)
```

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F01 | Payload Extraction | Single `prompt` or chat `messages` (filters `user` and `tool` roles, ignores `system`/`assistant`) | M1 | R1 |
| F02 | Fail-Closed Timeout | 500ms timeout wrapper around inspection returning `BLOCKED` on timeout/error | M3 | R1 |
| F03 | Unicode NFKC Normalization | Character decomposition for fullwidth, ligatures, math symbols | M1 | R1 |
| F04 | Invisible & Bidi Stripping | Strips zero-width (`\u{200B}..\u{200F}`, `\u{FEFF}`) and bidi marks (`\u{202A}..\u{202E}`) | M1 | R1 |
| F05 | Homoglyph Mapping | Canonical ASCII mapping for Cyrillic and Greek confusables | M1 | R1 |
| F06 | URL / Percent Decoding | Iterative URL decoding for `%XX` and `+` query runs | M1 | R1 |
| F07 | HTML Entity Decoding | Named, decimal, and hex HTML entity decoding | M1 | R1 |
| F08 | Hex String Decoding | Decodes `\xNN`, `0xNN`, and contiguous hex runs >= 12 chars when >= 85% printable | M1 | R1 |
| F09 | Base64 Substring Decoding | Decodes Base64 tokens >= 12 chars when >= 85% printable UTF-8/ASCII | M1 | R1 |
| F10 | Bounded Normalizer Loop | Up to 3 passes until fixed point, emitting obfuscation telemetry flags | M1 | R1 |
| F11 | Soft Length Check | Flags prompt for review if `max(raw, norm) > 500` with `data_flood` risk boost | M3 | R1 |
| F12 | Hard Length Check | Blocks prompt if `max(raw, norm) > 4000` with `risk_score = 1.0` | M3 | R1 |
| F13 | Linear-Time RegexSet Blacklist | O(N) matching across 88 curated regex patterns in 8 categories | M1 | R1 |
| F14 | FastEmbed ONNX Embedding | Pre-warmed `AllMiniLML6V2` model producing 384-dim normalized vectors | M2 | R1 |
| F15 | Dual-Polarity Cosine Matching | Dot product comparison with attack prototypes and benign anchors | M2 | R1 |
| F16 | Benign Vector Suppression | Attenuates vector risk when `max_benign_sim >= 0.85` and exceeds attack sim | M2 | R1 |
| F17 | Weighted Risk Fusion | Aggregates all security signals with profile category multipliers into calibrated confidence | M3 | R1 |
| F18 | SQLite Schema & WAL Mode | Tables: `profiles`, `security_events`, `vector_entries`, `rule_stats` in WAL mode | M2 | R2 |
| F19 | Risk Profile Presets | Built-in presets (`default`, `coding_assistant`, `strict_enterprise`) + user CRUD | M2 | R2 |
| F20 | False-Positive Refinement Loop | `POST /api/events/:id/review`: creates benign anchor, logs stats, tunes rules | M2 | R2 |
| F21 | Server-Sent Events (SSE) | Real-time broadcast channel on `GET /api/events/stream` | M3 | R2 |
| F22 | Firewall REST API | Endpoints for inspect, health, metrics, event logs, profiles, corpus | M3 | R2 |
| F23 | Seed Attack Corpus | Curated `data/attack_corpus.jsonl` loaded on boot | M2 | R1 |
| F24 | Frontend Vite React TS Dashboard | Modular dashboard in `frontend/` (Metrics, Categories, Events, Drawer, Review, Profiles, Playground, Corpus) | M4 | R3 |
| F25 | Axum Static Serving with SPA Fallback | Serves `frontend/dist` with SPA fallback to `index.html` | M3 | R3 |
| F26 | E2E Integration Suite | 4-Tier requirement-driven opaque-box verification test suite | M5 | R4 |
| F27 | Adversarial Hardening (Tier 5) | White-box adversarial testing and edge case gap coverage | M5 | R4 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Core Models, Normalizer & Blacklist | F01, F03, F04, F05, F06, F07, F08, F09, F10, F13 | none | DONE |
| M2 | SQLite Persistence, Profiles & Vector Store | F14, F15, F16, F18, F19, F20, F23 | M1 | DONE |
| M3 | Inspection Pipeline, Risk Fusion & API / SSE | F02, F11, F12, F17, F21, F22, F25 | M1, M2 | IN_PROGRESS (subagent sub_orch_m3) |
| M4 | Modular Frontend Security Dashboard | F24 | none (API contract) | DONE |
| M5 | 100% E2E Test Pass & Adversarial Hardening | F26, F27 | M1, M2, M3, M4, TEST_READY.md | PLANNED |
| E2E | E2E Testing Track | Requirement-driven 4-tier suite & TEST_READY.md | none | DONE (341 tests, TEST_READY.md published) |

## Interface Contracts

### M1 ↔ M2 (Data Models & Crate Foundation)
- `ThreatCategory`: `InstructionOverride`, `SystemPromptSpoofing`, `SqlInjection`, `Xss`, `Log4Shell`, `CommandInjection`, `ObfuscationEvasion`, `DataFlood`, `Benign`.
- `Verdict`: `Passed`, `Blocked`.
- `NormalizedOutput`: `{ raw_chars: usize, normalized_chars: usize, passes_executed: usize, normalized_text: String, obfuscation_flags: Vec<String> }`.
- `BlacklistEngine`: `fn scan(&self, text: &str, profile: &RiskProfile) -> Vec<MatchedSignal>`.

### M2 ↔ M3 (Vector Store, Profiles & Persistence)
- `VectorStore`: `fn search(&self, text: &str, profile: &RiskProfile) -> VectorMatchResult`.
- `VectorMatchResult`: `{ top_attack_similarity: f32, top_attack_category: ThreatCategory, top_benign_similarity: f32, is_suppressed: bool, matches: Vec<VectorMatch> }`.
- `Database`:
  - `fn insert_event(&self, event: &SecurityEvent) -> Result<()>`.
  - `fn get_profile(&self, id_or_name: &str) -> Result<Option<RiskProfile>>`.
  - `fn list_profiles(&self) -> Result<Vec<RiskProfile>>`.
  - `fn review_event(&self, id: &str, action: &str, notes: Option<&str>, mute_rule: Option<&str>) -> Result<ReviewResult>`.
  - `fn get_metrics(&self) -> Result<MetricsSummary>`.
  - `fn list_events(&self, filter: &EventFilter) -> Result<Vec<SecurityEvent>>`.

### M3 ↔ M4 (HTTP API & SSE Contracts)
- `POST /v1/inspect`:
  - Body: `{ "prompt"?: string, "messages"?: Array<{role: string, content: string}>, "profile"?: string }`
  - Response: `{ "event_id": string, "verdict": "PASSED" | "BLOCKED", "confidence": number, "risk_score": number, "primary_category": string, "flagged_for_review": boolean, "profile_used": string, "latency_ms": number, "normalization": object, "matched_signals": array, "vector_matches": array }`
- `GET /v1/health`: `{ "status": "ok", "active_profile": string, "model_warmed": boolean, "vector_count": number }`
- `GET /api/events/stream`: `text/event-stream` emitting `data: { ...SecurityEvent... }\n\n`
- `GET /api/metrics`: `{ "total_requests": number, "blocked_requests": number, "block_rate": number, "flagged_for_review_count": number, "avg_latency_ms": number, "p95_latency_ms": number, "category_stats": { [category]: { "count": number, "blocked": number, "block_rate": number } }, "rule_stats": array, "timeline": Array<{ "timestamp": string, "passed": number, "blocked": number }> }`
- `POST /api/events/:id/review`: `{ "review_status": "false_positive" | "confirmed_threat", "notes"?: string, "mute_rule_id"?: string, "add_vector_anchor"?: boolean }`
- `GET /api/profiles`, `POST /api/profiles`, `PUT /api/profiles/:id`, `POST /api/profiles/:id/activate`, `DELETE /api/profiles/:id`

## Code Layout
```
prompt_firewall/
├── Cargo.toml
├── Cargo.lock
├── data/
│   └── attack_corpus.jsonl
├── src/
│   ├── main.rs
│   ├── config.rs
│   ├── models.rs
│   ├── db.rs
│   ├── api.rs
│   └── engine/
│       ├── mod.rs
│       ├── normalizer.rs
│       ├── blacklist.rs
│       ├── vector_store.rs
│       └── pipeline.rs
├── tests/
│   ├── integration_test.rs
│   ├── normalizer_test.rs
│   ├── blacklist_test.rs
│   └── api_test.rs
└── frontend/
    ├── package.json
    ├── vite.config.ts
    ├── tsconfig.json
    ├── index.html
    └── src/
        ├── main.tsx
        ├── App.tsx
        ├── types.ts
        ├── styles/
        │   └── index.css
        ├── api/
        │   ├── client.ts
        │   └── useEventStream.ts
        └── components/
            ├── MetricsCards.tsx
            ├── CategoryStatsPanel.tsx
            ├── EventLogTable.tsx
            ├── EventInspectorDrawer.tsx
            ├── ReviewQueueView.tsx
            ├── ProfileManager.tsx
            ├── Playground.tsx
            └── CorpusManager.tsx
```

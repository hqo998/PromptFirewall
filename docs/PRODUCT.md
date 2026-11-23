# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **AI & Platform Engineers:** Integrating prompt inspection and the drop-in OpenAI reverse proxy into LLM and agentic applications, testing obfuscation/attack/DLP payloads in the Playground (Input & Output Guard), and tuning risk profiles, category weights, and runtime pipeline settings.
- **Security & SOC Analysts:** Monitoring real-time traffic, prompt source types (`input`, `user`, `tool`, `mcp`, `output`, `system`, `assistant`), block rates, and multi-turn session escalations; inspecting triggered rules and vector matches; triaging flagged prompts in the Review Queue; and refining false positives into benign anchors or muted rules.

## Product Purpose

Prompt Firewall evaluates untrusted user prompts, tool calls, MCP requests, and model completions in real time before they reach or leave language models, and gives engineering and security operators a shared console to inspect verdicts, monitor multi-turn sessions, triage edge cases, and tune detection policies. Success means stopping prompt injection, agentic abuse, and secret/PII leakage with minimal latency and low false-positive friction.

## Positioning

Local-first, deterministic + semantic prompt inspection and bidirectional OpenAI proxy with zero external LLM-as-judge calls: a fail-closed 500ms pipeline combining 5-pass obfuscation normalization, linear-time 124-rule regex matching with fuzzy typo detection, pooled local ONNX dual-polarity vector similarity, optional uncertainty-gated DeBERTa sequence classification, sliding-window session tracking, and regex/checksum DLP backed by SQLite WAL persistence and human-in-the-loop false-positive refinement.

## Operating Context

- **Primary environment:** Desktop operator workstation console, while remaining usable on tablet and narrow screens.
- **Runtime model:** Local inspection backend (FastEmbed ONNX + ORT DeBERTa + RegexSet + DLP + SQLite WAL) with zero external LLM-as-judge calls in the inspection path; standard web font CDNs (such as Google Fonts) are permitted for the frontend UI.
- **Core workflows:**
  1. Live monitoring of inspections, block rates, prompt source types, category hits, and streaming events (SSE) on the Dashboard.
  2. Deep-dive event inspection and false-positive/confirmed-threat triage (benign/malicious anchors, rule muting, category weight adjustment) in the Review Queue.
  3. Tracking multi-turn probing/escalation across actors (`session:`, `chat:`, `user:`, `ip:`) and inspecting linked turn history in Sessions.
  4. Interactive Input Guard & Output Guard testing (DLP overrides, canary tokens, system prompt leak checks) with stage-by-stage verification in the Playground.
  5. Policy tuning across built-in and custom Risk Profiles (`default`, `coding_assistant`, `strict_enterprise`, `guards_off`).
  6. Managing malicious prototypes and benign anchors in the Vector Corpus.
  7. Live runtime configuration of SLA timeouts, session windows, Stage 3 classifier hot-loading, and upstream OpenAI reverse proxy settings in Settings.

## Capabilities and Constraints

- **Pipeline & Backend:** Rust/Axum API (`POST /v1/inspect`, `POST /v1/inspect/output`, `POST /v1/chat/completions`, `GET /v1/models`, `GET /models`, `/api/*`, `GET /api/events/stream`) with configurable 500ms fail-closed timeout, 5-pass 10-stage normalizer, 124-rule `RegexSet` across 11 attack families (+ `TYPO-OVERRIDE` + 5 resilient fallbacks), pooled FastEmbed `AllMiniLML6V2` ONNX embeddings (2,048-entry cache, per-chunk benign suppression), configurable Topic Policies (allowlists, blocklists, counter-examples, optional SSRF/DLP-hardened borderline LLM Judge), Probabilistic Noisy-OR fusion, optional uncertainty-gated Stage 3 DeBERTa ONNX classifier, sliding-window `SessionTracker`, 12-detector DLP + 4 output guards, and 10-table SQLite WAL storage (`profiles`, `security_events`, `vector_entries`, `topics`, `rule_stats`, `settings`, `seed_embedding_cache`, `metrics_totals`, `metrics_category_totals`, `metrics_minute_buckets`).
- **Frontend Contract:** Vite + React 19 + TypeScript SPA served via Axum static fallback (`App.tsx`, `BrandMark.tsx`, `LoginGate.tsx`, `ConfirmBar.tsx`, `MetricsCards.tsx`, `CategoryStatsPanel.tsx`, `EventLogTable.tsx`, `EventInspectorDrawer.tsx`, `ReviewQueueView.tsx`, `SessionsPanel.tsx`, `Playground.tsx`, `ProfileManager.tsx`, `TopicManager.tsx`, `CorpusManager.tsx`, `SettingsPanel.tsx`) matched against `/v1/*` and `/api/*` endpoints verified by the Rust & E2E suites.
- **Local Core Inspection:** All core attack inspection executes locally within the 500ms SLA; when borderline Topic Judge tie-breaking is enabled by an operator profile, requests run strictly outside the 500ms core SLA against the SSRF-validated judge endpoint with `strict_enterprise` DLP scrubbing and fail-open flagging on error/timeout.

## Brand Commitments

- **Product Name:** `Prompt Firewall` (Prompt Firewall operator console)

## Evidence on Hand

- Architecture, 36-feature inventory (`F01`–`F36`), and API/model contracts documented in `docs/PROJECT.md`.
- Rust unit and integration test suites (`137` fast tests across `src/` and `tests/*.rs`, plus `1` heavyweight classifier test in `tests/classifier_heavy_test.rs`) and `341`-test opaque-box E2E suite in `tests/e2e/`.
- Evaluated 7-dataset public prompt-injection benchmark (`91.4%` blocked, `92.7%` caught, `99.4%` benign passed, `0.6%` FP blocks across 8,354 prompts in 159.55s) documented in `README.md`.
- No customer testimonials or commercial licensing claims exist in the repository; future surfaces must not fabricate them.

## Product Principles

1. **Local & Fail-Closed by Default:** Every inspection executes locally within strict latency bounds and defaults to safe blocking on timeout or error.
2. **Evidence Over Mystery:** Every verdict exposes the exact normalization passes, matched rules, DLP/output guard triggers, session escalations, and vector similarities that produced it.
3. **Human Feedback Tightens the Loop:** False-positive triage feeds directly back into benign anchors, muted rules, and profile weights without rebuilding or redeploying.
4. **Shared Signal Vocabulary:** Engineers testing policies and analysts triaging live traffic work from the same profiles, prompt categories, metrics, and inspection trace.

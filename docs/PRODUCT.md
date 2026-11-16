# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **AI & Platform Engineers:** Integrating prompt inspection into LLM applications, testing obfuscation/attack payloads in the Playground, and tuning risk profiles and threshold multipliers.
- **Security & SOC Analysts:** Monitoring real-time traffic and block rates, inspecting triggered rules and vector matches, triaging flagged prompts in the Review Queue, and refining false positives into benign anchors or muted rules.

## Product Purpose

Prompt Firewall evaluates untrusted user and tool prompts in real time before they reach language models, and gives engineering and security operators a shared console to inspect verdicts, triage edge cases, and tune detection policies. Success means stopping prompt injection and payload attacks with minimal latency and low false-positive friction.

## Positioning

Local-first, deterministic + semantic prompt inspection with zero external LLM-as-judge calls: a fail-closed 500ms pipeline combining multi-pass obfuscation normalization, linear-time regex rule matching, and local ONNX dual-polarity vector similarity backed by SQLite WAL persistence and human-in-the-loop false-positive refinement.

## Operating Context

- **Primary environment:** Desktop operator workstation console, while remaining usable on tablet and narrow screens.
- **Runtime model:** Local inspection backend (ONNX + RegexSet + SQLite) with zero external LLM calls; standard web font CDNs (such as Google Fonts) are permitted for the frontend UI.
- **Core workflows:**
  1. Live monitoring of inspections, block rates, category hits, and streaming events (SSE).
  2. Deep-dive event inspection and false-positive/confirmed-threat triage in the Review Queue.
  3. Interactive prompt testing and stage-by-stage verification in the Playground.
  4. Policy tuning across built-in and custom Risk Profiles (`default`, `coding_assistant`, `strict_enterprise`).
  5. Managing malicious prototypes and benign anchors in the Vector Corpus.

## Capabilities and Constraints

- **Pipeline & Backend:** Rust/Axum API (`POST /v1/inspect`, `/api/*`, `GET /api/events/stream`) with 500ms fail-closed timeout, 3-pass normalizer, 88-rule `RegexSet` across 8 attack families, local FastEmbed `AllMiniLML6V2` ONNX embeddings with benign suppression, and SQLite WAL storage.
- **Frontend Contract:** Vite + React 19 + TypeScript SPA served via Axum static fallback; must preserve component/API contracts verified by the E2E suite (`MetricsCards.tsx`, `EventLogTable.tsx`, `ProfileManager.tsx`, `Playground.tsx`, `ReviewQueueView.tsx`, `/v1/inspect`, `/v1/health`, `/api/metrics`).
- **Zero External LLM Dependency:** All prompt classification runs locally; no external model API calls are permitted in the inspection path. (Frontend UI assets such as Google Fonts do not require strict air-gapping.)

## Brand Commitments

- **Product Name:** `Prompt Firewall` (Prompt Firewall operator console)

## Evidence on Hand

- Architecture, 27-feature inventory (`F01`–`F27`), and API/model contracts documented in `PROJECT.md`.
- Curated seed attack corpus in `data/attack_corpus.jsonl` and live/mocked E2E test suite in `tests/e2e/`.
- No customer testimonials, external benchmarks, or commercial licensing claims exist in the repository; future surfaces must not fabricate them.

## Product Principles

1. **Local & Fail-Closed by Default:** Every inspection executes locally within strict latency bounds and defaults to safe blocking on timeout or error.
2. **Evidence Over Mystery:** Every verdict exposes the exact normalization passes, matched rules, and vector similarities that produced it.
3. **Human Feedback Tightens the Loop:** False-positive triage feeds directly back into benign anchors, muted rules, and profile weights without rebuilding or redeploying.
4. **Shared Signal Vocabulary:** Engineers testing policies and analysts triaging live traffic work from the same profiles, metrics, and inspection trace.

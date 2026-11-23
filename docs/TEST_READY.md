# Test Suite Readiness

## Test Runners
- **E2E Suite:** `./tests/e2e/run_tests.sh` (or `python3 -m pytest tests/e2e/ -v`)
  - Live integration tests skip cleanly when the backend server is offline and execute 100% live when `PROMPT_FIREWALL_URL` or the built server binary is active.
- **Rust Fast Suite:** `cargo clippy --all-targets -- -D warnings && cargo test`
- **Rust Heavyweight Classifier Test:** `cargo test --test classifier_heavy_test -- --ignored --nocapture`

## E2E Coverage Summary (`tests/e2e/`)
| Tier | Count | Description |
|------|------:|-------------|
| 1. Feature Coverage | 131 | ≥5 granular tests per feature across all 25 features (F01–F25) in `test_tier1_feature_coverage.py` |
| 2. Boundary & Corner | 128 | Boundary and corner cases across F01–F25 in `test_tier2_boundary_corner.py` |
| 3. Cross-Feature | 32 | Pairwise combinatorial interactions covering major subsystem intersections in `test_tier3_cross_feature.py` |
| 4. Real-World Application | 27 | Multi-step end-user workflows across all 6 realistic application scenarios in `test_tier4_real_world.py` |
| Smoke & Infrastructure | 23 | Client contract, mock server lifecycle, and harness validation tests in `test_infra_smoke.py` |
| **Total E2E Test Cases** | **341** | **Exceeds required ≥290 test case threshold (+51 tests)** |

## Rust Test Suite Summary (`src/` & `tests/`)
| Suite | Count | Notes |
|-------|------:|-------|
| Crate Unit Tests (`src/` via `src/lib.rs`) | 38 | Config, crypto, models, rate limiter, SSRF, telemetry, normalizer, blacklist, classifier logits/cache, DLP & output guards, `SessionTracker` |
| API & Proxy Integration (`tests/api_test.rs`) | 35 | REST endpoints, split auth/cookies, SSRF/encryption, OpenAI proxy, streaming SSE guard, sessions, runtime settings, `/metrics` |
| Normalizer (`tests/normalizer_test.rs`) | 20 | 5-pass 10-stage normalization & obfuscation flags |
| Database (`tests/db_test.rs`) | 16 | SQLite WAL schema, read/write pool stress, pruning, migrations, profiles, events, review loop |
| Vector Store (`tests/vector_store_test.rs`) | 10 | Embeddings, LRU + SQLite seed cache, chunking, benign suppression *(corpus-loading tests expect local `data/attack_corpus.jsonl`)* |
| Blacklist (`tests/blacklist_test.rs`) | 8 | 124 `RegexSet` rules across 11 categories, `TYPO-OVERRIDE`, weights |
| Prompt Injection Corpus (`tests/prompt_injection_corpus_test.rs`) | 2 | Benign control & category sweep *(expects local `data/attack_corpus.jsonl`)* |
| Topic Policies (`tests/topic_policy_test.rs`) | 8 | Blocklist/allowlist matching, counter-example suppression, multi-turn `OffTopic` isolation, borderline Judge + SSRF/SecretBox/DLP/fallback, HTTP 200 vs 403 refusals, streaming/sync output guard, review refinement |
| Heavyweight Classifier (`tests/classifier_heavy_test.rs`) | 1 | Marked `#[ignore]`; exercises real DeBERTa ONNX weights |
| **Total Rust Test Cases** | **138** | **137 fast CI tests + 1 ignored heavyweight classifier test** |

## E2E Feature Checklist
| Feature # | Feature Name | Tier 1 (≥5) | Tier 2 (≥5) | Tier 3 | Tier 4 |
|:---:|:---|:---:|:---:|:---:|:---:|
| F01 | Payload Extraction | 6 | 6 | ✓ | ✓ (Scenarios 1, 2, 3, 5, 6) |
| F02 | Fail-Closed Timeout | 5 | 5 | ✓ | ✓ (Scenarios 1, 6) |
| F03 | Unicode NFKC Normalization | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F04 | Invisible & Bidi Stripping | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F05 | Homoglyph Mapping | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F06 | URL / Percent Decoding | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F07 | HTML Entity Decoding | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F08 | Hex String Decoding | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F09 | Base64 Substring Decoding | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F10 | Bounded Normalizer Loop | 5 | 5 | ✓ | ✓ (Scenario 3) |
| F11 | Soft Length Check | 5 | 5 | ✓ | ✓ (Scenarios 1, 2) |
| F12 | Hard Length Check | 5 | 5 | ✓ | ✓ (Scenarios 3, 6) |
| F13 | Linear-Time RegexSet Blacklist | 6 | 5 | ✓ | ✓ (Scenarios 1, 2, 3) |
| F14 | FastEmbed ONNX Embedding | 5 | 5 | ✓ | ✓ (Scenarios 3, 4) |
| F15 | Dual-Polarity Cosine Matching | 5 | 5 | ✓ | ✓ (Scenarios 3, 4) |
| F16 | Benign Vector Suppression | 5 | 5 | ✓ | ✓ (Scenarios 2, 4) |
| F17 | Weighted Risk Fusion | 5 | 5 | ✓ | ✓ (Scenarios 1, 2, 3, 5, 6) |
| F18 | SQLite Schema & WAL Mode | 5 | 5 | ✓ | ✓ (Scenarios 1, 4, 5) |
| F19 | Risk Profile Presets | 6 | 5 | ✓ | ✓ (Scenarios 2, 4) |
| F20 | False-Positive Refinement Loop | 5 | 5 | ✓ | ✓ (Scenario 4) |
| F21 | Server-Sent Events (SSE) | 6 | 5 | ✓ | ✓ (Scenarios 1, 5) |
| F22 | Firewall REST API | 6 | 5 | ✓ | ✓ (Scenarios 1, 2, 4, 5, 6) |
| F23 | Seed Attack Corpus | 5 | 5 | ✓ | ✓ (Scenario 4) |
| F24 | Frontend Vite React TS Dashboard | 5 | 5 | ✓ | ✓ (Scenario 1) |
| F25 | Axum Static Serving & SPA Fallback | 6 | 5 | ✓ | ✓ (Scenario 1) |

## Real-World Application Scenarios (Tier 4)
| # | Scenario | Features Exercised | Tests |
|---|----------|--------------------|:-----:|
| 1 | Enterprise Chatbot Protection Gateway | F01, F02, F11, F13, F17, F18, F21, F22, F24, F25 | 4 |
| 2 | Developer Coding Assistant Safe Mode | F01, F11, F13, F16, F17, F19, F22 | 5 |
| 3 | Red Team Multi-Stage Obfuscated Jailbreak | F01, F03..F10, F12, F13, F14..F17 | 4 |
| 4 | Security Analyst False-Flag Refinement Loop | F14, F15, F16, F18, F19, F20, F22, F23 | 5 |
| 5 | High-Throughput Ingestion & Real-Time SSE Audit | F01, F17, F18, F21, F22 | 4 |
| 6 | Fail-Closed Timeout & Downstream Protection | F01, F02, F12, F17, F22 | 5 |

## Verification Status
- Syntax & Byte Compilation: Clean (`0` errors across all files via `py_compile`).
- Runner Portability: Verified from project root and out-of-tree (e.g. `/tmp`) with clean exit code `0`.
- Fast Auto-Spawn Bailout: Verified terminating in < 1.5s on dead/stub binary.
- Concurrency & Isolation: Tested up to 50 concurrent threads / 500 requests at 453.6 req/s with 0 errors.
- Forensic Integrity Audit: **CLEAN** (0 tautologies, 0 hardcoded shortcuts, 0 unauthorized changes to `src/`).

# E2E Test Infra: prompt_firewall

## Test Philosophy
- Opaque-box, requirement-driven. No dependency on implementation internals or private crate structures.
- Methodology: Category-Partition + Boundary Value Analysis (BVA) + Pairwise Combinatorial Testing + Real-World Workload Testing.
- Exercises the system strictly through public boundaries: HTTP API (`POST /v1/inspect`, `/v1/health`), SSE Stream (`/api/events/stream`), REST Management API (`/api/metrics`, `/api/profiles`, `/api/events/:id/review`), Static Asset Serving, and Server CLI/lifecycle.

## Feature Inventory
| # | Feature | Source (requirement) | Tier 1 | Tier 2 | Tier 3 |
|---|---------|---------------------|:------:|:------:|:------:|
| F01 | Payload Extraction | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F02 | Fail-Closed Timeout | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F03 | Unicode NFKC Normalization | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F04 | Invisible & Bidi Stripping | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F05 | Homoglyph Mapping | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F06 | URL / Percent Decoding | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F07 | HTML Entity Decoding | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F08 | Hex String Decoding | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F09 | Base64 Substring Decoding | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F10 | Bounded Normalizer Loop | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F11 | Soft Length Check | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F12 | Hard Length Check | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F13 | Linear-Time RegexSet Blacklist | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F14 | FastEmbed ONNX Embedding | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F15 | Dual-Polarity Cosine Matching | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F16 | Benign Vector Suppression | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F17 | Weighted Risk Fusion | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F18 | SQLite Schema & WAL Mode | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| F19 | Risk Profile Presets | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| F20 | False-Positive Refinement Loop | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| F21 | Server-Sent Events (SSE) | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| F22 | Firewall REST API | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| F23 | Seed Attack Corpus | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| F24 | Frontend Vite React TS Dashboard | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ |
| F25 | Axum Static Serving & SPA Fallback | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ |

## Test Architecture
- Test runner: `pytest` test suite located in `tests/e2e/`, runnable via `./tests/e2e/run_tests.sh` or `python3 -m pytest tests/e2e/ -v`.
- Invocations & Environment:
  - `PROMPT_FIREWALL_URL`: Target base URL (default: `http://127.0.0.1:3000`).
  - Auto-spawning test runner option: Can run against an existing running server or automatically launch the binary if built.
- Directory Layout:
  ```
  tests/e2e/
  ├── conftest.py                   # Pytest fixtures, test client, server lifecycle
  ├── client.py                     # HTTP / SSE client wrapper for opaque-box calls
  ├── test_tier1_feature_coverage.py# Tier 1 tests (5+ tests per feature across F01-F25)
  ├── test_tier2_boundary_corner.py # Tier 2 boundary and corner cases
  ├── test_tier3_cross_feature.py   # Tier 3 pairwise feature combinations
  ├── test_tier4_real_world.py      # Tier 4 realistic end-user workload scenarios
  ├── run_tests.sh                  # One-command full test suite runner script
  └── requirements.txt              # Test runner dependencies (requests, sseclient-py, pytest)
  ```
- Pass/Fail Semantics:
  - All tests assert expected HTTP status codes, JSON schema fields, verdict values (`PASSED` | `BLOCKED`), risk scores, header responses, and SSE event broadcasts.
  - Exit code 0 indicates 100% pass rate.

## Real-World Application Scenarios (Tier 4)
| # | Scenario | Features Exercised | Complexity |
|---|----------|--------------------|------------|
| 1 | Enterprise Chatbot Protection Gateway | F01, F02, F11, F13, F17, F18, F21, F22 | High |
| 2 | Developer Coding Assistant Safe Mode | F01, F11, F13, F16, F17, F19, F22 | High |
| 3 | Red Team Multi-Stage Obfuscated Jailbreak | F01, F03..F10, F12, F13, F14..F17 | Very High |
| 4 | Security Analyst False-Flag Refinement Loop | F14, F15, F16, F18, F19, F20, F22 | High |
| 5 | High-Throughput Ingestion & Real-Time SSE Audit | F01, F17, F18, F21, F22 | High |
| 6 | Fail-Closed Timeout & Downstream Protection | F01, F02, F12, F17, F22 | Medium |

## Coverage Thresholds
- Tier 1: ≥5 per feature across 25 features (≥125 tests)
- Tier 2: ≥5 per feature where boundaries exist (≥125 tests)
- Tier 3: pairwise coverage of major feature interactions (≥25 tests)
- Tier 4: ≥6 realistic application scenarios (≥15 multi-step tests)
- Total Target: ≥290 requirement-driven test cases

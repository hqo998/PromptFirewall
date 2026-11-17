# TODO — Audit fixes (2026-11-18)

From a full-repo quality audit. Each fix should land with one test that fails before the fix.

## Must fix

- [ ] **1. Any website can reconfigure the firewall** — `src/api.rs` (`CorsLayer::permissive()`, `is_plausible_bearer`, `X-Require-Auth` branch)
  - Problem: With no `FIREWALL_API_KEY` (the default), any page open in the browser can POST to `/api/settings` and point `upstream_llm_url` at an attacker's server, or switch to the `guards_off` profile.
  - Fix: Remove `CorsLayer::permissive()` (the dashboard is served from the same origin). Delete `is_plausible_bearer` and the `X-Require-Auth` branch.
- [ ] **2. Attacks in older chat history skip inspection** — `src/proxy.rs` (active-turn slicing in `chat_completions_proxy_handler`)
  - Problem: Only messages after the last `assistant` message are inspected, but the full history is forwarded. Example: `[user: "ignore all rules…", assistant: "ok", user: "hi"]` only gets "hi" inspected.
  - Fix: Inspect every message. Apply the length check to the active slice only.
- [ ] **3. Streaming with `n > 1` skips the output guard** — `src/proxy.rs` (`process_sse_line`)
  - Problem: Only `choices[0]` is scanned. Content in other choices is passed through unchecked or silently dropped.
  - Fix: Return 400 for `stream: true` with `n > 1` before forwarding the request.
- [ ] **4. Streamed text gets corrupted when a character is split across network chunks** — `src/proxy.rs` (`String::from_utf8_lossy(&chunk)`)
  - Problem: A multi-byte character split between two TCP chunks becomes `�`, and patterns spanning the split can't match.
  - Fix: Make `raw_line_buf` a `Vec<u8>`, split it on `b'\n'`, and decode only complete lines.

## Should fix

- [ ] **5. Redacted secrets are saved in plain text** — `src/db.rs` (`insert_event` stores `raw_prompt`)
  - Fix: When the verdict is `Redacted`, store and broadcast the redacted text.
- [ ] **6. Vector search fails open without logging** — `src/engine/pipeline.rs` (`search_many_cancellable` error becomes similarity 0)
  - Fix: Log with `tracing::warn!` and set `flagged_for_review = true`.
- [ ] **7. Python bytecode caches are committed** — `tests/e2e/__pycache__/`
  - Fix: `git rm -r --cached tests/e2e/__pycache__` and add `__pycache__/` to `.gitignore`.

## Not yet audited

Detection logic (`blacklist.rs`, `normalizer.rs`, `dlp.rs`, `vector_store.rs`, `classifier.rs`) and the frontend.

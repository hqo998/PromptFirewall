# TODO

## Metrics API: what the backend sends vs what the dashboard needs

`GET /api/metrics` ([src/db.rs](src/db.rs) `get_metrics`, [src/models.rs](src/models.rs) `MetricsSummary`) doesn't send everything the dashboard uses.
For now, `getMetrics` in [frontend/src/api/client.ts](frontend/src/api/client.ts) translates the response and fills the missing fields with placeholders.

- [ ] **Blocked count and block rate per category**
  - The backend only sends a count per category: `category_stats: { [category]: count }`.
  - The frontend sets `blocked` and `block_rate` to `0`, so the panel shows "0 blocked (0%)" until events arrive while the page is open.
  - Fix: change the category query to something like
    `SELECT primary_category, COUNT(*), SUM(verdict = 'BLOCKED') FROM security_events GROUP BY primary_category`
    and send `{ count, blocked, block_rate }` for each category.
- [ ] **Timeline data**
  - The backend sends no timeline, so the frontend uses `[]` and the "Traffic & Threat Timeline" chart always shows "Awaiting traffic activity…".
  - Fix: add a `timeline: [{ timestamp, passed, blocked }]` field, bucketed by time (e.g. per minute or hour, over a recent window).
- [ ] **Update the spec and tests**
  - Update the `GET /api/metrics` description in [PROJECT.md](PROJECT.md) (around line 99) to include the new fields.
  - Update the F24 tests in [tests/e2e/test_tier2_boundary_corner.py](tests/e2e/test_tier2_boundary_corner.py) and [tests/db_test.rs](tests/db_test.rs) to check them.
- [ ] **Remove the frontend workaround**
  - Once the backend sends the full data, simplify `getMetrics` in `client.ts`.
  - Or decide to keep the field renaming (`total_requests` → `total_inspections`, `block_rate` 0–1 → `block_rate_pct`) and remove only the placeholder values.

# Review Queue
- [ ] Make it so that prompt messages are truncated in the review queue table so it doesnt cause horizontal scrolling.
- [ ] It should show the last 10 results by default, and you can go through pages of results in the queue, should be able to filter by categories, date range, policy rule IDs triggered, severity level, verdict (pass/block), verdict counts, and search by any of the fields.
- [ ] Error pressing mark as FP (Error updating event: TypeError: Cannot read properties of undefined (reading 'id'))

# Dashboard Tables
- [ ] Headers should be clickable to sort by column for sortable metrics.

# Playground
- [ ] Add a way to refine database in the playground prompts, e.g. currently the benign code prompt template flags as suspicious.
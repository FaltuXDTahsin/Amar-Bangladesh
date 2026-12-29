# FINAL_TEST_REPORT — GitCloud Beta v2 (Round 7, v2.7.0)

## Round 7 — clean audit cycle (2026-12-12, no code change)

Round 007 is the post-fix clean-audit cycle: two independent sweeps found no
new actionable findings and no production code changed. The full suite was
re-run on a fresh local D1 (working tree) and again from the extracted final
ZIP with its own fresh local D1 — **481 passed / 0 failed in both runs**.

## Round 6 execution (2026-12-12, Node v24.23.0, wrangler 3.114.17, Miniflare + FRESH local D1)

| Suite (command) | Working tree, fresh D1 | Final ZIP (extracted, own fresh D1) |
|---|---|---|
| tests/api.test.js | 81 passed / 0 failed | 81 passed / 0 failed |
| tests/github-wire.test.js | 37 passed / 0 failed | 37 passed / 0 failed |
| tests/oauth-flow.test.js | 60 passed / 0 failed | 60 passed / 0 failed |
| tests/security-regressions.test.js | 49 passed / 0 failed | 49 passed / 0 failed |
| tests/round2-security.test.js | 70 passed / 0 failed | 70 passed / 0 failed |
| tests/round3-security.test.js | 68 passed / 0 failed | 68 passed / 0 failed |
| tests/round4-security.test.js | 77 passed / 0 failed | 77 passed / 0 failed |
| tests/round5-security.test.js | 18 passed / 0 failed | 18 passed / 0 failed |
| tests/round6-security.test.js (new) | 21 passed / 0 failed | 21 passed / 0 failed |
| tests/github.test.js (live GitHub) | SKIPPED — no credentials | SKIPPED |

TOTAL EXECUTED: **481 passed / 0 failed** on a fresh local D1
(`rm -rf .wrangler/state && npm test`). The final ZIP was then extracted to a
clean directory and the SAME full suite was executed from the extracted tree
with its own fresh local D1 — also **481 passed / 0 failed**. The live-GitHub
suite auto-skips without credentials and was never reported as passing.

## What Round 6 verified

- **No inline script on the share landing page**: the editor upload widget is
  the external static script `/js/share-upload.js` (served, JavaScript content
  type, `data-token` read, same-origin `fetch`, no `innerHTML` assignment), and
  the landing still renders the upload controls.
- **CSP everywhere the Worker generates responses**: landing, password page,
  exhausted page and API JSON carry `default-src 'none'; script-src 'self';
  style-src 'unsafe-inline'; ...`; the static SPA index keeps its `_headers`
  CSP.
- **Widget endpoint path still works end to end**: upload/start → chunk →
  complete.
- **Round 004/005 fixes intact**: signed seen-cookie retention, atomic use
  count, atomic password limiter, note privacy, password rotation, capped
  bodies, folder-row minimization.

## Skipped / not executable (unchanged, honest disclosure)

- `tests/github.test.js` requires GITHUB_TEST_TOKEN / GITHUB_TEST_OWNER /
  GITHUB_TEST_REPO (live GitHub repo). Credentials are intentionally never
  requested. It auto-skips and prints the reason.
- Workers Rate Limiting bindings (AUTH_RATE / SHARE_RATE) cannot execute under
  Miniflare. The share-password limiter that protects the highest-risk path
  is D1-backed and IS exercised (including 12-way concurrency).
- A browser-level test of the external widget's click handler is not possible
  in this harness (no DOM); the script is served/inspected and its API calls
  are exercised end to end.
- The wrangler LOCAL relay restarts the isolate after a request body is
  abandoned mid-stream (the 413 tests). Round 004/005 suites run those on
  dedicated instances with the 413 as the final request; production
  Cloudflare terminates abandoned bodies at the edge without a restart.

## History

- Round 1 (v2.2.0): 227/0; Round 2 (v2.3.0): 297/0; Round 3 (v2.4.0):
  365/0; Round 4 (v2.5.0): 442/0; Round 5 (v2.6.0): 460/0; Round 6 (v2.7.0):
  481/0; Round 7 (audit-only, v2.7.0): 481/0 (working tree + extracted ZIP).
  Exact per-suite counts and commands are in TEST_HISTORY.md.

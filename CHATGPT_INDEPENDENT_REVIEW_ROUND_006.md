# GitCloud Beta v2 — Audit Round 006 (v2.7.0)

Date: 2026-12-12
Base version: v2.6.0 (gitcloud-beta-v2-round-005.zip)
Deliverable: v2.7.0 (gitcloud-beta-v2-round-006.zip)

## Context

Round 006 is the next iteration of the continuous autonomous audit loop. After
Rounds 004–005 fixed the reviewed max_uses regression and six follow-up
findings, the remaining documented gap in the same risk class was the
worker-generated share landing page's inline upload widget, which prevented a
Content-Security-Policy on that page (known-limitation #14/#15 since Round 3).
One finding was fixed; the full suite passes with 481 tests on a fresh local D1.

## Finding and fix

| ID | Severity | Finding | Fix |
|---|---|---|---|
| R6-1 | LOW | The share landing page embedded the editor upload widget as an inline `<script>`, so worker-generated HTML could not carry a CSP with `script-src 'self'` (it would have blocked the widget). Any future escaping regression on that page would have had no CSP backstop. | The widget now lives in the static asset `public/js/share-upload.js` and is loaded via `<script src="/js/share-upload.js" data-token="…" defer></script>` (token server-set and HTML-escaped; `/s/<token>` path fallback in the script). Worker-generated responses now carry `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`. Static assets keep their own stricter CSP from `public/_headers`. |

`style-src 'unsafe-inline'` remains necessary for the small inline `<style>`
blocks on the landing/password pages; no inline script remains. The external
script uses same-origin `fetch` only and `textContent` (no `innerHTML`).

## Regression tests (21 — `tests/round6-security.test.js`)

- Landing page: no bare inline `<script>`; references the external
  `/js/share-upload.js` with the correct `data-token`; upload controls present.
- External widget: served with a JavaScript content type; reads
  `dataset.token`, uses `fetch`, never assigns `innerHTML`.
- CSP: present on the landing page, password page, exhausted page and
  worker-generated JSON; `script-src 'self'` (no inline script allowance);
  static SPA index keeps its `_headers` CSP.
- Widget endpoint path: `upload/start` → chunk → complete works end to end.

## Test-suite contract update (not a weakening)

`tests/api.test.js` previously asserted the landing HTML contained the
inline script's `/api/share/<token>/upload/start` string. It now asserts the
landing references `/js/share-upload.js`, renders the upload controls, and
contains no bare inline `<script>` — the same user-facing capability (editor
landing offers upload) under the stronger CSP-safe implementation. Assertion
count unchanged (81).

## Full-suite verification (fresh local D1, `npm test`)

| Suite | Result |
|---|---|
| api.test.js | 81 / 0 |
| github-wire.test.js | 37 / 0 |
| oauth-flow.test.js | 60 / 0 |
| security-regressions.test.js | 49 / 0 |
| round2-security.test.js | 70 / 0 |
| round3-security.test.js | 68 / 0 |
| round4-security.test.js | 77 / 0 |
| round5-security.test.js | 18 / 0 |
| round6-security.test.js (NEW) | 21 / 0 |
| **Total** | **481 passed / 0 failed** |

The live-GitHub suite (`tests/github.test.js`) auto-skips without credentials
and is never reported as passing.

## Honest notes

- A browser-level test of the widget's click handler is not possible in this
  harness (no DOM). The external script is served and inspected, and the exact
  API calls it makes are exercised end to end.
- No test was removed or weakened; the api.test change is a behavioral
  contract update to the stronger implementation.
- Rate-limiting bindings remain untestable under Miniflare (unchanged
  environment limitation).
- No deployment was attempted and no real Cloudflare resources were modified.

## Deployment posture (honest)

NOT VERIFIED — MORE WORK REQUIRED before any production deployment claim:
- No live Cloudflare deployment was attempted (per directive).
- Live GitHub API path remains verified only against the local protocol
  emulator until `tests/github.test.js` is run with real credentials.
- Production multi-isolate D1 behavior remains verified only under local
  Miniflare.

## Next-round pointers

The audit loop continues (Round 007+). Remaining documented items are
architecture/feature-level, none blocking: GitHub blob GC for abandoned
uploads; D1 CHECK constraints via table rebuild; `github.js` fetch timeouts;
`SESSION_SECRET` remains reserved/unused. The loop should keep going until
consecutive audit cycles produce no new actionable findings.

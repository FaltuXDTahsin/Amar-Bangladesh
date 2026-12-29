# TEST_HISTORY — GitCloud Beta v2

## Round 1 — 2026-12-10

Environment: Linux sandbox, Node v24.23.0, wrangler 3.114.17 (unstable_dev /
Miniflare + local D1), GITHUB_MOCK=1 for integration suites. Real GitHub API
suite requires credentials that are intentionally NOT present (no user
credentials are ever requested).

### Executed (fully)

| Suite | Command | Passed | Failed |
|---|---|---|---|
| API integration | `node tests/api.test.js` | 81 | 0 |
| GitHub wire (real client vs. local protocol emulator) | `node tests/github-wire.test.js` | 37 | 0 |
| OAuth flow (real code path vs. emulator) | `node tests/oauth-flow.test.js` | 60 | 0 |
| Security regressions (NEW, Round 1) | `node tests/security-regressions.test.js` | 49 | 0 |
| **Total** | | **227** | **0** |

### Skipped (documented, never fabricated)

| Suite | Reason | Command to run with creds |
|---|---|---|
| tests/github.test.js | Requires GITHUB_TEST_TOKEN / GITHUB_TEST_OWNER / GITHUB_TEST_REPO (live GitHub repo). Auto-skips and prints the reason. | `GITHUB_TEST_TOKEN=… GITHUB_TEST_OWNER=… GITHUB_TEST_REPO=… node tests/github.test.js` |

### Execution notes
- Suites were run against a fresh local D1 (`rm -rf .wrangler/state && npx
  wrangler d1 migrations apply gitcloud-beta-v2 --local`). Re-running suites
  repeatedly against the same persistent local DB can trip assertions that
  count records (e.g. `repos.length === 1`); this is test-state pollution, not
  a code defect — reset the local state between runs.
- Rate limiting bindings (AUTH_RATE / SHARE_RATE) are Cloudflare production
  bindings and cannot be exercised by Miniflare in this environment; the
  plumbing is best-effort and documented. This is an environment limitation,
  not a passing claim.

### New coverage added in Round 1
- Production secret enforcement (encrypt/decrypt/requireSecret) incl. rotation
  and tamper cases.
- safeNextPath open-redirect matrix (7 cases).
- validName filename matrix (13 cases).
- Worker-level: security headers on 200/404; invalid folder names rejected at
  the API; `repo_not_github` safe failure; suffix-Range correctness;
  oversized-chunk 413 pre-check; password-gated share enforcement (list,
  upload, wrong/correct password).

## Round 2 — 2026-12-10

Environment: identical to Round 1 (Linux sandbox, Node v24.23.0, wrangler
3.114.17 / unstable_dev + local D1, GITHUB_MOCK=1 in explicit
NODE_ENV=development). All suites ran against a FRESH local D1
(`rm -rf .wrangler/state && npx wrangler d1 migrations apply
gitcloud-beta-v2 --local`).

### Executed (fully)

| Suite | Command | Passed | Failed |
|---|---|---|---|
| API integration | `node tests/api.test.js` | 81 | 0 |
| GitHub wire (real client vs. local protocol emulator) | `node tests/github-wire.test.js` | 37 | 0 |
| OAuth flow (real code path vs. emulator) | `node tests/oauth-flow.test.js` | 60 | 0 |
| Security regressions (Round 1) | `node tests/security-regressions.test.js` | 49 | 0 |
| Round 2 security regressions (NEW) | `node tests/round2-security.test.js` | 70 | 0 |
| **Total** | | **297** | **0** |

### Skipped (documented, never fabricated)

| Suite | Reason |
|---|---|
| tests/github.test.js | Auto-skips without GITHUB_TEST_TOKEN/OWNER/REPO (live GitHub repo). Credentials are intentionally never requested in this environment. Output: `[github.test] SKIP — not run.` |

### Round 2 new coverage (70 tests) — mapped to findings
- F1 (R1/R2): forged `seen_<token>=1` cookie counted and share exhausts at
  max_uses (previously unlimited); garbage cookie values counted; server-issued
  HMAC-signed seen cookie honored without double counting; tampered cookie
  value rejected and re-counted; 8-way parallel race at max_uses=1 → exactly 1
  grant, 7× 410, use_count === 1; unlimited shares unaffected.
- F2 (R3/R4/R5): full production/development mock matrix (7 env combinations ×
  4 predicates); requireSecret/encryptToken refuse fallback with GITHUB_MOCK=1
  outside development; dev+mock keeps the fallback (harnesses keep working);
  `/auth/test-login` → 404 with a real NODE_ENV=production + GITHUB_MOCK=1
  worker instance; /api/health and /api/me report mock:false there; control
  assertions prove the route/statuses still work in development.
- F3 (R6/R7/R8/R9): readBodyCapped unit tests (missing Content-Length oversize
  → 413; lying Content-Length=100 vs. actual 128 KiB → 413; exact-cap pass;
  bodyless request); HTTP-level missing-CL oversize streams → 413 on both owner
  and share chunk endpoints; inflation attack (declared 100000, chunk of
  150000) → 400 chunk_size_mismatch; exact-size legit multi-chunk upload
  completes and downloads intact; single-shot 5 MiB editor upload completes
  (previously 409 incomplete); single-shot over the operator cap → 413 before
  buffering; shareUploadCap default 64 MiB unit tests.

### Execution notes (honest disclosure)
- Three worker instances are booted by tests/round2-security.test.js
  (development, abort-dedicated, production). This is deliberate: wrangler's
  LOCAL relay restarts the isolate after a request whose body is abandoned
  (mid-stream cancel or an early 413 that never reads the body) and answers the
  following request with a one-off 503 ("Your worker restarted mid-request…
  retry"). The suite orders body-abandoning requests last per instance and
  retries once on that specific 503. This is a local-dev artifact only; on
  production Cloudflare, canceled uploads are terminated at the edge and the
  413 is delivered normally. No server behavior was weakened to make tests
  pass — the early-413-without-reading behavior is exactly the memory-safety
  property under test.
- Rate-limit bindings remain untestable under Miniflare (unchanged limitation).

## Round 3 — 2026-12-11

Environment: identical to Rounds 1–2 (Linux sandbox, Node v24.23.0, wrangler
4.173.1 CLI / unstable_dev Miniflare + local D1, GITHUB_MOCK=1 in explicit
NODE_ENV=development). Full suite run against a FRESH local D1
(`rm -rf .wrangler/state && npx wrangler d1 migrations apply
gitcloud-beta-v2 --local` — 3 migrations applied: 0001, 0002, 0003).

### Executed (fully) — `npm test` order, fresh D1

| Suite | Command | Passed | Failed |
|---|---|---|---|
| API integration | `node tests/api.test.js` | 81 | 0 |
| GitHub wire (real client vs. local protocol emulator) | `node tests/github-wire.test.js` | 37 | 0 |
| OAuth flow (real code path vs. emulator) | `node tests/oauth-flow.test.js` | 60 | 0 |
| Security regressions (Round 1) | `node tests/security-regressions.test.js` | 49 | 0 |
| Round 2 security regressions | `node tests/round2-security.test.js` | 70 | 0 |
| **Round 3 security regressions (NEW)** | `node tests/round3-security.test.js` | **68** | **0** |
| **Total** | | **365** | **0** |

A second full-suite pass was executed on a REUSED (non-reset) local D1 to
prove the Round 3 suite is robust to test-state pollution; the Round 3 suite
uses dynamic quota-proportional upload sizes and invariant-style assertions
(at-most-one-winner, used_bytes <= quota_bytes) that hold on any database
state. Result on reused D1: 68 passed / 0 failed for the round3 suite.

### Skipped (documented, never fabricated)

| Suite | Reason | Command to run with creds |
|---|---|---|
| tests/github.test.js | Requires GITHUB_TEST_TOKEN / GITHUB_TEST_OWNER / GITHUB_TEST_REPO (live GitHub repo). Auto-skips and prints the reason. | `GITHUB_TEST_TOKEN=… GITHUB_TEST_OWNER=… GITHUB_TEST_REPO=… node tests/github.test.js` |

### Not executable in this environment (honest disclosure)
- Workers Rate Limiting bindings (AUTH_RATE / SHARE_RATE) cannot execute under
  Miniflare — unchanged from Round 1. Round 3 makes this moot for the highest
  risk path: share password brute force is now throttled by the D1-backed
  limiter (share_pw_attempts), which IS exercised (11-attempt lockout test).
- The black-box tests cannot observe memory-buffering timing; the
  "oversized body is never fully buffered" property of R3-2 is verified by
  the readBodyCapped unit tests (cap enforced on streamed bytes) and code
  inspection (no request.arrayBuffer() remains on any chunk path), not by an
  HTTP-level test.
- The double-complete race surfaces as 409 (claim lost) or 404 (winner
  already deleted the session) depending on local serialization timing; the
  assertion accepts both structured outcomes — the invariant tested is
  "exactly one file is born", which holds either way.
- Admin demotion (R3-5) required a SECOND worker instance with a different
  ADMIN_GITHUB_LOGINS config; it is executed in-suite (not skipped), but note
  it shares the local D1 with the first instance.

### Test-suite adjustments in Round 3 (behavioral contract updates, no weakened security assertions)
- `is_admin` in /api/me is now a boolean (`!!`), matching
  dashboard.account(); two test assertions updated from `=== 1` to `=== true`.
- Anonymous /api/health no longer returns env/oauthBase/expectedCallbackUrl
  strings; three oauth-flow assertions updated to assert the WITHHOLDING (the
  diagnostic booleans those tests originally checked are unchanged and still
  pass).
- All test clients mirror the narrowed CSRF exemption (logout now carries the
  CSRF header like the real SPA).

## Round 4 — 2026-12-12

Environment: Linux sandbox, Node v24.23.0, wrangler 3.114.17 (`unstable_dev` /
Miniflare + local D1), GITHUB_MOCK=1 in explicit NODE_ENV=development for the
worker-level suites. Full suite run against a FRESH local D1:
`rm -rf .wrangler/state && npm test` (migrations 0001, 0002 and 0003 are
applied by the suites themselves).

### Executed (fully) — `npm test` order, fresh D1

| Suite | Command | Passed | Failed |
|---|---|---|---|
| API integration | `node tests/api.test.js` | 81 | 0 |
| GitHub wire (real client vs. local protocol emulator) | `node tests/github-wire.test.js` | 37 | 0 |
| OAuth flow (real code path vs. emulator) | `node tests/oauth-flow.test.js` | 60 | 0 |
| Security regressions (Round 1) | `node tests/security-regressions.test.js` | 49 | 0 |
| Round 2 security regressions | `node tests/round2-security.test.js` | 70 | 0 |
| Round 3 security regressions | `node tests/round3-security.test.js` | 68 | 0 |
| **Round 4 security regressions (NEW)** | `node tests/round4-security.test.js` | **77** | **0** |
| **Total** | | **442** | **0** |

Exit code of `npm test`: 0. No suite crashed. The only suite not in `npm test`
is the live-GitHub one below.

### Skipped (documented, never fabricated)

| Suite | Reason | Command to run with creds |
|---|---|---|
| tests/github.test.js | Requires GITHUB_TEST_TOKEN / GITHUB_TEST_OWNER / GITHUB_TEST_REPO (live GitHub repo). Auto-skips and prints the reason. | `GITHUB_TEST_TOKEN=… GITHUB_TEST_OWNER=… GITHUB_TEST_REPO=… node tests/github.test.js` |

### Round 4 new coverage (77 tests) — mapped to the reviewed regression + audit findings
- R4-A: exhausted share with an existing valid signed seen cookie retains
  download, meta and landing access (the exact review scenario); use_count
  stays 1.
- R4-B: new visitor after exhaustion is rejected on download (410
  share_exhausted), meta (410) and landing (410 page); no recount.
- R4-C: forged plain `seen_<token>=1`, garbage value, tampered signature and a
  valid seen cookie replayed from another share are all rejected after
  exhaustion (token-bound HMAC).
- R4-D: password-protected share after exhaustion — existing access+seen
  cookies retained; new visitor landing is the exhausted page, not the
  password form; the correct password from a new visitor returns 410 and sets
  no access cookie; access cookie alone (no seen cookie) rejected; a valid
  seen cookie can re-enter the password on an exhausted share.
- R4-E/R4-F: expiry and revocation take precedence over a valid seen cookie
  (410 share_expired / share_revoked on download and landing).
- R4-G: 8 parallel first-time requests at max_uses=1 → exactly 1 grant and 7×
  410 with use_count === 1; then 4 signed-cookie requests retained alongside 4
  new visitors rejected, still use_count === 1.
- R4-H/R4-I: folder list and editor upload routes honor the same semantics
  (retained vs new visitor, no recount).
- R4-J: unlimited shares keep granting without counting; max_uses=0 grants
  nothing.
- R4-K: password brute-force limiter under 12-way concurrency — exactly 10
  requests reach PBKDF2 (401), 2 are refused pre-PBKDF2 (429), and the limiter
  stays locked afterwards (old read-then-upsert code lost every increment).
- R4-L: owner-private share note is returned by owner endpoints (create/get/
  list/update) but omitted from recipient `GET /api/share/:token`.
- R4-M: password rotation invalidates the old access cookie and the old
  password; the new password issues a fresh working access cookie.
- R4-N: `POST /s/:token/access` accepts a normal form body and rejects a
  100 KiB body with 413 before parsing (body cap on ACTUAL streamed bytes).
- Static anchors: resolveShare() contains no share_exhausted rejection, the
  seen-cookie check precedes the conditional UPDATE, and the atomic UPDATE
  text is unchanged.

### Execution notes (honest disclosure)
- The round-004 suite boots one local worker instance. The only
  body-abandoning request is the R4-N oversized `/access` body (the 413 aborts
  the body without draining it, which can make wrangler's LOCAL relay restart
  the isolate for the NEXT request). It is deliberately the final request of
  the suite, so the local-dev artifact cannot affect another assertion; the
  413 is asserted on the delivered response.
- The expiry test waits 2.3 s: expires_at is stored in integer seconds, so a
  1 s TTL can remain valid until the next second boundary. The wait makes the
  assertion deterministic; no timing-dependent flakiness was observed.
- `tests/round4-security.test.js` is included in the `npm test` script and in
  `test:security4`.
- Rate-limiting bindings remain untestable under Miniflare (unchanged
  environment limitation); the share-password limiter is D1-backed and is
  exercised by the Round 3 suite.

## Round 5 — 2026-12-12

Environment: Linux sandbox, Node v24.23.0, wrangler 3.114.17 (`unstable_dev` /
Miniflare + local D1), GITHUB_MOCK=1 in explicit NODE_ENV=development. Full
suite run against a FRESH local D1 (`rm -rf .wrangler/state && npm test`).

### Executed (fully) — `npm test` order, fresh D1

| Suite | Command | Passed | Failed |
|---|---|---|---|
| API integration | `node tests/api.test.js` | 81 | 0 |
| GitHub wire (real client vs. local protocol emulator) | `node tests/github-wire.test.js` | 37 | 0 |
| OAuth flow (real code path vs. emulator) | `node tests/oauth-flow.test.js` | 60 | 0 |
| Security regressions (Round 1) | `node tests/security-regressions.test.js` | 49 | 0 |
| Round 2 security regressions | `node tests/round2-security.test.js` | 70 | 0 |
| Round 3 security regressions | `node tests/round3-security.test.js` | 68 | 0 |
| Round 4 security regressions | `node tests/round4-security.test.js` | 77 | 0 |
| **Round 5 security regressions (NEW)** | `node tests/round5-security.test.js` | **18** | **0** |
| **Total** | | **460** | **0** |

Exit code of `npm test`: 0. No suite crashed. The live-GitHub suite below is
not part of `npm test`.

### Skipped (documented, never fabricated)

| Suite | Reason | Command to run with creds |
|---|---|---|
| tests/github.test.js | Requires GITHUB_TEST_TOKEN / GITHUB_TEST_OWNER / GITHUB_TEST_REPO (live GitHub repo). Auto-skips and prints the reason. | `GITHUB_TEST_TOKEN=… GITHUB_TEST_OWNER=… GITHUB_TEST_REPO=… node tests/github.test.js` |

### Round 5 new coverage (18 tests)
- Unit `readJsonCapped` (6): valid JSON parses; empty body → `{}`; invalid
  JSON → 400 `bad_body`; missing Content-Length 128 KiB stream → 413
  `body_too_large`; explicit 1 KiB cap rejects a 2 KiB body; small body under
  the cap parses.
- Worker (12): small JSON bodies still create repos/folders/files and start an
  editor upload; 200 KiB JSON on `POST /api/repos` → 413 `body_too_large`;
  the rejected request creates no repo (verified on a separate instance);
  200 KiB JSON on public `POST /api/share/:token/upload/start` → 413; legit
  small upload/start still succeeds; share list/meta folder rows omit
  `path`/`parentId` (incl. subfolder rows) while the owner folder endpoint
  still returns the full path.

### Execution notes (honest disclosure)
- The oversized-body tests run on DEDICATED worker instances with the 413 as
  the LAST request. A body-abandoning 413 can make wrangler's LOCAL relay
  restart the isolate for the following request (the round-002 artifact); the
  dedicated-instance design makes the artifact irrelevant. Side effects are
  checked on a separate verifier instance.
- Rate-limiting bindings remain untestable under Miniflare (unchanged
  environment limitation).

## Round 6 — 2026-12-12

Environment: Linux sandbox, Node v24.23.0, wrangler 3.114.17 (`unstable_dev` /
Miniflare + local D1), GITHUB_MOCK=1 in explicit NODE_ENV=development. Full
suite run against a FRESH local D1 (`rm -rf .wrangler/state && npm test`).

### Executed (fully) — `npm test` order, fresh D1

| Suite | Command | Passed | Failed |
|---|---|---|---|
| API integration | `node tests/api.test.js` | 81 | 0 |
| GitHub wire (real client vs. local protocol emulator) | `node tests/github-wire.test.js` | 37 | 0 |
| OAuth flow (real code path vs. emulator) | `node tests/oauth-flow.test.js` | 60 | 0 |
| Security regressions (Round 1) | `node tests/security-regressions.test.js` | 49 | 0 |
| Round 2 security regressions | `node tests/round2-security.test.js` | 70 | 0 |
| Round 3 security regressions | `node tests/round3-security.test.js` | 68 | 0 |
| Round 4 security regressions | `node tests/round4-security.test.js` | 77 | 0 |
| Round 5 security regressions | `node tests/round5-security.test.js` | 18 | 0 |
| **Round 6 security regressions (NEW)** | `node tests/round6-security.test.js` | **21** | **0** |
| **Total** | | **481** | **0** |

Exit code of `npm test`: 0. No suite crashed. The live-GitHub suite below is
not part of `npm test`.

### Skipped (documented, never fabricated)

| Suite | Reason | Command to run with creds |
|---|---|---|
| tests/github.test.js | Requires GITHUB_TEST_TOKEN / GITHUB_TEST_OWNER / GITHUB_TEST_REPO (live GitHub repo). Auto-skips and prints the reason. | `GITHUB_TEST_TOKEN=… GITHUB_TEST_OWNER=… GITHUB_TEST_REPO=… node tests/github.test.js` |

### Round 6 new coverage (21 tests)
- Landing page: no bare inline `<script>`; references the external
  `/js/share-upload.js` with the correct `data-token`; upload controls
  rendered.
- External widget: served with a JavaScript content type; reads
  `dataset.token`, uses `fetch`, and never assigns `innerHTML`.
- CSP: present on the landing page, the password page, the exhausted page and
  worker-generated JSON; `script-src 'self'` (no inline script allowance);
  static SPA index keeps its `_headers` CSP.
- Widget endpoint path: `upload/start` → chunk → complete works end to end.

### Test-suite adjustment in Round 6 (behavioral contract update, no weakened security assertion)
- `tests/api.test.js` editor-landing assertion updated from "contains the
  inline script's `/upload/start` string" to "references the external
  `/js/share-upload.js`, renders the upload controls, and contains no inline
  script" — the same user-facing capability under the stronger CSP-safe
  implementation. Assertion count unchanged (81).

### Execution notes (honest disclosure)
- A browser-level test of the widget's click handler is not possible in this
  harness (no DOM). The external script is served and inspected, and the API
  calls it makes are exercised end to end.
- Rate-limiting bindings remain untestable under Miniflare (unchanged
  environment limitation).

## Round 7 — 2026-12-12 (clean audit cycle, no code change)

Environment: Linux sandbox, Node v24.23.0, wrangler 3.114.17 (`unstable_dev` /
Miniflare + local D1), GITHUB_MOCK=1 in explicit NODE_ENV=development. Full
suite re-run against a FRESH local D1 (`rm -rf .wrangler/state && npm test`);
the final ZIP was also extracted and the suite re-run from the extracted tree
with its own fresh local D1.

### Executed (fully) — `npm test` order, fresh D1

| Suite | Command | Passed | Failed |
|---|---|---|---|
| API integration | `node tests/api.test.js` | 81 | 0 |
| GitHub wire (real client vs. local protocol emulator) | `node tests/github-wire.test.js` | 37 | 0 |
| OAuth flow (real code path vs. emulator) | `node tests/oauth-flow.test.js` | 60 | 0 |
| Security regressions (Round 1) | `node tests/security-regressions.test.js` | 49 | 0 |
| Round 2 security regressions | `node tests/round2-security.test.js` | 70 | 0 |
| Round 3 security regressions | `node tests/round3-security.test.js` | 68 | 0 |
| Round 4 security regressions | `node tests/round4-security.test.js` | 77 | 0 |
| Round 5 security regressions | `node tests/round5-security.test.js` | 18 | 0 |
| Round 6 security regressions | `node tests/round6-security.test.js` | 21 | 0 |
| **Total** | | **481** | **0** |

Working tree: 481/0. Extracted final ZIP (own fresh D1): 481/0. The
live-GitHub suite auto-skips without credentials and is never reported as
passing.

### Skipped / not executable (unchanged, honest disclosure)
- `tests/github.test.js` requires GITHUB_TEST_TOKEN / GITHUB_TEST_OWNER /
  GITHUB_TEST_REPO (live GitHub repo). Credentials are intentionally never
  requested.
- Workers Rate Limiting bindings cannot execute under Miniflare.
- Browser-level testing of the external upload widget's click handler is not
  possible here (no DOM); the script is served/inspected and its API calls are
  exercised end to end.

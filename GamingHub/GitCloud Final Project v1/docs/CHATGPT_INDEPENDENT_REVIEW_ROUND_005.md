# GitCloud Beta v2 — Audit Round 005 (v2.6.0)

Date: 2026-12-12
Base version: v2.5.0 (gitcloud-beta-v2-round-004.zip)
Deliverable: v2.6.0 (gitcloud-beta-v2-round-005.zip)

## Context

Round 005 is the next iteration of the continuous autonomous audit loop
required after the Round 003 review was NOT APPROVED. Round 004 fixed the
reviewed max_uses regression plus four follow-up findings (5 fixes, 77 new
tests, 442/0). This round swept the remaining documented gaps in the same
risk classes (request-body memory safety, recipient data minimization) and
re-verified the Round 004 fixes in context. Two findings were fixed; the full
suite passes with 460 tests on a fresh local D1.

## Findings and fixes

| ID | Severity | Finding | Fix |
|---|---|---|---|
| R5-1 | MEDIUM | Every JSON endpoint used `request.json()`, which buffers the whole body before parsing. A single oversized body on any metadata endpoint (owner or public editor upload/start) could pressure Worker memory. Carried as known-limitation #11 since Round 2. | `readJsonCapped()` — 64 KiB cap on ACTUAL streamed bytes (via `readBodyCapped`, covering missing/lying Content-Length), parse from the bounded buffer, `413 body_too_large` when exceeded, `400 bad_body` for invalid JSON. Applied to all 11 JSON call sites (repos, folders/files, shares, dashboard, auth test-login). |
| R5-2 | LOW | `rowFolder()` serialized the owner's repo-internal `path` and `parentId` to anonymous share recipients via `GET /api/share/:token/list` and `/api/share/:token` (folder shares). Data-minimization gap; recipients do not need paths. | `rowFolder()` returns only `id` + `name`; owner folder endpoints keep `serializeFolder()` with the full path. |

No new dependency, migration, route or secret was introduced.

## Regression tests (18 — `tests/round5-security.test.js`)

Unit (6): valid JSON parses; empty body → `{}`; invalid JSON → `400
bad_body`; missing-Content-Length 128 KiB streamed body → `413
body_too_large`; explicit 1 KiB cap rejects a 2 KiB body; small body under the
cap parses normally.

Worker-level (12): small JSON bodies still create repos/folders/files and
start an editor upload; 200 KiB JSON on `POST /api/repos` → `413
body_too_large`; the rejected request creates no repo (verified on a separate
instance); 200 KiB JSON on public `POST /api/share/:token/upload/start` → 413;
legit small upload/start still succeeds; share list/meta folder rows omit
`path`/`parentId` (including subfolder rows) while the owner folder endpoint
still returns the full path.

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
| round5-security.test.js (NEW) | 18 / 0 |
| **Total** | **460 passed / 0 failed** |

The live-GitHub suite (`tests/github.test.js`) auto-skips without credentials
and is never reported as passing.

## Honest notes

- The oversized-body tests run on DEDICATED worker instances with the 413 as
  the LAST request: a body-abandoning 413 can make wrangler's LOCAL relay
  restart the isolate for the following request (the documented round-002
  artifact). Side effects are checked on a separate verifier instance.
- No test was removed or weakened; the only changes are the two production
  fixes and the new suite.
- Rate-limiting bindings remain untestable under Miniflare (unchanged
  environment limitation); the D1-backed share-password limiter is tested,
  including under concurrency.
- No deployment was attempted and no real Cloudflare resources were modified.

## Deployment posture (honest)

NOT VERIFIED — MORE WORK REQUIRED before any production deployment claim:
- No live Cloudflare deployment was attempted (per directive).
- Live GitHub API path remains verified only against the local protocol
  emulator until `tests/github.test.js` is run with real credentials.
- Production multi-isolate D1 behavior remains verified only under local
  Miniflare.

## Next-round pointers

The audit loop continues (Round 006+). Remaining documented candidates, none
blocking: move the share-landing inline upload widget to a static asset and
emit CSP on worker-generated HTML (known-limitation #15); D1 CHECK constraints
via table rebuild; GitHub blob GC for abandoned uploads; `github.js` fetch
timeouts. The continuous loop should keep going until consecutive audit
cycles produce no new actionable findings.

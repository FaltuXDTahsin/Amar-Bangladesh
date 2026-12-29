# CHATGPT_INDEPENDENT_REVIEW — ROUND 001

## A. PROJECT INFORMATION
- Project: GitCloud Beta v2 (Cloudflare Workers + D1 + GitHub Git Data storage)
- Project version: 2.2.0 (Round 1)
- Round number: 001
- ZIP filename: gitcloud-beta-v2-round-001.zip
- SHA-256: (see VERSION_HISTORY.md / packaging output; recomputed after final packaging)
- Baseline: uploaded `gitcloud-beta-v2-fixed.zip` (v2.1.0)

## B. CODE CHANGES (every modified file, reason, summary)

| File | Reason | Summary |
|---|---|---|
| src/lib/security.js | S1 hardcoded prod fallback AES key | Added `requireSecret(env,name)` + `isUnsafeMode(env)`; AES key now derived only from the real secret in production (structured 500 on missing); dev/mock fallback preserved; `decryptToken` restructured (config errors not swallowed); added `validName()` |
| src/lib/shares.js | S2 HMAC fallback, S5 cookie flags, S12 filenames, S11 memory | `shareAccessMac` uses requireSecret; access/seen cookies use `secureCookieEnabled`; `validName` on upload names (single-shot + chunked start); Content-Length pre-check on chunk upload |
| src/lib/auth.js | S3 open redirect, S15 invite length, S14 GC | `safeNextPath()` exported + applied to `next`; invite param capped at 64; opportunistic `sessions.gc()` after login |
| src/lib/files.js | S6 LIKE injection, S8 non-GitHub crash, S9 expiry, S10 suffix Range, S11, S12 | `escapeLike` + `ESCAPE '\'`; `repo_not_github` guards (putChunkCore/completeUploadCore/streamFile/reclaim); `session_expired` checks; RFC 9110 suffix Range; Content-Length pre-check; `validName` on folder/file/rename/upload-start |
| src/worker.js | S4 rate limiting, S7 headers | `rateLimitShare()` (SHARE_RATE, AUTH_RATE fallback for password attempts); `withSecurityHeaders()` applied to all generated responses |
| src/lib/repos.js | S13 validation | PATCH validation (non-empty name/branch, trimmed values) |
| public/_headers | S7 | NEW: CSP + nosniff + frame-ancestors 'none' + Permissions-Policy for static assets |
| wrangler.jsonc | docs | Documented required secrets (SHARE_TOKEN_SECRET now mandatory in production) + optional rate-limit bindings |
| tests/security-regressions.test.js | Round 1 evidence | NEW: 49 tests (unit + worker-level) |
| CHANGELOG.md, SECURITY_AUDIT_HISTORY.md, TEST_HISTORY.md, VERSION_HISTORY.md | Part 3 §3 | NEW |

## C. SECURITY FINDINGS (severity / files / reproduction / fix / regression test)
See SECURITY_AUDIT_HISTORY.md table (S1–S16). Reproduction examples:
- S1: `encryptToken({NODE_ENV:'production'}, 'x')` previously succeeded under a
  publicly-known key → now throws `SHARE_TOKEN_SECRET_missing` (test: "encryptToken
  in production WITHOUT secret refuses").
- S3: `GET /auth/github?next=https://evil.example` then completing login
  redirected off-origin → `safeNextPath` forces `/` (7-test matrix).
- S6: create folder named `100%` with sibling `100abc`, delete `100%` →
  previously reclaimed sibling's GitHub blobs (LIKE wildcard); now escaped.
- S10: `Range: bytes=-4` on a 16-byte file previously returned bytes 0..4 →
  now returns bytes 12..15 (206, `content-range: bytes 12-15/16`).

## D. TEST EVIDENCE (exact commands, actual results)
```
node tests/api.test.js                  → 81 passed, 0 failed
node tests/github-wire.test.js          → 37 passed, 0 failed
node tests/oauth-flow.test.js           → 60 passed, 0 failed
node tests/security-regressions.test.js → 49 passed, 0 failed
node tests/github.test.js               → SKIP (no GITHUB_TEST_TOKEN/OWNER/REPO)
```
Environment: Node v24.23.0, wrangler 3.114.17, local D1 reset before runs
(`rm -rf .wrangler/state && npx wrangler d1 migrations apply gitcloud-beta-v2 --local`).
Limitations: rate-limit bindings and live GitHub API not exercisable here.
Nothing planned was reported as executed; the skip is explicitly a skip.

## E. CONFIGURATION CHANGES
- Required production secrets (unchanged names, now STRICTLY enforced):
  `SHARE_TOKEN_SECRET` (new requirement — deployment without it fails safely),
  `GITHUB_CLIENT_SECRET`, optional `ADMIN_GITHUB_LOGINS`, `GITHUB_CALLBACK_URL`.
- Optional new binding: `SHARE_RATE` (Workers Rate Limiting) — see wrangler.jsonc
  comments; without it, only `POST /s/:token/access` throttles via `AUTH_RATE`.
- New static file: `public/_headers` (CSP). No dependency changes. No D1
  schema/migration changes (0001/0002 untouched).

## F. REMAINING RISKS (honest disclosure)
1. Live GitHub API path verified only at protocol level (wire emulator); the
   live suite needs credentials this environment must not request.
2. Rate-limit bindings untestable under Miniflare — plumbing is best-effort.
3. Download restriction for "viewer" shares is enforced server-side (403), but
   bytes ultimately live in the owner's GitHub repo; anyone with repo read
   access (owner, collaborators) can read blobs independently of GitCloud —
   architectural property of GitHub-backed storage, documented.
4. Editor share links are bearer capabilities: holder + (optional) password can
   upload; use_count only counts once per seen-cookie per browser.
5. `SESSION_SECRET` is declared in .dev.vars.example but the session store does
   not derive from it (sessions are random ids in D1); it is reserved for
   future use — noted to avoid confusion.
6. Single-shot share upload reads the whole body into memory (Workers limit
   applies); chunked endpoints are the supported path for large files.

## G. REVIEW INSTRUCTIONS (what deserves independent inspection)
1. `src/lib/security.js` — the requireSecret enforcement boundary (dev vs prod).
2. `src/lib/files.js` — `escapeLike`, `repo_not_github` guards, suffix-Range
   math (`streamFile`), session-expiry checks.
3. `src/worker.js` — rate-limit plumbing + security-header reconstruction
   (verify no response body/status regressions).
4. `src/lib/shares.js` — password MAC + cookie flags + editor flow authorization
   ordering (`authorizeShare` → permission → quota → cores).
5. `tests/security-regressions.test.js` — confirm each finding has a failing-
   before/passing-after test; re-run all four suites on a fresh local D1.

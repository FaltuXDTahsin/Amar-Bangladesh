# GitCloud — Changelog

## [1.0.0] — GitCloud Final Project v1 (Final Release, 2026-12-29)

Official final release combining all prior hardening (through v2.8.0) with the
final QA pass, Node.js 22 runtime compatibility, and new regression coverage.

### Fixed
- **HIGH** Enforced root-level folder uniqueness via `migrations/0004_folder_root_unique.sql` and explicit `parent_id IS ?` duplicate checks returning `409 folder_exists` in `createFolder` and `renameFolder`.
- **HIGH** Fixed string `parentId` self-cycle bypass and normalized integer ID comparisons in `src/lib/files.js` and `src/lib/shares.js`.
- **HIGH** Fixed `public/js/share-upload.js` to slice chunks using the server-clamped `s.chunkSize`.
- **HIGH** Fixed repository file search in `public/js/app.js` to query the backend with debounce instead of re-rendering unfiltered state.
- **MEDIUM** Fixed share modal default TTL (`Default (7 days)`) to send `604800000` instead of empty string (never expires).
- **MEDIUM** Handled malformed `%` URI segments cleanly in `src/lib/router.js` (404 instead of 500).
- **MEDIUM** Added `withSecurityHeaders()` to early `429` and `403` responses in `src/worker.js`.
- **MEDIUM** Fixed `src/lib/repos.js` duplicate rename (409), `null` field coercion, `storageRoot` camelCase handling, and `splitFullName` null guards.
- **MEDIUM** Added missing `repo`/`parts` null checks, `fileInserted` rollback guard, and `Number.isSafeInteger` size validation in `src/lib/files.js` and `src/lib/shares.js`, plus orphan session cleanup on failed single-shot share uploads.
- **LOW** Deduplicated `Set-Cookie` headers by name in `src/lib/response.js`; hardened `verifyPassword()` base64url parsing and `githubCallback` context/redirect checks; capped invite note length; removed unused `el()`/`html:` `innerHTML` helpers from `public/js/app.js`; fixed clipboard handling, `rel="noopener noreferrer"`, duplicate `id="qmeta"`, `maxUses: 0` display, `API.getRepo` 404 handling, and modal accessibility/Escape closing.

### Added
- `server.js`: Zero-dependency Node.js 22 runtime adapter (`node:http` + `node:sqlite` D1 adapter + `ASSETS` SPA server on `0.0.0.0:3000`).
- `.env.example`: Complete environment variable template (no secrets).
- `tests/final-qa.test.js`: 38 regression and Node.js server end-to-end checks (total suite: 585 passed, 0 failed; `tests/github.test.js` skipped without live credentials).
- `REPAIR_REPORT.md`, `SECURITY_AUDIT.md`, `TEST_REPORT.md`, `FINAL_RELEASE.md`.

### Removed
- Removed `bun.lock` (standardized on npm).

---

## [2.8.0] — Round 8 secret-binding hardening (2026-12-22)

Root-cause fixes for "Cloudflare authentication secrets configured in the
dashboard are not working": a var/secret binding-name conflict, variables
wiped on deploy, and a documented-but-unused `SESSION_SECRET`.

### Configuration (wrangler.jsonc)
- **`"keep_vars": true` added.** Without it, every `wrangler deploy`
  replaces the Worker's plain-text variable set with only the config `vars`,
  deleting variables an operator added via the dashboard
  (`GITHUB_CALLBACK_URL`, `DEFAULT_QUOTA_BYTES`, …).
- **`ADMIN_GITHUB_LOGINS` removed from `vars`.** Variables and secrets share
  binding names (Cloudflare docs): `wrangler secret put NAME` fails with a
  binding-name conflict while a var with that name exists, and — silently —
  deploying a var whose name matches an existing secret REPLACES the secret
  and deletes it. The var was therefore fighting the documented secret setup
  on every deploy. `vars` now contains ONLY public values:
  `GITHUB_CLIENT_ID` + `NODE_ENV=production`.
- Config comments document both rules; the D1 `database_id` is explicitly
  marked do-not-change.

### Auth / crypto (key separation)
- **`SESSION_SECRET` is now actually used and REQUIRED.** The OAuth
  login-context cookie (`oauthctx`: state/next/invite) is encrypted with a
  key derived from `SESSION_SECRET`, no longer from `SHARE_TOKEN_SECRET`.
  Two secrets, two blast radii: rotating `SHARE_TOKEN_SECRET` no longer
  kills in-flight logins; rotating `SESSION_SECRET` cannot make stored
  GitHub tokens undecryptable. Previously `SESSION_SECRET` was documented as
  a REQUIRED secret (DEPLOYMENT.md Step 4, `.dev.vars.example`) but no code
  path ever read it — the docs/source mismatch is closed in the direction
  that improves security.
- `/auth/github` now resolves BOTH required secrets before redirecting to
  GitHub: production without `SHARE_TOKEN_SECRET` or `SESSION_SECRET` fails
  fast with `SHARE_TOKEN_SECRET_missing` / `SESSION_SECRET_missing`
  (previously a missing `SHARE_TOKEN_SECRET` only blew up at the callback,
  after the OAuth round-trip, as raw JSON).
- The callback logs the structured config code (`SESSION_SECRET_missing`)
  when a context cookie can't be decrypted — still no values in logs.
- SPA login error map extended for the two new fail-fast codes;
  `oauth_context_invalid` message now names `SESSION_SECRET`.

### Safe diagnostics
- `/api/health` (anonymous, booleans only): added
  `shareTokenSecretConfigured`, `sessionSecretConfigured`, `adminConfigured`,
  `dbBinding`, `assetsBinding`, `authRateLimitBinding`,
  `shareRateLimitBinding`, `configComplete`. `encryptionConfigured` kept as
  the legacy `SHARE_TOKEN_SECRET` aggregate.
- `/api/health` (admin-only): added `secretFingerprints` — 16 hex chars of
  SHA-256 of `GITHUB_CLIENT_SECRET`, `SHARE_TOKEN_SECRET`, `SESSION_SECRET`
  and `ADMIN_GITHUB_LOGINS`. Dashboard secrets cannot be read back, so the
  fingerprint is the only way to verify WHICH value is deployed (e.g. after
  a same-named variable silently replaced a secret). Values never appear in
  any response.
- `/api/me` gained `shareTokenSecretConfigured` / `sessionSecretConfigured`.

### Documentation
- DEPLOYMENT.md: binding-name rules (conflict + silent replacement) in
  Step 4; `SESSION_SECRET` row now describes its real purpose; corrected the
  wrong "Secrets survive every deploy" sentence; new "Environments
  (production/preview)" section; new troubleshooting item #6 (binding-name
  conflict + fingerprint verification); health example updated.
- FINAL_DEPLOYMENT_GUIDE.md: Round 008 note; REQUIRED SECRETS updated.
- README.md: security notes + project layout updated.

### Tests
- New suite `tests/secrets-config.test.js` (added to `npm test`): static
  wrangler.jsonc rules (keep_vars, vars/secret separation, unchanged D1 id) +
  docs-drift guard; `secretFingerprint`/`requireSecret` units; real-Worker
  runtime checks — fail-fast on each missing secret in production, full
  production-mode OAuth login against a wire emulator, SESSION_SECRET
  rotation mid-login → `oauth_context_invalid` with no token exchange,
  anonymous health without fingerprints vs admin health with verifiable
  fingerprints, and no-secret-leak assertions throughout.

## [2.7.0] — Round 6 CSP + externalized landing widget (2026-12-12)

Round 006 closed the last clearly actionable documented hardening gap: the
worker-generated share landing page carried an inline upload-widget script,
which prevented a Content-Security-Policy on that page (known-limitation
#14/#15 since Round 3). 21 new tests; full suite 481 passed / 0 failed on a
fresh local D1.

### Frontend / CSP (R6-1, LOW, defense-in-depth)
- **Inline share-landing upload widget moved to a static asset.** The widget now
  lives in `public/js/share-upload.js` and is loaded with
  `<script src="/js/share-upload.js" data-token="…" defer></script>` (token
  server-set and HTML-escaped; `/s/<token>` path fallback in the script). The
  script uses same-origin `fetch` only and `textContent` (no `innerHTML`).
- **Worker-generated responses now carry a CSP**:
  `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src
  'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none';
  form-action 'self'`. This applies to the share landing/password/exhausted
  pages and all API/redirect responses the Worker generates. Static assets
  keep their own stricter CSP from `public/_headers`. `style-src
  'unsafe-inline'` remains necessary for the small inline `<style>` blocks on
  those pages; no inline script remains.

### Tests
- New suite `tests/round6-security.test.js` — 21 tests: landing has no bare
  inline `<script>` and references the external widget with the right
  `data-token`; the external script is served (JavaScript content type) and
  contains no `innerHTML` assignment; CSP present on landing, password page,
  exhausted page and worker JSON; static index keeps its `_headers` CSP; the
  upload endpoints the widget calls still work end to end.
- `tests/api.test.js` contract updated for the new architecture: the editor
  landing assertion now checks the external widget reference + controls and
  the absence of an inline script (same user-facing capability, stronger
  CSP-safe implementation).
- Full suite: api 81/81, github-wire 37/37, oauth-flow 60/60,
  security-regressions 49/49, round2 70/70, round3 68/68, round4 77/77,
  round5 18/18, round6 21/21 — **481 passed / 0 failed** on a fresh local D1.
- `tests/github.test.js` still auto-skips without live GitHub credentials
  (documented, never fabricated).

### Documentation
- `CHATGPT_INDEPENDENT_REVIEW_ROUND_006.md` — fix, tests, honest residuals.
- `SECURITY_AUDIT_HISTORY.md` Round 6, `TEST_HISTORY.md` Round 6,
  `VERSION_HISTORY.md` row 6.

### Round 007 — clean audit cycle (2026-12-12, no code change)
Two independent post-fix audit sweeps found no new actionable issues:
(1) authorization/session/sharing — resolveShare/authorizeShare ordering,
signed seen-cookie retention, atomic conditional use-count UPDATE, atomic
password limiter, password-rotation MAC binding, note privacy, landing/access
exhaustion semantics, and every recipient route re-checked;
(2) transport/serialization/frontend/build — all JSON endpoints bounded,
recipient folder rows minimized, CSP on worker responses, externalized landing
widget, SQL parameterization, dependency/lockfile consistency. No production
code changed. Full suite re-run on a fresh local D1: **481 passed / 0 failed**
(same counts as Round 006). The only observation is an unused/dead
`el`/`html` helper in `public/js/app.js` (no call sites, no data flow) —
recorded as INFO, not actionable.

## [2.6.0] — Round 5 audit hardening (2026-12-12)

Round 005 continued the autonomous audit loop after the Round 004 fixes. Two
further findings were fixed with regression tests; the full suite passes with
460 tests on a fresh local D1 (460 passed / 0 failed).

### JSON body hardening (R5-1, MEDIUM)
- **Every JSON endpoint now reads a bounded body.** `request.json()` buffers
  the entire body before parsing; a single oversized body on any metadata
  endpoint could pressure Worker memory. `readJsonCapped()` enforces a 64 KiB
  cap against the ACTUAL streamed bytes (via `readBodyCapped`, so missing or
  lying Content-Length is covered) and parses from that bounded buffer.
  Oversized bodies get a structured `413 body_too_large`; invalid JSON still
  gets `400 bad_body`. Applied to all 11 JSON call sites (repos, folders/files,
  shares, dashboard, auth test-login). This closes known-limitation #11 from
  Round 2. Legitimate clients are unaffected (metadata payloads are tiny).

### Recipient data minimization (R5-2, LOW)
- **Recipient folder rows no longer expose the owner's repo-internal
  `path`/`parentId`.** `rowFolder()` returned them to anonymous share
  recipients via `GET /api/share/:token/list` and `/api/share/:token`. It now
  returns only `id` + `name`; owner endpoints still use `serializeFolder()`
  with the full path.

### Tests
- New suite `tests/round5-security.test.js` — 18 tests (6 unit + 12
  worker-level): valid/empty/invalid JSON, missing-Content-Length streamed
  oversize, explicit cap override, 200 KiB JSON on an owner endpoint and on
  the public editor upload/start endpoint (both 413, no side effects —
  verified on a separate instance), legitimate small JSON still working, and
  recipient folder-row minimization with owner-side regression check.
- Full suite: api 81/81, github-wire 37/37, oauth-flow 60/60,
  security-regressions 49/49, round2 70/70, round3 68/68, round4 77/77,
  round5 18/18 — **460 passed / 0 failed** on a fresh local D1.
- `tests/github.test.js` still auto-skips without live GitHub credentials
  (documented, never fabricated).

### Documentation
- `CHATGPT_INDEPENDENT_REVIEW_ROUND_005.md` — audit scope, findings, fixes,
  test evidence, honest residuals.
- `SECURITY_AUDIT_HISTORY.md` Round 5, `TEST_HISTORY.md` Round 5,
  `VERSION_HISTORY.md` row 5.

## [2.5.0] — Round 4 max-uses regression fix (2026-12-12)

Round 004 responds to the independent review of Round 003, which was NOT
APPROVED: `resolveShare()` still rejected every exhausted share outright, so
an existing legitimate signed-cookie recipient was locked out as soon as
`use_count` reached `max_uses`. 77 new regression tests (59 for the reviewed
regression + 18 for the follow-up audit findings); full suite re-run against a
fresh local D1 (442 passed / 0 failed).

### Sharing / authorization (review finding, FIXED)
- **max_uses regression — exhausted shares rejected legitimate recipients**:
  `resolveShare()` no longer checks `max_uses`; it validates only existence,
  revocation and expiry. `authorizeShare()` validates the server-signed
  `seen_<token>` cookie BEFORE the max-uses gate: a valid signature retains
  access even on an exhausted share (download, meta, list and editor upload);
  anything else falls through to the unchanged atomic conditional UPDATE
  (`WHERE id = ? AND (max_uses IS NULL OR use_count < max_uses)`) and is
  rejected with 410 once exhausted. Forged, garbage and tampered cookies are
  therefore counted/rejected exactly like a new visitor. `landing()` shows the
  exhausted page only to visitors without a valid signed cookie, and
  `access()` admits only existing seen-cookie recipients on an exhausted
  share (so the password can be re-entered after the access cookie expires).
- **Route consistency review**: every recipient route (`landing`, `access`,
  `meta`, `list`, `download`, single-shot upload, chunked upload start/status/
  chunk/complete/abort) was checked; all content routes share
  `authorizeShare()` and inherit the fix, and no separate `use_count`
  comparison remains in `src/` outside the atomic UPDATE.

### Follow-up audit findings in the same cycle (all FIXED)
- **R4-2 MEDIUM — brute-force limiter bypass under concurrent requests**: the
  Round 003 limiter read the counter and only wrote it after PBKDF2
  verification, with a read-then-upsert pattern. N parallel guesses all saw
  `attempts=0`, each ran PBKDF2, and each upsert reset the row to
  `attempts=1` — the limiter never locked under parallel load. It is now ONE
  serialized D1 statement (`INSERT ... ON CONFLICT ... DO UPDATE ... RETURNING
  attempts`) executed BEFORE PBKDF2: every concurrent caller receives its own
  attempt number and the 11th+ is refused before verification. Regression
  test: 12 concurrent wrong passwords → exactly 10× 401 and 2× 429, then the
  limiter stays locked (old code: 12× 401 and an unlocked counter).
- **R4-3 LOW — owner-private share note leaked to recipients**: `note` is the
  owner's "for your reference" field in the SPA, but `serializeShare()`
  included it in every response, so any recipient could read it via
  `GET /api/share/:token` (the landing page's "Open" link exposes that JSON).
  Recipient responses now omit the note; owner endpoints (`create`, `list`,
  `get`, `update`) opt in explicitly.
- **R4-4 LOW — password rotation did not invalidate access cookies**: the
  access-cookie MAC covered only the share token, so changing a share's
  password left previously issued 24 h access cookies valid. The MAC is now
  bound to the current `password_hash` (PBKDF2's random salt makes every
  password change a new MAC input); old cookies fail the password gate and the
  old password no longer verifies.
- **R4-5 LOW — unbounded form body on the public password endpoint**:
  `POST /s/:token/access` called `request.formData()` before any size check,
  buffering whatever the client sent (anonymous memory-exhaustion vector). The
  body is now read through `readBodyCapped` (4 KiB, enforced on ACTUAL streamed
  bytes) and parsed from that bounded buffer; oversized bodies get 413 before
  parsing.

### Tests
- New suite `tests/round4-security.test.js` — 77 worker-level tests:
  exhausted + valid signed cookie retention (download/meta/landing), new
  visitor rejection, forged/garbage/tampered/cross-share cookies, password
  share after exhaustion (incl. re-auth), expiry and revocation precedence,
  8-way concurrency plus a signed/new mixed race, folder list and editor
  upload routes, unlimited and `max_uses=0` boundaries, atomic password
  limiter under 12-way concurrency, owner-private note hiding, password
  rotation invalidating old access cookies, and the access body size cap.
- Full suite: api 81/81, github-wire 37/37, oauth-flow 60/60,
  security-regressions 49/49, round2 70/70, round3 68/68, round4 77/77 —
  **442 passed / 0 failed** on a fresh local D1.
- `tests/github.test.js` still auto-skips without live GitHub credentials
  (documented, never fabricated).

### Documentation
- `CHATGPT_INDEPENDENT_REVIEW_ROUND_004.md` — reviewer finding, root cause,
  fix, route-by-route review, test evidence.
- `SECURITY_AUDIT_HISTORY.md` Round 4, `TEST_HISTORY.md` Round 4,
  `VERSION_HISTORY.md` row 4.

## [2.4.0] — Round 3 security hardening (2026-12-11)

Round 3 of the Master Engineering Directive: a full self-audit of the v2.3.0
codebase (three independent auditor sweeps: auth/session/CSRF/invites,
files/shares/repos/serialization/schema, frontend/DB/GitClient/runtime
config), 24 tracked findings (R3-1..R3-24: 2 HIGH, 8 MEDIUM, 14 LOW/INFO),
all actionable items fixed, 68 new regression tests, full suite re-run
against a fresh local D1.

### Credential handling (R3-1, HIGH)
- **HIGH — /api/me returned the encrypted GitHub token**: the user object was
  the raw `loadUser` row, which includes `github_token` — the AES-256-GCM
  ciphertext of the user's GitHub token — handed to EVERY client on every app
  load. Any XSS/extension/logging proxy captured credential material and
  could offline-verify guesses of SHARE_TOKEN_SECRET. `me()` now returns an
  explicit field allowlist (same approach as dashboard.account()); the token
  never leaves the server.

### Upload transport (R3-2, HIGH)
- **HIGH — share chunk endpoint buffered unbounded bodies**: Round 2's R6
  claimed `shares.js uploadChunk` was fixed, but the endpoint still did
  `await request.arrayBuffer()` behind only a Content-Length pre-check — a
  chunked-TE (no header) or lying-header body was FULLY buffered in Worker
  memory before rejection. An anonymous holder of an editor share link could
  repeatedly OOM the isolate. The endpoint now streams through
  `readBodyCapped` exactly like the owner flow: the cap is enforced against
  the ACTUAL streamed bytes and an oversized body is never buffered.
  (Regression tests assert the 413; the not-buffered property is verified by
  the readBodyCapped unit tests + code inspection — a black-box test cannot
  observe buffering timing.)

### Atomicity (R3-7, MEDIUM)
- **MEDIUM — double-complete race**: completion is multi-step; two concurrent
  completes both passed every check-then-act window (duplicate files rows,
  double-counted quota). Completion now claims the session atomically
  (`UPDATE upload_sessions SET status='completing' WHERE id=? AND
  status='open'`, migration 0003); the loser gets a structured 409
  session_not_open. `putChunkCore` refuses chunks for sessions that are not
  'open', closing the chunk-mutation-during-completion race that could commit
  a file whose bytes no longer matched its recorded sha256.
- **MEDIUM — quota TOCTOU**: N concurrent completes of DIFFERENT sessions all
  read used_bytes before any file row existed and blew past quota_bytes. The
  check is now a single atomic reservation
  (`UPDATE users SET used_bytes = used_bytes + ? WHERE id = ? AND
  used_bytes + ? <= quota_bytes`); zero rows → structured quota_exceeded.
  The trailing reconcileUsage() (files table = source of truth) normalizes
  the reservation; any failure after reservation rolls it back and re-opens
  the session for retry.

### Error hygiene (R3-3, R3-17, MEDIUM/LOW)
- **MEDIUM — raw D1/GitHub error text leaked to clients**: worker.js fell
  back to `e.message` for any error without a structured `.code` ("UNIQUE
  constraint failed: ...", schema/table names, TypeErrors); github.js errors
  embedded the internal API path + 300 chars of GitHub's response body;
  repos.js passed raw messages as detail. Only structured errors (explicit
  .code) are serialized now; everything else returns a generic internal_error
  with the detail logged server-side only.
- **LOW — health payload reduced for anonymous callers**: every diagnostic
  BOOLEAN is kept (operator runbooks depend on them), but the STRING values —
  NODE_ENV, the OAuth base URL, the exact expected callback URL — are now
  admin-only. Those strings enabled deployment fingerprinting and targeted
  OAuth-phishing lures.

### Auth/session (R3-4, R3-5, R3-10, R3-11, MEDIUM/LOW)
- **MEDIUM — tab-character open redirect**: `safeNextPath('/\t//evil.com')`
  passed all checks; WHATWG URL parsing strips tabs before resolving, so the
  OAuth callback redirected to //evil.com. Tab/VT/FF are now rejected.
- **MEDIUM — admin demotion never took effect**: once is_admin=1 was in the
  DB, removing the login from ADMIN_GITHUB_LOGINS changed nothing (the
  approved/invite login branches never reset the flag). Both branches now
  write is_admin=0, so demotion applies at the next login (verified
  end-to-end with a second worker instance running a different admin config).
- **LOW — logout CSRF closed**: the blanket '/auth/' CSRF exemption covered
  POST /auth/logout. The exemption is narrowed to the three anon auth routes;
  logout now requires the CSRF header like every other authenticated
  mutating route (SPA client + test clients updated to the same contract).
- **LOW — malformed cookie 500 lockout**: one broken cookie (e.g. a legacy
  `theme=100%` from another app on the host) threw URIError out of
  parseCookies on EVERY request. Un-decodable values now fall back to the raw
  string.

### Sharing (R3-9, R3-12, R3-13, R3-23, MEDIUM/LOW)
- **MEDIUM — share password brute force**: with the shipped config (no
  AUTH_RATE/SHARE_RATE bindings), POST /s/:token/access was unthrottled
  PBKDF2 guessing. A D1-backed limiter (per share + IP, 10 failures / 15 min
  window, migration 0003) now answers 429 BEFORE the password verification
  runs — protection no longer depends on optional bindings. Success resets
  the window.
- **LOW — share cookies HttpOnly**: sh_<token> and seen_<token> cookies now
  carry HttpOnly (clients only need them sent, never read).
- **LOW — MAX_FILE_BYTES bypass**: the operator per-file cap gated only the
  owner flow; share upload entry points now enforce the same cap.
- **LOW — NaN/negative inputs**: garbage maxUses/expiresAt previously reached
  the bind layer (NaN → raw D1 error / 500 leak) or created self-DoS shares;
  now structured 400 invalid_max_uses / invalid_expires_at.

### Storage integrity (R3-8, R3-18, R3-19, R3-20, LOW/MEDIUM)
- **MEDIUM — folder rename left stale descendant paths**: after /a → /c the
  descendants still carried /a/... paths, so reclaimFolderFiles (LIKE '/c/%')
  matched none of them and their GitHub blobs were never reclaimed (permanent
  storage leak). Descendant paths are rewritten in the SAME D1 batch as the
  rename.
- **MEDIUM — unbounded ancestor walks**: a folder-parent cycle (reachable
  only via a rename TOCTOU) hung every ancestor walk forever, including the
  PUBLIC share download scope check. Both walks are depth-capped (256) and
  fail closed.
- **LOW — zero-byte uploads completed**: a size-0 session previously could
  never complete (empty_chunk rejection); the single empty chunk is now
  accepted and an empty blob is committed.
- **LOW — upload abort + GC**: DELETE /api/uploads/:id (owner) and
  DELETE /api/share/:token/upload/:uploadId (recipient) abandon in-flight
  sessions; createUploadSession opportunistically deletes expired session
  rows (indexed sweep).
- **LOW — user file search escapes LIKE wildcards** (%/_ now literal).

### Clients/config (R3-14, R3-16, R3-22, R3-24, LOW)
- **LOW — invite entropy 48 → 64 bits** (GC- + 16 hex chars).
- **LOW — uploader honors the server-clamped chunkSize**: the SPA previously
  kept slicing at its own value after startUpload, so a low operator
  MAX_CHUNK_SIZE made every chunk fail chunk_size_mismatch and killed the
  upload; it now re-slices to session.chunkSize.
- **LOW — api.js builds query strings with URLSearchParams; _headers adds
  COOP/CORP and drops the dead avatars CSP grant** (the SPA never renders
  remote avatar <img>).
- **LOW — lockfile hygiene**: package-lock.json re-synced to the package
  version (was 2.0.0 vs 2.3.0 drift).

### R3-6 (MEDIUM): cache-control: no-store
Every Worker-generated response (API JSON, share HTML, redirects) now carries
cache-control: no-store — authenticated responses (including /api/me) were
previously cacheable by heuristic/shared caches. Static assets are served
from the ASSETS binding and unaffected.

## [2.3.0] — Round 2 security hardening (2026-12-10)

Round 2 of the Master Engineering Directive: fix the three findings from the
independent ChatGPT review of the Round 001 package, sweep the entire affected
code paths for related weaknesses, add 70 targeted regression tests and re-run
the full suite against a fresh local D1.

### Share max-uses enforcement (review finding F1)
- **HIGH — max-uses bypass via forged seen cookies**: `seen_<token>` carried a
  plain client-controlled value (`=1`). Any client could set it without ever
  receiving it from the server and skip use-counting entirely, making
  `max_uses` unenforceable. The cookie value is now an HMAC-SHA256 over the
  share token keyed with `SHARE_TOKEN_SECRET`; forged, garbage or tampered
  values are treated as "not seen" and the access IS counted. If the secret is
  unavailable (misconfigured production), seen cookies are disabled and every
  access is counted — the fail-safe direction for max_uses (no new 500 blast
  radius for passwordless shares).
- **HIGH — TOCTOU race on use_count**: the read-check + separate unconditional
  UPDATE let N concurrent first-time requests exceed max_uses. The increment is
  now one conditional atomic UPDATE
  (`... WHERE id = ? AND (max_uses IS NULL OR use_count < max_uses)`); zero
  rows changed → structured `410 share_exhausted`. Verified with an 8-way
  parallel race at max_uses=1: exactly one grant.
- Regression tests: forged cookies (counted, exhaustion enforced), garbage
  values, tampered signed values, legit signed-cookie reuse (no double
  counting), concurrency race, unlimited shares unaffected.

### Production mock-mode containment (review finding F2)
- **HIGH — GITHUB_MOCK=1 enabled insecure fallbacks anywhere**: `isUnsafeMode`
  treated mock mode as unsafe-mode in every environment, including production
  and NODE_ENV-unset deployments. `isUnsafeMode` now requires an explicit
  `NODE_ENV=development`; GITHUB_MOCK is never a route into the insecure dev
  fallback keys.
- **HIGH — mock-only `/auth/test-login` reachable in production**: gated only
  on `GITHUB_MOCK === '1'`, a mock profile carrying an admin's GitHub login
  would satisfy `isAdminLogin` and mint an admin session with zero
  credentials. The route now requires `mockModeActive(env)`
  (NODE_ENV=development AND GITHUB_MOCK=1), else 404. Verified against a real
  NODE_ENV=production + GITHUB_MOCK=1 worker instance (404 + mock:false in
  /api/health and /api/me), with control assertions proving the route still
  works in development.
- **HIGH — production data could land in the in-memory mock**: `github.js`
  selected the mock backend on the raw flag alone. Routing now goes through
  `mockModeActive()`, so production always talks to the real GitHub API and
  fails safely (e.g. `github_not_connected`) instead of silently "storing"
  files in memory. New exported predicate `usingMock(env)` for tests/diagnostics.
- Operator warning: a stray `GITHUB_MOCK=1` outside development logs a loud
  once-per-isolate error so the misconfiguration is visible.

### Chunk/upload size validation (review finding F3)
- **HIGH — unbounded request bodies**: chunk endpoints trusted the
  client-controlled Content-Length header and then buffered
  `request.arrayBuffer()` in full; a missing (chunked transfer encoding) or
  lying Content-Length smuggled arbitrary bodies into Worker memory. New
  `readBodyCapped()` streams the body and aborts with a structured 413 as soon
  as the ACTUAL streamed bytes exceed the cap — an oversized body is never
  fully buffered. Content-Length remains only as a fast-path pre-check. Applied
  to owner `putChunk` and share `uploadChunk`.
- **HIGH — storage inflation via chunk-size freedom**: a recipient could
  declare a tiny session (quota-checked) and then send chunks far larger than
  the declared geometry, inflating the owner's GitHub storage beyond the
  declared size and diverging accumulated chunk bytes from `sess.size` (which
  Range math and integrity hashing depend on). `putChunkCore` now enforces an
  exact per-chunk size contract: non-final chunks must equal the session's
  chunk size; the final chunk must complete the declared size exactly —
  otherwise `400 chunk_size_mismatch`. Stored bytes are now bounded by the
  quota-checked declared size.
- **MEDIUM — unbounded single-shot share upload**: a built-in 64 MiB default
  cap now applies (operator override `MAX_SHARE_UPLOAD_BYTES`). The raw path
  streams through `readBodyCapped`; the multipart body is buffered only up to
  the cap and parsed from the bounded buffer (compatible with intermediaries
  that strip multipart Content-Length — a required-CL gate broke a legit test
  client during verification and was replaced by the bounded-buffer approach).
- **LOW — latent functional bug (found during the sweep)**: the single-shot
  loop sliced at `MAX_CHUNK_SIZE` while the session used the DEFAULT chunk
  size, so any single-shot share upload larger than the default chunk failed
  at complete with `409 incomplete`. The loop now slices at `sess.chunk_size`;
  a 5 MiB single-shot editor upload now completes end-to-end.

### Tests
- NEW `tests/round2-security.test.js`: 70 tests (unit + worker-level), each
  mapped to a Round 2 finding; includes the production-instance matrix and
  honest handling/documentation of a wrangler local-relay artifact
  (isolate restart after abandoned request bodies — local-only).
- `tests/security-regressions.test.js`: added the same retry-once-on-503
  harness helper (local relay artifact; no assertion weakened).
- `package.json` `test` script now runs all five suites.
- Full suite on a FRESH local D1: **297 passed / 0 failed**; live-GitHub suite
  auto-skipped without credentials (never fabricated).

### Configuration / docs
- `.dev.vars.example`, `wrangler.jsonc`, `DEPLOYMENT.md`: mock mode now
  documented as requiring NODE_ENV=development; stray production flag ignored
  with a loud warning. No new bindings, no dependency changes, no D1 schema
  changes (0001/0002 untouched).

## [2.2.0] — Round 1 security hardening (2026-12-10)

Round 1 of the Master Engineering Directive: complete audit (auth, authz,
crypto, API, DB, file storage, sharing, frontend, dependencies, deployment)
followed by source-code fixes, new regression tests and a full re-run of the
existing suites.

### Security fixes
- **HIGH — removed production insecure fallback encryption key**:
  `src/lib/security.js` previously fell back to the hardcoded string
  `dev-insecure-share-secret-please-set-SHARE_TOKEN_SECRET` when
  `SHARE_TOKEN_SECRET` was unset, in every environment including production.
  All AES-256-GCM ciphertext (GitHub tokens at rest, OAuth login context)
  would have been encrypted under a publicly-known key. The Worker now fails
  safely with a structured 500 (`SHARE_TOKEN_SECRET_missing`) in production;
  the fallback survives only in explicit development / mock mode so local dev
  and the test harnesses keep working. New helpers: `requireSecret()`,
  `isUnsafeMode()`.
- **HIGH — removed `dev-insecure` HMAC fallback for share access MACs**:
  `src/lib/shares.js#shareAccessMac` now uses the same `requireSecret()`
  enforcement. Password-protected shares are no longer forgeable on a
  misconfigured production deployment.
- **MEDIUM — open redirect via `?next=`**: `/auth/github?next=https://evil.example`
  redirected the logged-in victim to an arbitrary origin. `safeNextPath()` now
  allows only same-origin relative paths (rejects absolute URLs,
  protocol-relative `//host`, backslashes and CRLF).
- **MEDIUM — share password brute force / CPU abuse**: public `/s/` and
  `/api/share/` endpoints had no rate limiting; every password attempt costs
  PBKDF2 (200k iterations). Added best-effort rate limiting
  (`SHARE_RATE` binding for all share endpoints; falls back to `AUTH_RATE`
  for `POST /s/:token/access` only). Optional binding, free-plan available.
- **MEDIUM — cookie Secure flag inconsistency**: share access/seen cookies
  used `NODE_ENV === 'production'` exactly, so a deployment with NODE_ENV
  unset served non-Secure cookies while session cookies were Secure.
  Now uses the secure-by-default `secureCookieEnabled()` logic.
- **MEDIUM — SQL LIKE wildcard injection in folder reclaim**:
  `deleteFolder` built `path LIKE folder.path || '/%'` without escaping, so a
  folder named e.g. `100%` would match unrelated paths and reclaim (delete)
  GitHub blobs of other folders while their DB rows survived. Pattern is now
  escaped with `ESCAPE '\'`.
- **MEDIUM — security headers**: generated responses (API JSON, share HTML,
  redirects) now carry `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; static assets get
  the same plus `Permissions-Policy` and a strict `Content-Security-Policy`
  via the new `public/_headers`.

### Reliability / correctness fixes
- **MEDIUM — 500 crash on non-GitHub repos**: uploading into a repo with
  `provider='local'` (no `full_name`) crashed with a TypeError in
  `putChunkCore` / `completeUploadCore` / `streamFile`. Now returns a clean
  `400 repo_not_github`.
- **LOW — expired upload sessions were still completable**: `expires_at` was
  recorded but never checked. Chunk/complete now return `410 session_expired`.
- **LOW — RFC-incorrect suffix Range**: `Range: bytes=-N` (final N bytes) was
  served as bytes `0..N`. Now RFC 9110-correct (returns the last N bytes,
  verified by regression test).
- **LOW — oversized chunks buffered before validation**: chunk endpoints now
  check `Content-Length` against `MAX_CHUNK_SIZE` before reading the body.
- **LOW — filename validation**: new `validName()` guard rejects empty names,
  path separators, control characters, `.`/`..` and >255 chars on folder
  create/rename, file rename and upload start (owner + share flows). Unicode
  filenames remain fully supported.
- **LOW — repo update validation**: PATCH `/api/repos/:id` no longer accepts
  blank `name`/`branch`; values are trimmed.
- **LOW — session GC never ran**: `sessions.gc()` is now invoked
  opportunistically after each login.
- **LOW — invite parameter unbounded**: `?invite=` truncated to 64 chars.

### Tests
- New suite `tests/security-regressions.test.js` — 49 tests (unit + worker
  level) covering every finding above.
- Existing suites re-run on a fresh local D1: api 81/81, github-wire 37/37,
  oauth-flow 60/60. `tests/github.test.js` (live GitHub) auto-skips without
  credentials — documented limitation, never fabricated.

### Documentation
- `wrangler.jsonc` comments document required secrets and optional
  `AUTH_RATE` / `SHARE_RATE` bindings.
- `public/_headers` new file (CSP etc. for static assets).
- Round reports: `CHATGPT_INDEPENDENT_REVIEW_ROUND_001.md`, plus
  `SECURITY_AUDIT_HISTORY.md`, `TEST_HISTORY.md`, `VERSION_HISTORY.md`.

## [2.1.0] — baseline (uploaded project)
- GitHub-OAuth (invite/admin gated), D1 sessions, chunked Git-blob storage,
  resumable uploads, streaming downloads with Range, sharing with
  viewer/downloader/editor permissions, password-protected shares,
  editor uploads via public share links. See FEATURES.md.

# SECURITY_AUDIT_HISTORY — GitCloud Beta v2

## Round 1 — 2026-12-10

Scope: full source audit (src/worker.js, all 14 src/lib modules, public/
frontend, migrations, tests, wrangler.jsonc, package.json) from the
authentication, API, database, storage, sharing, frontend, supply-chain and
deployment perspectives.

### Findings and dispositions

| # | Severity | File | Finding | Status |
|---|----------|------|---------|--------|
| S1 | HIGH | src/lib/security.js:60 | Hardcoded fallback AES key used in production when SHARE_TOKEN_SECRET missing (tokens at rest decryptable by anyone with source) | FIXED (requireSecret, safe 500) |
| S2 | HIGH | src/lib/shares.js:19 | Hardcoded `dev-insecure` HMAC key for share-access MAC in production (password gate forgeable) | FIXED (requireSecret) |
| S3 | MEDIUM | src/lib/auth.js:107 | Open redirect: post-login `next` accepted absolute URLs | FIXED (safeNextPath) |
| S4 | MEDIUM | src/worker.js | No rate limiting on public share endpoints (password brute force + PBKDF2 CPU exhaustion) | FIXED (SHARE_RATE / AUTH_RATE fallback) |
| S5 | MEDIUM | src/lib/shares.js:28,34 | Share cookies Secure flag depended on exact `NODE_ENV==='production'` | FIXED (secureCookieEnabled) |
| S6 | MEDIUM | src/lib/files.js:444 | Unescaped LIKE pattern in folder descendant reclaim → wildcard injection could delete unrelated GitHub blobs | FIXED (escapeLike + ESCAPE '\') |
| S7 | MEDIUM | worker pipeline | No security headers on generated responses / static assets | FIXED (withSecurityHeaders + public/_headers CSP) |
| S8 | MEDIUM | src/lib/files.js putChunkCore/completeUploadCore/streamFile | TypeError → 500 on non-GitHub (`local`) repos | FIXED (400 repo_not_github) |
| S9 | LOW | src/lib/files.js | Expired upload sessions still accepted chunks/completion | FIXED (410 session_expired) |
| S10 | LOW | src/lib/files.js streamFile | Suffix Range `bytes=-N` served wrong slice | FIXED (RFC 9110) |
| S11 | LOW | chunk endpoints | Full body buffered before size validation | FIXED (Content-Length pre-check) |
| S12 | LOW | files/shares name inputs | No filename sanitization (separators, control chars, dot-names) | FIXED (validName, applied to 6 call sites) |
| S13 | LOW | src/lib/repos.js update | Blank name/branch accepted | FIXED |
| S14 | LOW | src/lib/auth.js finalizeLogin | sessions.gc() never invoked | FIXED (opportunistic GC after login) |
| S15 | LOW | src/lib/auth.js githubStart | `?invite=` unbounded length | FIXED (64-char cap) |
| S16 | INFO | tests/github.test.js | Live-GitHub suite cannot run without credentials | SKIPPED — documented |

### Verified-correct areas (no action needed)
- OAuth state: 24-byte CSPRNG, AES-GCM-encrypted in HttpOnly cookie, constant-time
  compare, single-use via cookie clearing, 10-min Max-Age; distinct error codes;
  sanitized logs (no code/secret/token); fail-fast config validation on both
  OAuth steps with identical redirect_uri resolution.
- Sessions: D1-backed, 32-byte CSPRNG ids, expiry enforced in SQL, HttpOnly +
  SameSite=Lax + Secure-by-default, CSRF token stamped per session, destroy on
  logout.
- CSRF: double-submit bound to the session token (not just the cookie) for all
  authenticated mutating routes; public share/auth routes exempt by design and
  unauthenticated by definition.
- Authorization: every owner endpoint filters by `user_id` (repos, folders,
  files, upload sessions, shares); share recipient endpoints re-resolve and
  re-authorize the share on every request; scope checks prevent out-of-share
  file access (direct + descendant folders).
- Password storage: PBKDF2-SHA-256, 200k iterations default, 16-byte CSPRNG
  salt, constant-time verification.
- SQL: 100% prepared statements / bound parameters (no string interpolation of
  user input into SQL; the only dynamic SQL is column-name whitelist in update
  handlers).
- XSS: SPA builds DOM via createElement/text nodes; share landing HTML escapes
  all interpolation; no innerHTML with untrusted data; CSP added as defense in
  depth.
- Secrets: never returned by /api/health or /api/me (booleans only), never
  logged, .dev.vars gitignored, wrangler.jsonc holds only the public client id.
- Storage: per-chunk SHA-256, whole-file SHA-256 for files ≤ 32 MiB with
  client-digest verification, chunk coverage verified on completion, quota
  re-checked at completion (race-safe via reconcileUsage).

## Round 2 — 2026-12-10

Scope: verification-driven re-audit of the three findings raised by the
independent ChatGPT review of the Round 001 package, plus a sweep of the
entire affected code paths (share authorization flow, upload size handling in
both owner and share flows, mock-mode gating in every module that reads
GITHUB_MOCK).

### Findings and dispositions

| # | Severity | File | Finding | Status |
|---|----------|------|---------|--------|
| R1 | HIGH | src/lib/shares.js authorizeShare | Share max-uses bypass: the `seen_<token>` cookie was a plain client-controlled value (`=1`); any client could forge it without ever receiving it and skip use-counting entirely, making max_uses unenforceable | FIXED — seen cookie value is now an HMAC-SHA256 over the share token keyed with SHARE_TOKEN_SECRET; forged/garbage/tampered values are treated as "not seen" and counted |
| R2 | HIGH | src/lib/shares.js authorizeShare | TOCTOU race on use_count: read-check in resolveShare + separate unconditional UPDATE allowed N concurrent first-time requests to exceed max_uses | FIXED — single conditional atomic UPDATE `... WHERE id = ? AND (max_uses IS NULL OR use_count < max_uses)`; zero rows changed → structured 410 share_exhausted (D1/SQLite serializes writes; verified with an 8-way parallel race: exactly 1 grant) |
| R3 | HIGH | src/lib/security.js isUnsafeMode | GITHUB_MOCK=1 alone enabled the insecure dev fallback keys in ANY environment (including production / NODE_ENV unset) | FIXED — isUnsafeMode now requires explicit `NODE_ENV=development`; GITHUB_MOCK is never a route into insecure fallbacks |
| R4 | HIGH | src/lib/auth.js testLogin | Mock-only `/auth/test-login` was gated on `GITHUB_MOCK === '1'` alone; in production with the stray flag set, a mock profile carrying an admin's GitHub login satisfied isAdminLogin → admin session with zero credentials | FIXED — route requires mockModeActive(env) (NODE_ENV=development AND GITHUB_MOCK=1); otherwise 404. Verified against a NODE_ENV=production + GITHUB_MOCK=1 worker instance |
| R5 | HIGH | src/lib/github.js api() | Mock storage backend selected on `GITHUB_MOCK === '1'` alone — production data could "store" into an in-process mock (silent data loss) | FIXED — api() routes through mockModeActive(); production always uses the real GitHub client and fails safely (e.g. github_not_connected) |
| R6 | HIGH | src/lib/files.js putChunk + shares.js uploadChunk | Chunk size caps trusted only the client-controlled Content-Length header, then buffered `request.arrayBuffer()` in full — a missing (chunked TE) or lying Content-Length smuggled unbounded bodies into Worker memory | FIXED — readBodyCapped() streams the body and aborts with 413 as soon as ACTUAL bytes exceed the cap (never buffers an oversized body); Content-Length kept only as a fast-path pre-check |
| R7 | HIGH | src/lib/files.js putChunkCore | Storage inflation: session size was client-declared and only quota-checked at start; chunks were accepted at any size ≤ maxChunk, so a recipient could declare a tiny session and inflate the owner's GitHub storage far beyond the declared size; accumulated chunk sizes could also diverge from sess.size (corrupting Range math/integrity hashing) | FIXED — exact per-chunk size contract enforced in putChunkCore: chunk i (< last) must equal sess.chunk_size; last chunk must equal size − lastIdx·chunk_size → 400 chunk_size_mismatch otherwise. Stored bytes are now bounded by the quota-checked declared size |
| R8 | MEDIUM | src/lib/shares.js upload (single-shot) | No default cap + full-body buffering: without MAX_SHARE_UPLOAD_BYTES the raw/multipart body was read unbounded into memory | FIXED — built-in 64 MiB default cap (operator override via MAX_SHARE_UPLOAD_BYTES); raw path streams through readBodyCapped; multipart body buffered only up to the cap then parsed from the bounded buffer (compatibility-safe: some intermediaries strip multipart Content-Length) |
| R9 | LOW | src/lib/shares.js upload | Latent bug found during the sweep: the single-shot loop sliced at MAX_CHUNK_SIZE while the session was created with the DEFAULT chunk size — any single-shot share upload larger than the default chunk failed at complete with 409 `incomplete` | FIXED — loop slices at sess.chunk_size; regression test uploads 5 MiB single-shot end-to-end (previously broken) |

### Verified-correct areas re-checked in Round 2 (no action needed)
- IDOR/cross-user isolation unchanged: owner endpoints still filter by
  user_id; share endpoints re-authorize on every request; upload sessions are
  scoped by user_id (owner flow) or share_token (share flow).
- CSRF double-submit, OAuth state handling, session security, PBKDF2 password
  storage, prepared statements, security headers: untouched and re-verified by
  the full regression run.
- Seen-cookie MAC ('seen:'+token) and access MAC ('share:'+token) use distinct
  contexts under the same key — no cross-protocol confusion; both compared
  constant-time.
- Landing page intentionally does NOT consume uses (counting happens on
  authorized API access in authorizeShare); unchanged Round 1 semantics.

## Round 3 — 2026-12-11

Scope: full self-audit of the v2.3.0 codebase by three independent auditor
sweeps — (A) sessions/auth/CSRF/invites/OAuth config, (B)
files/shares/repos/serialize/dashboard/schema, (C) frontend/DB/response/
router/GitHub client/wrangler config/dependencies — cross-checked against the
S1–S16 and R1–R9 tables to avoid re-reporting fixed work. Every finding below
was verified against the actual code before implementation.

### Findings and dispositions

| # | Severity | File | Finding | Status |
|---|----------|------|---------|--------|
| R3-1 | HIGH | src/lib/auth.js me(), src/lib/db.js loadUser | /api/me returned the raw loadUser row including github_token (AES-256-GCM ciphertext of the user's GitHub token) to every client on every app load; enabled offline brute-force of SHARE_TOKEN_SECRET and violated data-minimization | FIXED — explicit field allowlist in me() (same as dashboard.account()); token never leaves the server |
| R3-2 | HIGH | src/lib/shares.js uploadChunk | Share chunk endpoint still buffered `request.arrayBuffer()` in full behind only a Content-Length pre-check (Round 2 R6 fix had NOT landed here) — chunked-TE / lying-header bodies were fully buffered before rejection; anonymous memory-exhaustion vector | FIXED — readBodyCapped(request, maxChunk+1024) mirrors the owner flow; cap enforced on ACTUAL streamed bytes, oversized bodies never buffered |
| R3-3 | MEDIUM | src/worker.js handler catch, src/lib/github.js, src/lib/repos.js | Raw error messages leaked to clients: worker fell back to e.message (D1 "UNIQUE constraint failed: ...", TypeErrors); github.js error text embedded internal API paths + 300 chars of GitHub response body; repos.js passed e.message as detail | FIXED — worker catch serializes ONLY structured errors (explicit .code); everything else → generic internal_error with server-side logging; repos.js returns static remediation text |
| R3-4 | MEDIUM | src/lib/auth.js safeNextPath | Tab character bypassed the open-redirect guard: `/\t//evil.com` passed all checks and WHATWG URL parsing strips tabs before resolving → callback redirected to //evil.com | FIXED — tab/VT/FF rejected in safeNextPath (regression vectors in round3 suite) |
| R3-5 | MEDIUM | src/lib/auth.js finalizeLogin | Admin demotion never took effect: approved/invite login branches never reset is_admin, so removing a login from ADMIN_GITHUB_LOGINS left the stale DB flag authoritative forever | FIXED — both non-admin branches write is_admin=0; verified end-to-end with a second worker instance running a different ADMIN_GITHUB_LOGINS (login → is_admin=false → /api/invites 403) |
| R3-6 | MEDIUM | src/worker.js SECURITY_HEADERS | No cache directives on any generated response — authenticated JSON (incl. the R3-1 token ciphertext) and share-access pages were cacheable by heuristic/shared caches | FIXED — cache-control: no-store added to all Worker-generated responses (static assets unaffected) |
| R3-7 | MEDIUM | src/lib/files.js completeUploadCore | Completion TOCTOU: (a) two concurrent completes both passed every check-then-act window → duplicate files rows, double-counted quota; (b) quota was a read-check-then-insert — N concurrent completes of DIFFERENT sessions blew past quota_bytes | FIXED — atomic completion claim (upload_sessions.status 'open'→'completing', migration 0003; loser 409 session_not_open) + atomic quota reservation (single conditional UPDATE used_bytes+? <= quota_bytes; loser structured quota_exceeded) + failure rollback (reconcileUsage re-opens the session); putChunkCore refuses non-open sessions (chunk-mutation-during-completion race closed) |
| R3-8 | MEDIUM | src/lib/files.js renameFolder/reclaimFolderFiles, src/lib/shares.js isDescendantFolder | (a) renameFolder updated only the renamed row — descendants kept stale paths so reclaimFolderFiles (LIKE '/c/%') never matched them → descendant GitHub blobs leaked forever; (b) ancestor/descendant walks had no depth cap — a rename-TOCTOU cycle hung the PUBLIC share download scope check forever | FIXED — descendant paths rewritten in the same D1 batch as the rename; both walks depth-capped at 256 and fail closed |
| R3-9 | MEDIUM | src/worker.js rateLimitAuth/Share, wrangler.jsonc, src/lib/shares.js access | Shipped config had ZERO rate limiting (no AUTH_RATE/SHARE_RATE bindings) → POST /s/:token/access was unthrottled PBKDF2 password guessing | FIXED — D1-backed brute-force limiter (share_pw_attempts table, migration 0003): per share+IP, 10 failures / 15-min window, 429 BEFORE PBKDF2 runs, success resets; independent of optional bindings |
| R3-10 | LOW | src/lib/sessions.js parseCookies | decodeURIComponent threw URIError on malformed % sequences for EVERY request (attachUser parses cookies) → one bad cookie = hard 500 lockout until jar cleared | FIXED — malformed values fall back to the raw string (regression-tested with '%E0%A4%A' and '100%') |
| R3-11 | LOW | src/lib/csrf.js, public/js/api.js | POST /auth/logout rode the blanket '/auth/' CSRF exemption (logout CSRF; SameSite=Lax blunted DB revocation but cookie-clearing responses still fired) | FIXED — exemption narrowed to the three anon auth routes; logout requires the CSRF header; SPA + test clients use the same contract |
| R3-12 | LOW | src/lib/shares.js accessCookie/seenCookie | sh_<token> and seen_<token> cookies lacked HttpOnly | FIXED — both HttpOnly (clients only need them sent) |
| R3-13 | LOW | src/lib/shares.js upload/uploadStart | MAX_FILE_BYTES per-file cap gated only the owner flow — editor-share recipients bypassed it (bounded only by owner quota) | FIXED — same cap enforced on both share upload entry points |
| R3-14 | LOW | src/lib/invites.js createInvite | Invite code entropy 48 bits (GC- + 12 hex) with no expiry; online guessing unmitigated without bindings | FIXED — 64-bit codes (GC- + 16 hex); invite expiry documented as a non-goal needing UI support |
| R3-15 | MEDIUM→LOW | src/lib/auth.js health | Anonymous /api/health disclosed NODE_ENV, OAuth base URL (GHES vs cloud) and the exact expected callback URL — deployment fingerprinting + targeted OAuth-phishing lures | FIXED — anonymous payload keeps ALL diagnostic booleans (operator runbooks) but the string values are admin-only |
| R3-16 | LOW | public/js/uploader.js | Uploader ignored the server-clamped session.chunkSize — with a low operator MAX_CHUNK_SIZE every chunk failed chunk_size_mismatch and the upload died after retries | FIXED — re-slices to session.chunkSize after startUpload |
| R3-17 | LOW | src/lib/github.js | owner path segment never URI-encoded (only repo/branch were); splitFullName accepted '.'/'..' segments (../x produced normalized-path confusion) | FIXED — encodeURIComponent(owner) on every call site; dot segments rejected |
| R3-18 | LOW | src/lib/files.js putChunkCore | Zero-byte uploads could never complete (empty_chunk rejected the only chunk; session stuck until expiry) | FIXED — single empty chunk accepted for size-0 sessions; empty blob committed; download serves content-length 0 |
| R3-19 | LOW | src/lib/files.js listFiles | User file search interpolated %/_ unescaped into LIKE — wildcard widening (scoping to the caller's own repo kept impact nil) | FIXED — escapeLike + ESCAPE applied for consistency |
| R3-20 | LOW | src/lib/files.js, src/worker.js routes | No abort endpoint and no GC for expired upload sessions (abandoned rows + GitHub blobs lingered until manual cleanup) | FIXED — DELETE /api/uploads/:id (owner) + DELETE /api/share/:token/upload/:uploadId (recipient); createUploadSession opportunistically deletes expired session rows (indexed sweep). NOTE: GitHub blobs of aborted/expired sessions are NOT reclaimed (best-effort limitation, disclosed) |
| R3-21 | LOW | public/js/api.js, public/_headers | api.js interpolated raw params into query strings; _headers CSP carried a dead avatars grant and no COOP/CORP | FIXED — URLSearchParams used; COOP/CORP added; dead grant removed (style-src 'unsafe-inline' retained with documented rationale) |
| R3-22 | INFO | public/_headers, wrangler.jsonc | CSP/headers hardening notes (avatars grant dead, COOP missing, HSTS is zone-level) | FIXED where actionable in-repo; HSTS documented as zone-level operator task |
| R3-23 | LOW | src/lib/shares.js create/update | parseInt garbage (NaN) / negative maxUses/expiresAt flowed into binds (NaN → raw D1 error / 500 leak) or created self-DoS shares | FIXED — structured 400 invalid_max_uses / invalid_expires_at before any write |
| R3-24 | LOW | package.json, package-lock.json | Lockfile drift (root version 2.0.0 vs package 2.3.0) + dual lockfiles | FIXED — package-lock.json re-synced via npm install --package-lock-only (2.4.0); dual-lockfile status documented for operators |

### Deliberately NOT fixed in Round 3 (with reasons)
- Share landing inline <script> staticization (would move the widget to a
  static asset + CSP for worker HTML): scoped out as a larger refactor;
  current escaping verified complete; remains known-limitation #7.
- D1 CHECK constraints / files-table UNIQUE via table rebuild: SQLite requires
  table rebuilds for CHECK additions — application-level validation (R3-23)
  covers the writable paths; rebuild deferred as high-risk/low-reward.
- use_count consumed on denied access (viewer hitting download burns a use):
  fail-safe direction (over-counting, never under-counting); restructuring
  authorizeShare would reintroduce ordering risks around the password gate.
- github.js fetch timeout/AbortSignal: changes network behavior with wide
  blast radius; Workers wall-clock/CPU limits already bound hung requests.
- Invite expiry: needs admin-UI workflow; entropy raise (R3-14) taken instead.

### Verified-correct areas re-checked in Round 3 (no action needed)
- IDOR/ownership scoping on every owner query; share session binding
  (share_token); chunk replay after complete (session deleted).
- Permission matrix (viewer/downloader/editor) on every endpoint; password
  MAC gate uniform across meta/list/download/upload paths; PBKDF2 200k +
  safeEqual.
- SQL: 100% parameterized; dynamic SQL limited to column whitelists; ORDER BY
  literals.
- XSS: server-rendered HTML fully escaped; SPA renders via text nodes; no
  document.write/eval/postMessage/localStorage secrets.
- Range parsing (RFC 9110 suffix ranges), storage_path server-generated,
  validName traversal defenses, GitHub path components encoded.
- Round 1/2 fixes intact: requireSecret production enforcement, mockModeActive
  containment, HMAC seen cookies, atomic max_uses UPDATE, readBodyCapped,
  per-chunk size contract, oauth state handling, session rotation/revocation.

## Round 4 — 2026-12-12

Scope: follow-up to the independent review of the v2.4.0 (Round 003)
deliverable, which was NOT APPROVED. The reviewer found that the max_uses
regression reported in Round 002 was still present: `resolveShare()` in
`src/lib/shares.js` rejected every exhausted share before
`authorizeShare()` could validate an existing server-signed seen cookie. This
round verified the finding against the actual v2.4.0 source, fixed the
production code, audited every recipient route for consistent authorization,
and added a dedicated regression suite.

### Findings and dispositions

| # | Severity | File | Finding | Status |
|---|----------|------|---------|--------|
| R4-1 | HIGH | src/lib/shares.js resolveShare(), authorizeShare(), landing(), access() | max_uses regression: `resolveShare()` contained a blanket `if (s.max_uses != null && s.use_count >= s.max_uses) throw share_exhausted`, which ran BEFORE the signed seen-cookie validation in authorizeShare(). A legitimate recipient who had already consumed one counted use (and held the unforgeable `seen_<token>` HMAC cookie) was locked out of download, meta, list, upload and the landing page the moment use_count reached max_uses. The Round 002 cryptographic fix was correct but unreachable for exhausted shares. | FIXED — resolveShare() validates existence/revocation/expiry only; authorizeShare() validates the signed seen cookie BEFORE the max-uses gate (valid cookie → retained access even when exhausted; forged/garbage/tampered cookie → unchanged atomic conditional UPDATE → 410 once exhausted). landing() shows the exhausted page only to visitors without a valid signed cookie; access() admits only existing seen-cookie recipients on an exhausted share (password re-entry still possible). Atomic conditional UPDATE preserved; concurrent first-time requests cannot overshoot max_uses. |
| R4-2 | MEDIUM | src/lib/shares.js sharePwAttempts/sharePwRecordFailure (Round 3 limiter) | Password brute-force limiter bypass under concurrency: the counter was read, then written only AFTER PBKDF2 with a read-then-upsert pattern. N parallel guesses all observed attempts=0/fresh=false, each ran PBKDF2, and each upsert reset the row to attempts=1 — the limiter never reached lockout under parallel load. | FIXED — one serialized D1 statement (`INSERT ... ON CONFLICT ... DO UPDATE ... RETURNING attempts`) reserves an attempt BEFORE PBKDF2; each concurrent caller gets its own attempt number and the 11th+ is refused before verification. Regression: 12 concurrent wrong passwords → 10×401 + 2×429, limiter stays locked (old code 12×401, counter reset). |
| R4-3 | LOW | src/lib/serialize.js serializeShare(), src/lib/shares.js meta() | Owner-private `note` ("for your reference" in the SPA) was included in every share serialization, so any recipient could read it via `GET /api/share/:token` — the landing page's "Open" link exposes that JSON. | FIXED — recipient-facing serialization omits the note; owner endpoints (create/list/get/update) pass `{ owner: true }` and still receive it. |
| R4-4 | LOW | src/lib/shares.js shareAccessMac() | Access-cookie MAC covered only the share token, so changing a share password did NOT invalidate previously issued 24 h access cookies — a holder kept download access after rotation. | FIXED — MAC input is now `'share:' + token + ':' + password_hash`; PBKDF2's random salt makes every password change a new MAC input, so old cookies fail the password gate and the old password no longer verifies. |
| R4-5 | LOW | src/lib/shares.js access() | `POST /s/:token/access` called `request.formData()` before any size check, buffering the full client body on an anonymous public endpoint (memory-exhaustion vector). | FIXED — body read through `readBodyCapped(request, 4096)` (ACTUAL streamed bytes, missing/lying Content-Length included) and parsed from the bounded buffer; oversized bodies get 413 before parsing. |

### Route consistency review (no separate fix needed beyond R4-1)
- `landing()` — exhaustion check added BEFORE the password gate, gated on a
  valid signed seen cookie; existing recipients keep the page, new visitors
  get a 410 page.
- `access()` — exhaustion check added after resolve, before the brute-force
  limiter and PBKDF2; existing seen-cookie holders may re-enter the password,
  new visitors get 410 with no access cookie issued.
- `meta()`, `listFolder()`, `download()` — all call `authorizeShare()`; the
  fix applies uniformly (verified).
- Editor uploads: single-shot `upload()`, `uploadStart()`, `uploadStatus()`,
  `uploadChunk()`, `uploadComplete()`, `uploadAbort()` — all call
  `editorContext()` → `authorizeShare()`; the fix applies uniformly
  (verified).
- `grep` sweep confirms no remaining `use_count` comparison in `src/` outside
  the single atomic UPDATE and the `shareExhausted()` helper used by
  landing/access.

### Regression tests added
`tests/round4-security.test.js` — 77 tests (see TEST_HISTORY Round 4):
exhausted+valid signed cookie retention on download/meta/landing; new visitor
rejection; forged/garbage/tampered/cross-share cookies; password-protected
share after exhaustion incl. re-auth and correct-password rejection for new
visitors; expiry and revocation precedence over a valid cookie; 8-way
concurrency and a signed/new mixed race; folder list and editor upload routes;
unlimited and max_uses=0 boundaries; static source anchors; 12-way concurrent
password brute force (R4-2); owner-private note hiding (R4-3); password
rotation invalidating old access cookies (R4-4); access body size cap (R4-5).

### Honest notes
- The round-004 suite boots one local worker instance; the only
  body-abandoning request (the oversized /access body, R4-5) is deliberately
  the FINAL request so wrangler's LOCAL relay restart artifact cannot affect
  another assertion. The 413 is asserted on the delivered response.
- The expiry test waits 2.3 s because expires_at is stored in integer seconds;
  the assertion is deterministic across a second boundary.
- No test was removed or weakened.

## Round 5 — 2026-12-12

Scope: continued autonomous audit after the Round 004 fixes. The sweep
targeted the remaining documented gaps in the same risk class as the Round
004 findings (request-body memory safety, recipient data minimization) and
re-verified the Round 004 fixes in context. Two findings were fixed; the full
suite (460 tests) passed on a fresh local D1.

### Findings and dispositions

| # | Severity | File | Finding | Status |
|---|----------|------|---------|--------|
| R5-1 | MEDIUM | src/lib/files.js, src/lib/shares.js, src/lib/repos.js, src/lib/dashboard.js, src/lib/auth.js | Every JSON endpoint used `request.json()`, which buffers the entire body before parsing; a single oversized body on any metadata endpoint could pressure Worker memory. This was carried as known-limitation #11 since Round 2 ("JSON endpoints have no application-level body cap; Cloudflare's plan-level request size limit is the external bound"). | FIXED — `readJsonCapped()` enforces a 64 KiB cap against the ACTUAL streamed bytes (readBodyCapped, so missing/lying Content-Length is covered) and parses from the bounded buffer; 413 `body_too_large` when exceeded, 400 `bad_body` for invalid JSON. Applied to all 11 JSON call sites. Regression: 200 KiB JSON → 413 on an owner endpoint and on the public editor `upload/start`, no side effects; small JSON still works. |
| R5-2 | LOW | src/lib/serialize.js rowFolder(), src/lib/shares.js listFolder()/meta() | Recipient-facing folder rows serialized the owner's repo-internal `path` and `parentId` to anonymous share recipients via `GET /api/share/:token/list` and `/api/share/:token` (folder shares). Data-minimization gap (owner folder endpoints legitimately expose paths; recipients do not need them). | FIXED — `rowFolder()` returns only `id` + `name`; owner endpoints keep `serializeFolder()` with the full path. Regression: share list/meta omit path/parentId (including subfolder rows); owner folder endpoint still returns the path. |

### Re-verified in this round (no regression)
- Round 004 fixes intact: signed seen-cookie retention on exhausted shares,
  atomic conditional use-count UPDATE, atomic password limiter, note
  privacy, password-rotation cookie binding, capped `/s/:token/access` body.
- `request.json()` no longer appears anywhere in `src/` (only in the
  readJsonCapped explanatory comment).
- No new dependency, migration, route or secret was introduced.

### Honest notes
- The oversized-body tests run on dedicated worker instances where the 413 is
  the LAST request (a body-abandoning 413 can make wrangler's LOCAL relay
  restart the isolate for the next request — the documented round-002
  artifact). Side effects are verified afterwards on a separate instance.
  Production Cloudflare terminates abandoned bodies at the edge without a
  restart.
- No test was removed or weakened.

## Round 6 — 2026-12-12

Scope: continued autonomous audit after Round 005. This round targeted the
last clearly actionable documented hardening gap from the Round 3 audit: the
worker-generated share landing page carried an inline `<script>` (the editor
upload widget), which prevented a Content-Security-Policy on that page
(known-limitation #14/#15 in FINAL_KNOWN_LIMITATIONS.md). One finding was
fixed; the full suite (481 tests) passed on a fresh local D1.

### Findings and dispositions

| # | Severity | File | Finding | Status |
|---|----------|------|---------|--------|
| R6-1 | LOW | src/lib/shares.js landing(), src/worker.js SECURITY_HEADERS, public/js/share-upload.js (new) | The share landing page embedded the editor upload widget as an inline `<script>`, so worker-generated HTML could not carry a CSP with `script-src 'self'` (it would have blocked the widget). Defense-in-depth gap: any future HTML-escaping regression on that page would have had no CSP backstop. | FIXED — the widget now lives in the static asset `public/js/share-upload.js` and is loaded via `<script src="/js/share-upload.js" data-token="…" defer></script>` (token server-set and HTML-escaped; `/s/<token>` path fallback in the script). Worker-generated responses now carry `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`. Static assets keep their own stricter CSP from `public/_headers`. `style-src 'unsafe-inline'` remains necessary for the small inline `<style>` blocks; no inline script remains. |

### Test contract update (behavioral, not a weakening)
- `tests/api.test.js` previously asserted the landing HTML contained the
  inline script's `/api/share/<token>/upload/start` string. It now asserts the
  landing references `/js/share-upload.js`, renders the upload controls, and
  contains no bare inline `<script>` — the same user-facing capability
  (editor landing offers upload) under the stronger CSP-safe implementation.

### Re-verified in this round (no regression)
- The widget's endpoints (`/upload/start`, `/upload/:id/chunks/:index`,
  `/upload/:id/complete`) still work end to end (R6-5 tests).
- The static SPA index keeps its `_headers` CSP; worker JSON and share pages
  carry the new CSP.
- All Round 1–5 fixes remain in place (full suite green).

### Honest notes
- A browser-level test of the widget's click handler is not possible in this
  harness (no DOM); the external script is verified to be served, read
  `data-token`, use same-origin `fetch` and avoid `innerHTML`, and the exact
  API calls it makes are exercised end to end.
- No test was removed or weakened.

## Round 7 — 2026-12-12 (clean audit cycle, no code change)

Scope: two independent post-fix audit sweeps over the v2.7.0 tree. No new
actionable findings; no production code changed.

### Sweep A — authorization / session / sharing
- `resolveShare()` validates only existence/revocation/expiry; `authorizeShare()`
  validates the signed seen cookie before the max-uses gate; the atomic
  conditional UPDATE is unchanged; concurrent first-time requests cannot
  overshoot `max_uses`.
- `landing()`/`access()` enforce exhaustion only for visitors without a valid
  signed seen cookie; password re-entry remains possible for existing
  recipients; new visitors get 410 with no access cookie.
- Password-rotation MAC is bound to the current `password_hash`; the password
  brute-force limiter is one serialized reservation before PBKDF2; the
  owner-private note is not serialized to recipients; recipient folder rows
  contain only `id` + `name`.
- Every recipient route (`meta`, `list`, `download`, single-shot upload,
  chunked upload start/status/chunk/complete/abort) re-checked for consistent
  authorization; all call `authorizeShare()`/`editorContext()`.
- Session/CSRF/mock containment and owner IDOR scoping re-verified (no
  regression from Rounds 1–6).

### Sweep B — transport / serialization / frontend / build
- `request.json()` no longer appears anywhere in `src/`; all 11 JSON call
  sites use `readJsonCapped()` (64 KiB cap on ACTUAL streamed bytes).
- `/s/:token/access` body is capped at 4 KiB; chunk and single-shot upload
  paths use `readBodyCapped`; no `request.arrayBuffer()` remains on a body
  path.
- Worker-generated responses carry the CSP; the share landing widget is the
  external static script `/js/share-upload.js` (served, same-origin `fetch`,
  `textContent` only, no `innerHTML` assignment); no bare inline `<script>`
  remains on the landing page; static assets keep their `_headers` CSP.
- SQL remains fully parameterized; LIKE patterns are escaped with
  `ESCAPE '\'`; dynamic SQL is limited to column whitelists.
- `package.json` and `package-lock.json` are both at 2.7.0; no new
  dependencies, migrations, routes or secrets were introduced in Round 6/7.
- No `eval`, `document.write`, `new Function` or string-timer sinks in
  `src/` or `public/`.

### Observation recorded as INFO (not actionable)
- `public/js/app.js` contains an unused `el()` template helper and an unused
  `html:` branch in the `h()` helper (both would assign `innerHTML` if ever
  called). Grep confirms zero call sites and zero `html:` usages; no user data
  reaches either path. Removing dead code is cosmetic, not a security fix; it
  is recorded here for transparency and left in place to keep this round
  code-free.

### Conclusion
No new actionable findings in two consecutive post-fix sweeps. The full
suite passes with 481 tests on a fresh local D1 and the final ZIP was
re-verified from the extracted tree. The loop's stop condition is met for
this deliverable; residual items are documented in FINAL_KNOWN_LIMITATIONS.md.

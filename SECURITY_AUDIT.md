# SECURITY_AUDIT — GitCloud Final Project v1 (v1.0.0)

## Scope

Two independent code and configuration reviews across:
- `src/worker.js`, `src/lib/*.js` (auth, CSRF, sessions, shares, files, repos, invites, security, router, response, github, db)
- `public/js/*.js`, `public/index.html`, `public/_headers`
- `server.js` (Node.js 22 runtime adapter)
- `migrations/0001_init.sql` through `0004_folder_root_unique.sql`
- `wrangler.jsonc`, `.env.example`, `.dev.vars.example`

## Findings Remediated in v1.0.0

- **Folder self-cycle bypass via string `parentId` (HIGH)**: Fixed by coercing/validating integer IDs and using `Number()` equality in `src/lib/files.js` and `src/lib/shares.js`.
- **Duplicate root folder collision (HIGH)**: Fixed via partial unique index `migrations/0004_folder_root_unique.sql` and explicit `parent_id IS ?` duplicate checks in `createFolder`/`renameFolder`, eliminating cross-folder path-prefix deletion risk.
- **Missing security headers on early 429/403 responses (MEDIUM)**: Wrapped rate-limit and CSRF rejections in `withSecurityHeaders()` in `src/worker.js`.
- **Malformed URL percent-encoding causing 500s (MEDIUM)**: Handled `URIError` in `src/lib/router.js`.
- **Share default expiry mismatch (MEDIUM)**: Fixed `public/js/app.js` so "Default (7 days)" sends `ttlMs: 604800000` instead of creating a never-expiring share.
- **Dead `innerHTML` helpers removed (LOW)**: Removed unused `el()` helper and `html:` attribute branch from `public/js/app.js`.
- **Malformed PBKDF2 hash handling (LOW)**: Moved `unb64u` decoding inside `try/catch` in `verifyPassword()` so corrupted records fail closed.
- **OAuth callback redirect defense in depth (LOW)**: Verified `ctx` is an object and re-ran `safeNextPath(ctx.next)` before redirecting.
- **External link hardening (LOW)**: Added `rel="noopener noreferrer"` on `target="_blank"` share links.
- **Safe integer size validation (LOW)**: Enforced `Number.isSafeInteger` on upload session sizes.

## Verified Safeguards Preserved

- Parameterized SQL queries throughout `src/lib/*.js` and `migrations/`.
- AES-256-GCM encryption at rest for GitHub tokens (`SHARE_TOKEN_SECRET`) and separate key for OAuth login context (`SESSION_SECRET`).
- Strict `wrangler.jsonc` secret separation (`keep_vars: true`, no secrets in `vars`).
- Double-submit CSRF enforcement on mutating authenticated routes (including `/auth/logout`).
- Streamed byte caps on JSON bodies (64 KiB), password unlock form (4 KiB), chunk uploads, and single-shot share uploads.
- HMAC-signed, token-bound `seen_` cookies and password-hash-bound access cookies.
- Atomic SQLite updates for share use counts, password brute-force throttling, upload completion claims, and quota reservation.
- `mockModeActive` gated on explicit `NODE_ENV=development` AND `GITHUB_MOCK=1`.
- Static path-traversal confinement in `server.js` using `path.resolve` + trailing `path.sep` check.
- Secret scan across `src/`, `public/`, `server.js`, `.env.example`, `.dev.vars.example`, and `wrangler.jsonc`: no hardcoded real API keys or tokens detected.

## Known Residual Limitations

- Live GitHub API integration (`tests/github.test.js`) was not tested without real credentials.
- Cloudflare Workers `AUTH_RATE` / `SHARE_RATE` bindings cannot be exercised locally (share password attempts are protected by the DB-backed limiter).
- Files larger than 32 MiB rely on per-chunk digests rather than in-memory whole-file SHA-256 recomputation.
- Abandoned/expired upload sessions remove DB rows and chunk indexes, leaving unreferenced chunk blobs in GitHub.
- `server.js` omits `X-Frame-Options` and strips `frame-ancestors 'none'` only when serving through the local Node.js preview adapter so preview iframes can render; `src/worker.js` and `public/_headers` retain full framing restrictions for Cloudflare Workers deployments.

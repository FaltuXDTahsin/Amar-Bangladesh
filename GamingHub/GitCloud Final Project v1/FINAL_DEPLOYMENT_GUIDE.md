# FINAL_DEPLOYMENT_GUIDE

> **Round 008 (v2.8.0, secret-binding hardening) — deploy-relevant changes:**
> 1. **SESSION_SECRET is now actually USED and REQUIRED.** It derives the AES
>    key that encrypts the OAuth login-context cookie (`oauthctx`), separate
>    from SHARE_TOKEN_SECRET (GitHub tokens at rest + share MACs). Production
>    refuses to start a login (`SESSION_SECRET_missing`) without it. If you
>    already set it per the older guides, no action needed — just make sure
>    the value differs from SHARE_TOKEN_SECRET.
> 2. **`wrangler.jsonc` now sets `"keep_vars": true`** so plain variables
>    configured in the Cloudflare dashboard survive `wrangler deploy`.
> 3. **`ADMIN_GITHUB_LOGINS` removed from `wrangler.jsonc` `vars`** — it is a
>    SECRET only. Variables and secrets share binding names: a var with a
>    secret's name makes `wrangler secret put` fail (binding-name conflict)
>    and, silently, a deployed var REPLACES and deletes a same-named secret.
>    `wrangler.jsonc` `vars` now contains ONLY `GITHUB_CLIENT_ID` (public)
>    and `NODE_ENV=production`.
> 4. **`/api/health` gained anonymous booleans** (`shareTokenSecretConfigured`,
>    `sessionSecretConfigured`, `adminConfigured`, `dbBinding`,
>    `assetsBinding`, `authRateLimitBinding`, `shareRateLimitBinding`,
>    `configComplete`) and admin-only `secretFingerprints` (16 hex chars of
>    SHA-256 per secret) to verify which value is deployed without exposing
>    any value.
>
> **Round 007 (v2.7.0, audit-only) — no code change; the notes below remain
> the deployment-relevant state of v2.7.0.**
>
> **Round 006 (v2.7.0) deployment-relevant changes**
> 1. **CSP on worker-generated responses:** the share landing/password pages
>    and all API/redirect responses now send
>    `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`.
>    Static assets keep their own stricter CSP from `public/_headers`.
> 2. **Share landing upload widget is now a static asset:** the page loads
>    `/js/share-upload.js` (new file) with a `data-token` attribute instead of
>    an inline script. Deploy the updated `public/` directory with the Worker
>    (no extra build step).
> 3. No new secrets/bindings/migrations. Deploy steps below are unchanged.
>
> **Round 005 (v2.6.0) — still in effect**
> 4. **JSON body cap:** every JSON endpoint rejects bodies over 64 KiB with
>    `413 body_too_large` (actual streamed bytes; missing/lying
>    Content-Length included). Invalid JSON is `400 bad_body`. Legitimate
>    metadata payloads are far below the cap. API consumers sending large
>    JSON bodies must switch to the upload endpoints.
> 5. **Recipient folder rows slimmed:** `GET /api/share/:token` and
>    `/api/share/:token/list` now return folders as `{id, name}` only — the
>    owner-internal `path`/`parentId` are no longer exposed to anonymous
>    recipients. Owner folder endpoints are unchanged.
> 6. No new secrets/bindings/migrations. Deploy steps below are unchanged.
>
> **Round 004 (v2.5.0) — still in effect**
> 7. **max_uses semantics (reviewed fix):** an exhausted share still grants
>    access to a browser holding the server-signed `seen_<token>` cookie
>    (download/meta/list/upload and the landing page); new visitors and
>    forged/garbage/tampered cookies get 410 `share_exhausted`. Revocation and
>    expiry still override the cookie. No action needed on upgrade.
> 8. **Password rotation now invalidates old access cookies:** the access MAC
>    is bound to the current password hash. Changing a share password logs out
>    every browser that only had the old access cookie (the new password must
>    be re-entered). Existing PBKDF2 password hashes are unaffected.
> 9. **Share password brute-force limiter is atomic under concurrency:** 10
>    attempts / 15 min per share+IP, counted before PBKDF2. A successful
>    password resets the window. No new table — `share_pw_attempts` already
>    exists in migration 0003.
> 10. **Public `/s/:token/access` body cap:** 4 KiB on actual streamed bytes
>    (413 `password_too_large` otherwise). Normal password forms are far
>    below the cap.
> 11. Mock mode remains BOTH `NODE_ENV=development` AND `GITHUB_MOCK=1`
>    (`mockModeActive`). In production a stray GITHUB_MOCK=1 is IGNORED
>    (logged loudly, mock:false on /api/health) and /auth/test-login is 404.
> 12. Effective default: single-shot share uploads capped at 64 MiB unless
>    MAX_SHARE_UPLOAD_BYTES is set.
> 13. Upload contract: chunk uploads must match the session's declared
>    chunk geometry exactly (400 chunk_size_mismatch otherwise) — standard
>    clients (SPA uploader, share landing widget) already comply.
> 14. No new secrets/bindings/migrations. Deploy steps below are unchanged.
 — GitCloud Beta v2

## 1. Prerequisites
- Cloudflare account (free plan sufficient), Node 18+, `npm i` / `bun i`.
- A GitHub OAuth App: callback URL `https://<your-worker-domain>/auth/github/callback`.

## 2. Configuration
- `wrangler.jsonc` → vars: `GITHUB_CLIENT_ID` (public), `NODE_ENV=production`.
  `"keep_vars": true` is set — dashboard-configured plain variables survive
  deploys. Never put a secret name in `vars` (binding-name conflict / silent
  secret replacement).
- REQUIRED SECRETS (never in git):
  - `npx wrangler secret put GITHUB_CLIENT_SECRET`
  - `npx wrangler secret put SHARE_TOKEN_SECRET`   # openssl rand -hex 32
    **Round 1 change:** production REFUSES to boot encryption without this.
  - `npx wrangler secret put SESSION_SECRET`       # openssl rand -hex 32, DIFFERENT value
    **Round 8 change:** encrypts the OAuth login-context cookie; production
    login start fails fast (`SESSION_SECRET_missing`) without it.
  - `npx wrangler secret put ADMIN_GITHUB_LOGINS` (comma-separated, lowercase)
- Optional: `GITHUB_CALLBACK_URL`, `DEFAULT_QUOTA_BYTES`, `MAX_CHUNK_SIZE`,
  `MAX_FILE_BYTES`, `MAX_SHARE_UPLOAD_BYTES`, `PBKDF2_ITERATIONS`, `SESSION_TTL_MS`.
- Optional rate limiting (recommended): create Workers Rate Limiting bindings
  `AUTH_RATE` and `SHARE_RATE` (dashboard → Bindings → Rate Limiting).

## 3. Database
- `npx wrangler d1 create gitcloud-beta-v2` (or keep your existing database_id).
- `npx wrangler d1 migrations apply gitcloud-beta-v2 --remote` (0001 + 0002 + 0003).
- NEVER run destructive SQL against production data; migrations are additive.

## 4. Deploy & verify
- `npx wrangler deploy`
- `GET /api/health` → expect `oauthConfigured:true`, `encryptionConfigured:true`,
  `sessionSecretConfigured:true`, `adminConfigured:true`, `configComplete:true`,
  `dbBinding:true`, `callbackMatchesExpected:true`. Signed-in admins can
  compare `secretFingerprints` against `sha256(<value>)` (first 16 hex chars)
  to confirm which value is deployed.
- First login: visit `/`, log in with the admin GitHub login → auto-approved admin.
- Invite flow: admin creates codes at `#/invites`; new users must present one.

## 5. Operational notes
- Sessions live in D1 (7-day default TTL); logout deletes the row.
- Two encryption secrets, two blast radii: rotating SHARE_TOKEN_SECRET makes
  stored GitHub tokens undecryptable (users reconnect GitHub); rotating
  SESSION_SECRET only breaks logins that are in flight (< 10 min).
- Quota recomputed from the files table on dashboard/account/delete/upload.
- Uploads: chunk size default 4 MiB (client), per-blob cap MAX_CHUNK_SIZE 8 MiB;
  files >32 MiB skip whole-file SHA-256 (per-chunk digests still verified).
- If SHARE_TOKEN_SECRET must be rotated: existing GitHub tokens/encrypted blobs
  decrypt to null (sessions/flows fail safely) — users reconnect GitHub and
  re-login; share passwords remain valid (PBKDF2, not secret-derived).

# GitCloud Final Project v1 (v1.0.0)

Turn your own GitHub repositories into cloud storage — runnable on both
**Cloudflare Workers + D1** (`src/worker.js`) and **Node.js 22+** (`server.js`
with built-in `node:sqlite` D1 adapter).

- **Backend**: Cloudflare Worker entry (`src/worker.js`) + Node.js 22 adapter (`server.js`).
- **Database**: Cloudflare D1 or local SQLite (`migrations/0001_init.sql`, `0002_share_uploads.sql`, `0003_round3_hardening.sql`, `0004_folder_root_unique.sql`).
- **Storage**: GitHub repositories via the Git Data API (chunked blobs, one
  tree+commit per file).
- **Auth**: GitHub OAuth (server-side) + invite-gated registration. Tokens
  encrypted at rest (AES-256-GCM, `SHARE_TOKEN_SECRET`); the OAuth
  login-context cookie encrypted separately with `SESSION_SECRET`.
- **Frontend**: responsive vanilla-JS SPA (`public/`), no build step.

## Features

- Sign in with GitHub; sign out; secure D1/SQLite-backed sessions.
- Invite/admin-gated registration — random visitors cannot get access.
- Connect multiple GitHub repositories; add more any time; per-repo usage.
- Chunked, resumable uploads (bounded concurrency, resume by skipping
  received chunks); reconstruction + sha256 integrity verification.
- **No per-file size cap**: files are chunked into Git blobs, so file size is
  bounded only by the user's quota (and GitHub's repo-size limits). Operators
  may optionally set `MAX_FILE_BYTES` to impose a cap.
- Browse, search, download (with HTTP Range), rename, delete files.
- Folder tree with nested folders, root-level uniqueness, and recursive delete.
- Secure sharing: viewer / downloader / editor permissions, optional password,
  expiry, use-count limits, revocation. Anonymous recipients supported.
- **Editor share recipients can upload** into the shared folder — anonymously,
  via a single-shot endpoint or the chunked/resumable endpoints, with the
  bytes counted against the owner's quota. The share landing page includes an
  upload widget for editor folder shares.
- Per-user storage quota with realistic accounting.
- Admin invite-code management.

## Quick start

### Node.js 22+ (local / AI Studio)

```bash
npm install
cp .env.example .env                    # edit values (no real secrets committed)
npm run build                           # syntax check
npm run dev                             # http://0.0.0.0:3000
npm test                                # 585 assertions across 11 suites
```

### Cloudflare Workers + D1

```bash
npm install
cp .dev.vars.example .dev.vars          # edit values
npx wrangler d1 migrations apply gitcloud-beta-v2 --local
npx wrangler dev                        # http://localhost:8787
npm test
```

## Verifying the real GitHub integration

`GITHUB_MOCK` is for local development only. The real OAuth + Git Data API
code path is verified by `tests/github-wire.test.js`: it runs the real Worker
with `GITHUB_MOCK` unset and redirects GitHub traffic to a local protocol
emulator via `GITHUB_API_BASE` / `GITHUB_OAUTH_BASE` (the same overrides let
you point the app at GitHub Enterprise Server). It asserts, over real HTTP:

- the OAuth authorize URL, state cookie, code exchange (with client secret),
  `/user` profile fetch, session + encrypted token-at-rest;
- repo reachability, chunk uploads as base64 Git blobs, one tree+commit per
  file, non-forced ref fast-forwards, raw-blob download reconstruction
  (byte-identical), Range requests, and delete commits;
- wire rules: every API call carries the Bearer token, blob SHAs match the
  real git blob sha1 formula, `base_tree` always matches the head tree.

For an end-to-end run against the real `api.github.com` with your own
credentials, set `GITHUB_TEST_TOKEN` / `GITHUB_TEST_OWNER` / `GITHUB_TEST_REPO`
and run `node tests/github.test.js`.

## Deploy

See **[DEPLOYMENT.md](./DEPLOYMENT.md)** for the full manual Cloudflare
Dashboard + wrangler steps (create D1, run migrations, set secrets, deploy,
bootstrap the first admin).

## Project layout

```
wrangler.jsonc            Worker config (D1 binding, assets, compat date, keep_vars)
migrations/0001_init.sql  D1 schema
migrations/0002_share_uploads.sql  share-attributed upload sessions (editor uploads)
migrations/0003_round3_hardening.sql upload completion claims + share password limiter
src/worker.js             entry: request pipeline + route table + assets
src/lib/
  response.js             JSON / cookie / redirect helpers
  security.js             Web Crypto: AES-GCM token-at-rest + login-context,
                          PBKDF2, tokens, secret fingerprints
  db.js                   D1 helpers (now, loadUser, reconcileUsage, sha256)
  sessions.js             D1 session store + cookies
  csrf.js                 double-submit CSRF
  invites.js              invite codes + admin-login config
  auth.js                 GitHub OAuth + invite/admin gate (GITHUB_OAUTH_BASE override)
  github.js               Git Data API client (blobs/trees/commits; GITHUB_API_BASE override)
  githubMock.js           in-process mock (GITHUB_MOCK=1 only)
  repos.js                repository CRUD + GitHub connect
  files.js                folders, chunked upload/download/delete + session cores
  shares.js               owner + recipient share endpoints (incl. editor upload)
  dashboard.js            dashboard, account, admin invites
  serialize.js            row → camelCase API serialization
  router.js               path matcher
public/                   index.html, css/app.css, js/{app,api,uploader,share-upload}.js
tests/api.test.js         integration suite (81 assertions)
tests/github-wire.test.js real OAuth + Git Data client vs a wire emulator (37 assertions)
tests/oauth-flow.test.js   real OAuth flow vs an emulator (60 assertions)
tests/secrets-config.test.js  secret bindings + wrangler.jsonc rules + safe diagnostics
tests/security-regressions.test.js  Round 1 security regressions (49)
tests/round2-security.test.js        Round 2 security regressions (70)
tests/round3-security.test.js        Round 3 security regressions (68)
tests/round4-security.test.js        Round 4 max-uses + audit regressions (77)
tests/round5-security.test.js        Round 5 JSON body cap + minimization (18)
tests/round6-security.test.js        Round 6 CSP + externalized landing widget (21)
tests/github.test.js      live GitHub harness (auto-skip without creds)
```

## Security notes

- GitHub tokens never reach the browser; they are encrypted at rest in D1
  (AES-256-GCM keyed from `SHARE_TOKEN_SECRET`).
- The OAuth login-context cookie (`oauthctx`: state/next/invite) is encrypted
  with a SEPARATE key derived from `SESSION_SECRET` — rotating one secret
  never breaks the other.
- Sessions are D1-backed (not in-memory), httpOnly cookie, `secure` in prod.
- CSRF double-submit on all mutating requests (auth + public share paths
  exempt — those are authenticated by the secret share token in the URL, not
  by cookies).
- Share editor uploads re-verify share validity, permission, password and the
  owner's quota on every request; a session created through a share can only
  be driven by that same share token.
- No plaintext passwords (PBKDF2-SHA256 for share passwords).
- `/api/health` reports secret configuration as booleans only (plus admin-only
  truncated SHA-256 fingerprints) — no secret value is ever returned.
- `GITHUB_MOCK` must never be set in production.
- Deploy rules: secrets go in dashboard/`wrangler secret put` ONLY — never in
  `wrangler.jsonc` `vars` (binding-name conflict / silent secret replacement);
  `"keep_vars": true` keeps dashboard variables across deploys.

## License

MIT.

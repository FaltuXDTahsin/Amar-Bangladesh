# GitCloud — Deployment Guide (manual, via Cloudflare Dashboard + wrangler)

You deploy this yourself. This guide lists every step and every secret name you
must configure. Nothing touches your Cloudflare or GitHub account from here.

## Architecture (what you are deploying)

- **Frontend**: static SPA served from the Worker's `assets` binding (`public/`).
- **Backend**: a single Cloudflare Worker (`src/worker.js`) — no Node server.
- **Database**: Cloudflare **D1** (`migrations/0001_init.sql` + `0002_share_uploads.sql`).
- **Object storage**: **GitHub repositories** via the Git Data API (blobs +
  trees + commits). No R2, no local filesystem, no SQLite in production.
- **Auth**: GitHub OAuth (server-side token exchange) + invite-gated
  registration. Tokens are encrypted at rest in D1 (AES-256-GCM).

## Prerequisites

1. A Cloudflare account (free tier is sufficient).
2. A GitHub account. Create a GitHub OAuth App:
   - https://github.com/settings/developers → "New OAuth App".
   - **Homepage URL**: `https://<your-worker-domain>` (you'll know this after
     step 5; you can fill the callback later).
   - **Authorization callback URL**: `https://<your-worker-domain>/auth/github/callback`
   - Note the **Client ID** and generate a **Client Secret**.

## Step 1 — Create the D1 database

Dashboard: **Workers & Pages → D1 → Create database**, name it `gitcloud`.
Copy the **Database ID** shown.

(Or: `npx wrangler d1 create gitcloud` — it prints the ID.)

## Step 2 — Put your D1 ID into the config

Open `wrangler.jsonc` and replace `REPLACE_WITH_YOUR_D1_DATABASE_ID` with the
Database ID from step 1.

## Step 3 — Apply the database migrations

```
npm install
npx wrangler d1 migrations apply gitcloud-beta-v2 --remote
```

This creates all tables (users, sessions, repositories, folders, files,
upload_sessions, upload_chunks, shares, audit_log, invites) and applies
`0002_share_uploads.sql` (share-attributed upload sessions for editor
uploads). Upgrading an existing deployment runs only the new migration.

(Dashboard alternative: Workers & Pages → D1 → your DB → "Query" → paste the
contents of `migrations/0001_init.sql` and then `0002_share_uploads.sql` and
run. The `d1_migrations` tracking table is optional if you do it this way.)

## Step 4 — Set your secrets (REQUIRED)

Set each of these as a **secret** (encrypted, not visible after set). Use the
dashboard (Workers & Pages → your Worker → Settings → Variables and Secrets →
Add → type: Secret) or:

```
npx wrangler secret put GITHUB_CLIENT_SECRET
npx wrangler secret put SHARE_TOKEN_SECRET
npx wrangler secret put SESSION_SECRET
npx wrangler secret put ADMIN_GITHUB_LOGINS
```

> **Binding names are shared between variables and secrets.** A Worker cannot
> have a variable and a secret with the same name:
> - `npx wrangler secret put NAME` FAILS with a binding-name conflict while a
>   plain variable named `NAME` still exists in `wrangler.jsonc` `vars` (or the
>   dashboard).
> - Silently worse: `wrangler deploy` re-applies `wrangler.jsonc` `vars`, and
>   **deploying a variable whose name matches an existing secret REPLACES the
>   secret and deletes it** — without failing. This is the classic
>   “I configured the secret in the dashboard and then it stopped working”
>   failure mode.
>
> The shipped `wrangler.jsonc` therefore keeps ONLY public values in `vars`
> (`GITHUB_CLIENT_ID`, `NODE_ENV`) and sets `"keep_vars": true` so
> dashboard-added plain variables (e.g. `GITHUB_CALLBACK_URL`,
> `DEFAULT_QUOTA_BYTES`) survive deploys instead of being deleted. Never move
> any of the four names below into `vars`.

> **Do NOT run `wrangler secret put GITHUB_CLIENT_ID`** — the Client ID is
> public and already lives in `wrangler.jsonc` → `vars`. Setting it as a
> secret AND a var at the same time makes `wrangler deploy` fail with a
> binding-name conflict. If you created it as a secret earlier, delete
> it in the dashboard first.

| Secret name | Required | Value |
| --- | --- | --- |
| `GITHUB_CLIENT_SECRET` | yes | The Client Secret of the **same** GitHub OAuth App as the Client ID in `wrangler.jsonc`. **Never** put it in `wrangler.jsonc` or commit it to git. |
| `SHARE_TOKEN_SECRET` | yes | Long random hex (`openssl rand -hex 32`). Derives the AES key that encrypts GitHub tokens at rest **and the HMAC keys for share access/seen cookies**. **Must be stable** — changing it invalidates all stored GitHub tokens. |
| `SESSION_SECRET` | yes | Long random hex (`openssl rand -hex 32`). Derives the AES key that encrypts the OAuth **login-context cookie** (`oauthctx`: state/next/invite). **Must be stable** — changing it only breaks logins that are in flight (< 10 min). Use a DIFFERENT value than `SHARE_TOKEN_SECRET` (separate keys, separate blast radii). |
| `ADMIN_GITHUB_LOGINS` | yes | Comma-separated GitHub logins (lowercase) auto-approved as admins, e.g. `your-login`. Bootstrap yourself here. Secret, NOT a `wrangler.jsonc` var (see the binding-name warning above). |
| `DEFAULT_QUOTA_BYTES` | no | Per-user quota. Default `2147483648` (2 GiB). |
| `MAX_CHUNK_SIZE` | no | Max chunk (Git blob) bytes. Default `8388608` (8 MiB). |
| `MAX_FILE_BYTES` | no | Optional per-file cap. **Unset by default — there is no application-level file size limit**; quota is the bound. Set (e.g. `104857600`) only if you want an explicit cap. |
| `MAX_SHARE_UPLOAD_BYTES` | no | Optional cap for single-shot share uploads (recipient posts the whole body in one request). Unset = no cap; the chunked share endpoints are the path for large recipient uploads. |
| `GITHUB_SCOPE` | no | Default `repo user:email`. |
| `PBKDF2_ITERATIONS` | no | Share-password hashing iterations. Default `200000`. |
| `GITHUB_API_BASE` | no | Default `https://api.github.com`. Point at a **GitHub Enterprise Server** API base to store in GHES instead of github.com. |
| `GITHUB_OAUTH_BASE` | no | Default `https://github.com`. Set alongside `GITHUB_API_BASE` for GHES OAuth. |
| `GITHUB_CALLBACK_URL` | no | **Leave unset** for a `*.workers.dev` deployment — the Worker derives `<origin>/auth/github/callback` automatically. Only set it for custom domains, and it must exactly equal the URL registered on the GitHub OAuth App AND live on this deployment's host (a cross-host value is rejected at `/auth/github` because the OAuth context cookie could not survive the redirect). |

### Plain-text variables (wrangler.jsonc `vars` — public, not secrets)

| Var | Value | Notes |
| --- | --- | --- |
| `GITHUB_CLIENT_ID` | your OAuth App Client ID | Public. Already set in `wrangler.jsonc`. |
| `NODE_ENV` | `production` | Already set in `wrangler.jsonc`. Enables `Secure` cookies and strict OAuth callback validation. Only `development` (local `.dev.vars`) disables them. |

Anything else an operator adds as a plain Variable in the dashboard (e.g.
`GITHUB_CALLBACK_URL`, `DEFAULT_QUOTA_BYTES`, `MAX_CHUNK_SIZE`) survives
deploys because `wrangler.jsonc` sets `"keep_vars": true`. Without that flag
every `wrangler deploy` would replace the variable set with only the two vars
above and delete the dashboard ones.

### Environments (production / preview)

This project defines a single wrangler environment — there is no
`[env.preview]` block, so `NODE_ENV=production` in `vars` applies to every
deployment, including preview URLs (`wrangler versions upload --preview-urls`
/ Connect-to-Git preview builds). Secrets are per-Worker: production, preview
and `wrangler dev` (via `.dev.vars`) resolve the SAME binding names, so a
preview deployment runs with production secrets and production cookie rules.
Do not add a preview environment with `NODE_ENV` unset or `development` —
secure-by-default still applies, but the strict OAuth callback-origin check
and mock-mode gating all key off `NODE_ENV`, and a permissive preview sharing
cookies with production is a footgun. If you intentionally add named
environments later, re-declare every binding per environment (vars, D1,
assets) — bindings are not inherited.

`/api/health` reports the configuration as **booleans only** — it never echoes
any credential value. After every deploy, open
`https://<your-worker-domain>/api/health` and check that `oauthConfigured`,
`clientIdConfigured`, `clientSecretConfigured`, `shareTokenSecretConfigured`,
`sessionSecretConfigured`, `adminConfigured`, `callbackMatchesExpected`,
`encryptionConfigured` and `configComplete` are all `true` before testing a
login. While signed in as an administrator, `/api/health` additionally returns
`secretFingerprints` — 16 hex chars of SHA-256 of each secret value — so you
can verify the DEPLOYED value matches what you set (dashboard secrets cannot
be read back): compute `echo -n '<value>' | sha256sum` and compare the first
16 hex characters. Fingerprints never contain (a substring of) the value.

**Never set `GITHUB_MOCK` in production.** It is for local dev/tests only
(enables an in-process fake GitHub). Since Round 002 the flag is also
*structurally ignored* outside explicit development: mock routing, the
insecure dev fallback keys and the mock-only `/auth/test-login` route are all
gated on `NODE_ENV=development` **and** `GITHUB_MOCK=1` together
(`mockModeActive`). With `NODE_ENV=production` (or NODE_ENV unset) and a stray
`GITHUB_MOCK=1`, the Worker logs a loud warning and reports `mock:false` on
`/api/health` — check that after deploy.

Non-secret vars (`DEFAULT_QUOTA_BYTES`, `MAX_CHUNK_SIZE`, `GITHUB_SCOPE`,
`PBKDF2_ITERATIONS`) may be set as plain **Variables** instead of secrets if
you prefer. With `"keep_vars": true` (set in `wrangler.jsonc`) variables and
secrets configured in the dashboard survive deploys; the `wrangler.jsonc`
`vars` themselves are re-applied on each deploy. Watch the two binding-name
rules from Step 4: a name must never exist as BOTH a var and a secret, and a
deployed var silently replaces a same-named secret.

## Step 5 — Deploy the Worker

```
npx wrangler deploy
```

This uploads `src/worker.js` (bundled) + the `public/` assets and creates the
D1 binding. Note the published URL (e.g. `https://gitcloud.<your-subdomain>.workers.dev`,
or your custom domain).

## Step 6 — Finish the GitHub OAuth App

Back in the GitHub OAuth App settings, set the **Authorization callback URL**
to `https://<your-worker-domain>/auth/github/callback` (it must match
`GITHUB_CALLBACK_URL` exactly).

## Step 7 — First sign-in + bootstrap access

1. Visit `https://<your-worker-domain>/#/login`.
2. Enter your GitHub login is in `ADMIN_GITHUB_LOGINS`, so you do **not** need
   an invite code. Click **Continue with GitHub** and authorize.
3. You are signed in as an administrator. Open **Invites** and create invite
   codes for anyone else you want to allow in.
4. New users enter an invite code on the login page, then Continue with GitHub.
   Without a valid code (and not being an admin), sign-in is refused — random
   visitors cannot gain access.

## Troubleshooting — the exact errors you may see

Check `https://<your-worker-domain>/api/health` first — it tells you which
piece is missing without exposing any value:

```json
{
  "ok": true,
  "oauthConfigured": true,       // both OAuth credentials present
  "clientIdConfigured": true,    // GITHUB_CLIENT_ID set
  "clientSecretConfigured": true,// GITHUB_CLIENT_SECRET set
  "shareTokenSecretConfigured": true, // SHARE_TOKEN_SECRET set
  "sessionSecretConfigured": true,    // SESSION_SECRET set
  "adminConfigured": true,       // ADMIN_GITHUB_LOGINS set
  "dbBinding": true,             // D1 binding present
  "assetsBinding": true,         // static assets binding present
  "authRateLimitBinding": false, // optional AUTH_RATE binding
  "shareRateLimitBinding": false,// optional SHARE_RATE binding
  "callbackUrlConfigured": false,// GITHUB_CALLBACK_URL explicitly set? (unset = derived)
  "callbackUrlValid": true,
  "callbackMatchesExpected": true, // callback == <origin>/auth/github/callback
  "encryptionConfigured": true,  // SHARE_TOKEN_SECRET set (legacy aggregate)
  "configComplete": true,        // client id + all three secrets present
  "inviteGated": true, "mock": false
}
// Administrator-only additions (NOT shown to anonymous callers):
// "env": "production", "expectedCallbackUrl": "https://…workers.dev/auth/github/callback",
// "oauthBase": "https://github.com",
// "secretFingerprints": { "GITHUB_CLIENT_SECRET": "a1b2…", "SHARE_TOKEN_SECRET": "…",
//                         "SESSION_SECRET": "…", "ADMIN_GITHUB_LOGINS": "…" }
```

**1. `oauth_not_configured` / login button errors with `oauth_client_id_missing`**
`GITHUB_CLIENT_ID` was not deployed. It belongs in `wrangler.jsonc` → `vars`
(then redeploy) or as a dashboard plain-text Variable. (`oauth_client_id_missing`
is the fail-fast replacement for the old generic `oauth_not_configured`.)

**2. “The client_id and/or client_secret passed are incorrect.”** (`incorrect_client_credentials`)
GitHub rejected the credential PAIR at the token endpoint. One of:
- `GITHUB_CLIENT_SECRET` was never set on the deployed Worker — the old code
  silently sent the literal string `"undefined"` as the secret. The fixed code
  refuses to start the flow instead (`oauth_client_secret_missing`), but you
  still must set the secret.
- The deployed secret belongs to a **different** OAuth App than the deployed
  `GITHUB_CLIENT_ID` (easy to hit after creating a new OAuth App: the new
  secret must be stored, and `wrangler.jsonc` must carry the **new** Client
  ID, then `npx wrangler deploy`).
- Whitespace/newline pasted into the secret (the Worker trims values, but
  re-set it cleanly anyway).

Remedy: `npx wrangler secret put GITHUB_CLIENT_SECRET` with the secret of the
same app as the deployed Client ID (secrets apply immediately — no redeploy
needed), or set it in the dashboard. Then verify `clientSecretConfigured:
true` on `/api/health` and log in again.

**3. “OAuth state mismatch …”** (`oauth_state_mismatch`, `oauth_state_missing`,
`oauth_context_invalid`)
The callback arrived without a usable OAuth context. Causes, in order of
likelihood:
- The login start never succeeded (e.g. it failed with
  `oauth_not_configured`), so the context cookie was never set, while the
  browser still landed on the callback URL. → Fix the configuration and start
  a fresh login from the site's login page.
- `GITHUB_CALLBACK_URL` points at a different host than the deployment (the
  host-scoped context cookie cannot survive a cross-host redirect). → Unset it
  or set it to `<origin>/auth/github/callback`; the fixed code rejects this at
  `/auth/github` with `oauth_callback_mismatch`.
- `SESSION_SECRET` was changed between starting and finishing the login
  (it encrypts the login-context cookie), or the login sat longer than
  10 minutes (`oauth_context_invalid`). → Just start again.
- The browser blocked/dropped cookies. → Allow cookies for the site.
Each case now lands on the login page with its own distinct message instead
of one generic error.

**4. `redirect_uri_mismatch` at the token endpoint**
The `redirect_uri` used must exactly equal the **Authorization callback URL**
registered on the GitHub OAuth App. The Worker sends the same value at both
OAuth steps; set `GITHUB_CALLBACK_URL` to that exact URL or leave it unset
(`workers.dev` deployments) and make sure the GitHub App's callback field is
`https://<your-worker-domain>/auth/github/callback`.

**5. Health shows `encryptionConfigured: false`**
`SHARE_TOKEN_SECRET` is unset — GitHub tokens would be encrypted with a
built-in fallback key. Set the secret (`npx wrangler secret put
SHARE_TOKEN_SECRET`). The sibling `sessionSecretConfigured: false` means
`SESSION_SECRET` is unset — the OAuth login can never complete; login start
fails fast with `SESSION_SECRET_missing`. Set it with a DIFFERENT random
value.

**6. `npx wrangler secret put NAME` fails with a binding-name conflict**
A plain variable with the same name exists in `wrangler.jsonc` `vars` (or was
added in the dashboard). Delete the VARIABLE, keep the secret — the four
secret names (`GITHUB_CLIENT_SECRET`, `SHARE_TOKEN_SECRET`,
`SESSION_SECRET`, `ADMIN_GITHUB_LOGINS`) must never appear in `vars`.
Conversely, if `/api/health` shows a secret as configured but logins behave
as if it is wrong (e.g. `incorrect_client_credentials`), compare the admin
`secretFingerprints` against `echo -n '<value>' | sha256sum` — a same-named
plain variable deployed over a secret silently replaces it.

## Deploying from a phone (no laptop)

Everything can be done in a mobile browser; no local terminal is required:

1. **GitHub app settings (mobile browser is fine):** create the OAuth App at
   `github.com/settings/developers`, set the Authorization callback URL to
   `https://gitcloud-beta-v2.<your-subdomain>.workers.dev/auth/github/callback`
   (adjust subdomain), copy the **Client ID**, generate the **Client Secret**.
2. **Put the repo on GitHub** (GitHub mobile web UI: upload the project ZIP
   via "Add file → Upload files", or edit `wrangler.jsonc` in the web editor
   to set `GITHUB_CLIENT_ID`).
3. **Cloudflare dashboard → Workers & Pages → gitcloud-beta-v2 → Settings →
   Variables and Secrets:** add Secrets `GITHUB_CLIENT_SECRET`,
   `SHARE_TOKEN_SECRET` (`openssl rand -hex 32` on any device, or any long
   random string — use a DIFFERENT value for each), `SESSION_SECRET`,
   `ADMIN_GITHUB_LOGINS` (type **Secret**).
   Never add a variable named `GITHUB_CLIENT_ID` here — it is in
   `wrangler.jsonc` — and never add any of the four secret names as plain
   variables (a same-named variable silently replaces the secret on deploy).
4. **Deploy:** Workers & Pages → **Create → Connect to Git**, pick the repo,
   keep the default build/deploy command (`npx wrangler deploy`), deploy.
   Cloudflare builds and deploys from your phone; later pushes redeploy
   automatically. (Alternatively run `npx wrangler deploy` from any machine —
   including a Termux/SSH session — after `npx wrangler login`.)
5. **Verify:** open `/api/health` in the mobile browser and check that
   `oauthConfigured`, `clientIdConfigured`, `clientSecretConfigured`,
   `shareTokenSecretConfigured`, `sessionSecretConfigured`,
   `callbackMatchesExpected`, `encryptionConfigured`, `configComplete` are
   `true` and `mock` is `false`. Then sign in at `/#/login`.
6. **Finish the OAuth App:** if you created the app before knowing the final
   workers.dev URL, update its callback URL in step 1 to the exact deployed
   URL.

## Optional — Edge rate limiting on /auth/*

The Worker calls `env.AUTH_RATE.limit({ key: ip })` on `/auth/*` when the
binding exists, and skips it otherwise. To enable 50 requests / 15 min per IP,
add this block to `wrangler.jsonc` and redeploy:

```jsonc
"unsafe": {
  "bindings": [
    { "name": "AUTH_RATE", "type": "ratelimit", "namespace_id": "1001", "simple": { "limit": 50, "period": 900 } }
  ]
}
```

For broader API rate limiting, use a Cloudflare **Rate Limiting Rule** or WAF
custom rule in the dashboard (Security → WAF → Rate limiting rules).

## Connect a storage repository

After signing in: **Repositories → New repository**. Enter a name (your label)
and the GitHub full name `owner/repo` of a repo you own (create an empty repo
on GitHub first). The repo must be reachable by your token (the OAuth `repo`
scope covers this). Files you upload are stored as chunked Git blobs under
`files/<fileId>/chunk-<N>` in that repo, committed one-tree-per-file.

## Share editor uploads (recipients upload into a shared folder)

A share created with **kind: folder** and **permission: editor** lets the
recipient — who needs no account — upload files into the shared folder:

- The share landing page (`/s/<token>`) shows an **Upload** widget that drives
  the chunked endpoints with progress.
- API surface (all public, authenticated by the secret share token):
  - `POST /api/share/:token/upload` — single-shot; `multipart/form-data`
    (field `file`) or a raw body with the name in `x-file-name` / `?name=`.
  - `POST /api/share/:token/upload/start` →
    `POST /api/share/:token/upload/:uploadId/chunks/:index` →
    `POST /api/share/:token/upload/:uploadId/complete` — chunked/resumable
    (same protocol as the owner flow), with `GET …/upload/:uploadId` for
    resume status.
- Rules: viewer/downloader shares get `403 upload_not_allowed`; file shares
  get `400 not_a_folder`; password-protected shares require the unlock cookie;
  the file is stored in the owner's repo and counted against the **owner's**
  quota (`413 quota_exceeded` when exceeded); audit log records
  `share.upload` events.

## Limits (communicated honestly)

- **Per file: none (application-level cap removed in v2.1).** Files are
  chunked into Git blobs (each ≤ `MAX_CHUNK_SIZE`, default 8 MiB), so the
  reconstructed file can be arbitrarily large within the user's quota —
  verified by the suite with a 105 MiB round-trip. Set `MAX_FILE_BYTES` if
  your operator policy requires an explicit cap. GitHub-side constraints still
  apply per *repo* (below).
- **Per repo**: GitHub recommends < 1 GiB, hard limit 5 GiB; many commits can
  slow the repo. Use multiple repositories (the app supports that).
- **Worker**: 128 MB memory; whole-file sha256 is computed only for files
  ≤ 32 MB (larger files rely on per-chunk integrity + client digest, still
  verified). Single-shot share uploads buffer the request body in memory —
  use the chunked share endpoints for large recipient uploads.
- **D1 free tier**: 5 M rows read/day, 100 k rows written/day, 5 GB storage —
  ample for personal use.
- **Free services only**: no R2, no paid plan required.

## Local development / tests

```
npm install
cp .dev.vars.example .dev.vars      # then edit values
npx wrangler d1 migrations apply gitcloud-beta-v2 --local
npx wrangler dev                    # http://localhost:8787
npm test                            # api suite (81) + wire GitHub suite (37) + OAuth flow suite (60)
node tests/api.test.js              # api suite alone (local D1 + mock GitHub)
node tests/github-wire.test.js      # real OAuth + Git Data client vs wire emulator
node tests/oauth-flow.test.js       # OAuth failure modes + success path (9 scenarios)
node tests/secrets-config.test.js   # secret bindings, wrangler.jsonc rules, diagnostics
node tests/github.test.js           # live harness — SKIP without GITHUB_TEST_* creds
```

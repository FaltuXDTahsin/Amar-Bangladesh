# GitCloud Beta v2 — OAuth login fix report

Date: 2026-12-09
Scope: GitHub OAuth login failure on `gitcloud-beta-v2` (production Worker).

## Symptoms (observed in production)

1. `oauth_not_configured` from `/auth/github`.
2. After adding `GITHUB_CLIENT_ID` to `wrangler.jsonc`, the authorize redirect
   worked, but the callback failed with:
   `GitHub did not return an access token: The client_id and/or client_secret passed are incorrect.`
   (GitHub's `incorrect_client_credentials`.)
3. An earlier attempt failed with `OAuth state mismatch. Please try logging in again.`
4. `/api/health` reported only `oauthConfigured: !!env.GITHUB_CLIENT_ID` — it
   could never see a missing/incorrect secret.

## Root cause (code-verified)

`src/lib/auth.js` (old `githubCallback`) exchanged the code like this:

```js
body: new URLSearchParams({
  client_id: env.GITHUB_CLIENT_ID,
  client_secret: env.GITHUB_CLIENT_SECRET,   // ← undefined in production
  code,
  redirect_uri: env.GITHUB_CALLBACK_URL || `${new URL(request.url).origin}/auth/github/callback`,
})
```

`new URLSearchParams({ a: undefined })` serializes the **literal string
`"undefined"`** as the value. `GITHUB_CLIENT_SECRET` was never deployed on the
Worker (it appears nowhere in the repo; `wrangler.jsonc` carried only
`GITHUB_CLIENT_ID`), so GitHub received `client_secret=undefined` and correctly
answered `incorrect_client_credentials` — "The client_id and/or client_secret
passed are incorrect." The same message would also appear if the stored secret
belongs to a different OAuth App than the deployed Client ID (relevant here
because a new OAuth App was created).

Supporting evidence:

- `githubStart` (old) only checked `env.GITHUB_CLIENT_ID`, so a deployment
  without a secret happily sent users into a flow that could never complete.
- `health()` only reported `!!env.GITHUB_CLIENT_ID` — the blind spot that hid
  the outage.
- The old `OAuth state mismatch`: while the Worker was unconfigured,
  `/auth/github` returned an error **before** setting the `oauthctx` cookie, so
  any callback arrival had no context (`ctx = null`) and hit the generic
  mismatch branch. A `SHARE_TOKEN_SECRET` rotation or a callback on a
  different host produced the identical message — nothing was distinguishable.
- `NODE_ENV` was never set in production, so the Secure cookie flag
  (`env.NODE_ENV === 'production'`) was **never applied** — oauthctx/sid/_csrf
  cookies shipped without `Secure`, while `/api/health` printed
  `env: "production"` (a hardcoded fallback string, not the actual var).

## Fixes

| File | Change |
| --- | --- |
| `src/lib/oauthConfig.js` | **NEW** — single source of truth for OAuth config: trims every value (dashboard paste artifacts), fails fast with distinct codes (`oauth_client_id_missing`, `oauth_client_secret_missing`, `oauth_callback_invalid`, `oauth_callback_mismatch` — production rejects a cross-host callback because the host-scoped context cookie could not survive the redirect), guarantees the **same** `redirect_uri` at both OAuth steps, classifies GitHub token errors (`incorrect_client_credentials` → `oauth_client_credentials_invalid`, `bad_verification_code` → `oauth_code_invalid`, `redirect_uri_mismatch` → `oauth_callback_mismatch`) with actionable hints. Never exposes credential values. |
| `src/lib/auth.js` | `githubStart` validates config before redirecting to GitHub; `githubCallback` distinguishes `oauth_code_missing` / `oauth_state_missing` / `oauth_context_invalid` / `oauth_state_mismatch` / token-exchange failures; token exchange uses explicit POST + `application/x-www-form-urlencoded` + `Accept: application/json`, tolerates non-JSON responses; logs are sanitized (error codes + HTTP status only); errors redirect to `/#/login?error=<code>&reason=<safe reason>` so the SPA shows a useful message; invite errors now land in the hash router too (previously invisible). |
| `src/lib/sessions.js` | Cookies are **Secure by default** (only explicit `NODE_ENV=development` / `COOKIE_INSECURE=1` opts out); `clearCookie` repeats the Secure attribute (browsers refuse to delete a Secure cookie with a non-Secure Set-Cookie). |
| `wrangler.jsonc` | `NODE_ENV=production` added to `vars` (enables Secure cookies + strict callback validation on the deployed Worker); comment forbidding secrets in this file. `GITHUB_CLIENT_SECRET` still goes **only** through `wrangler secret put` / dashboard. |
| `src/lib/auth.js` `health()` | Reports `clientIdConfigured`, `clientSecretConfigured`, `callbackUrlConfigured`, `callbackUrlValid`, `callbackMatchesExpected`, `expectedCallbackUrl`, `oauthBase`, `encryptionConfigured` (+ back-compat `oauthConfigured` = id && secret, `env`, `mock`, `inviteGated`). **Booleans only — no credential values.** |
| `public/js/app.js` | Login view shows a specific human message for every OAuth error code, plus the safe `reason` (GitHub's own error strings). |
| `package.json` | `migrate` / `migrate:local` / `db:shell` used database name `gitcloud` but the D1 database is `gitcloud-beta-v2` (commands would fail) — fixed; `test` now runs all three suites; `test:oauth` added. |
| `tests/oauth-flow.test.js` | **NEW** — 60 assertions covering the 9 required scenarios (see below) against a wire-level GitHub OAuth emulator. |
| `tests/api.test.js`, `tests/github-wire.test.js` | Apply local D1 migrations before booting (fresh checkouts have an empty local D1; `unstable_dev` does not auto-apply). Wire suite now also asserts the failure redirect leaks no secret/code/context. |
| `DEPLOYMENT.md`, `README.md`, `.dev.vars.example` | Corrected DB names; exact var-vs-secret table; `GITHUB_CLIENT_ID` removed from the secrets list (conflicts with the `wrangler.jsonc` var); mobile-only deployment steps; troubleshooting section mapping each observed error to its remedy. |

Security posture preserved: state validation is intact (only better
diagnosed), cookies are now *more* strict, mock auth untouched (404 unless
`GITHUB_MOCK=1`, never set in production), no secrets in `wrangler.jsonc` or
git, D1 bindings/migrations unchanged, no new services.

## Test results (`npm test`, clean local D1)

```
tests/api.test.js         81 passed, 0 failed
tests/github-wire.test.js 37 passed, 0 failed
tests/oauth-flow.test.js  60 passed, 0 failed   (new)
```

Scenarios in `tests/oauth-flow.test.js` (all pass):

1. Missing `GITHUB_CLIENT_ID` → `/auth/github` fails fast `oauth_client_id_missing`; health `clientIdConfigured=false`.
2. Missing `GITHUB_CLIENT_SECRET` → fail fast `oauth_client_secret_missing`; health exposes the blind spot (`clientSecretConfigured=false`).
3. Incorrect callback URL → cross-host callback refused (`oauth_callback_mismatch`), malformed URL refused (`oauth_callback_invalid`); health `callbackMatchesExpected=false`.
4. Successful token exchange vs mock GitHub server → exactly one POST, form-encoded body, `Accept: application/json`, correct credentials, and the exchange `redirect_uri` is **byte-identical** to the authorize `redirect_uri`.
5. Invalid client credentials → `oauth_client_credentials_invalid` with GitHub's error captured safely; no session created.
6. Invalid / already-used authorization code → `oauth_code_invalid` (`bad_verification_code` surfaced in `reason`).
7. Missing OAuth state cookie → `oauth_state_missing`; **no** token exchange attempted.
8. Incorrect OAuth state → `oauth_state_mismatch`.
9. Successful login + session creation → `sid` cookie, `/api/me` returns the admin profile, CSRF issued, logout works.

Every failure response is additionally asserted to contain no client secret,
no authorization code, no access token and no context value.

## Exact Cloudflare variables for this deployment

Plain-text vars (already in `wrangler.jsonc`, public — deploy applies them):

| Var | Value |
| --- | --- |
| `GITHUB_CLIENT_ID` | `Ov23liJGYfWrkILvdiNx` (must be the Client ID of the OAuth App whose secret you store below) |
| `NODE_ENV` | `production` |

Secrets (dashboard → Workers & Pages → gitcloud-beta-v2 → Settings → Variables
and Secrets → Add → **type: Secret**, or `npx wrangler secret put NAME`):

| Secret | Value |
| --- | --- |
| `GITHUB_CLIENT_SECRET` | Client Secret of the **same** OAuth App as the Client ID above |
| `SHARE_TOKEN_SECRET` | long random hex (required — used for the OAuth context cookie and token-at-rest encryption) |
| `SESSION_SECRET` | long random hex |
| `ADMIN_GITHUB_LOGINS` | your GitHub login (lowercase) |

Optional: `GITHUB_CALLBACK_URL` — **leave unset** for `*.workers.dev` (derived
automatically); if set, it must equal the callback URL registered on the OAuth
App and live on this deployment's host.

## Remaining limitations

- Whether the **registered** callback URL on the GitHub OAuth App matches the
  deployed URL cannot be verified from inside the Worker; GitHub only reports
  `redirect_uri_mismatch` at exchange time (surfaced clearly now). Check the
  app settings once: it must be exactly
  `https://gitcloud-beta-v2.gamergigamc4.workers.dev/auth/github/callback`.
- The Worker cannot detect that the stored secret is *semantically* wrong
  (belongs to another app) until GitHub says so — that failure is now mapped
  to `oauth_client_credentials_invalid` with an explicit remedy.
- The deployed secrets themselves must be set by the operator (they are not in
  this repo by design). `GITHUB_CLIENT_SECRET` + a matching Client ID is what
  unblocks production.
- `AUTH_RATE` (optional edge rate limiting) remains unbound; `/auth/*` relies
  on no rate limiting unless it is added (see DEPLOYMENT.md).

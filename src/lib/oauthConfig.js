// OAuth configuration resolution + validation for the GitHub login flow.
//
// Central place that decides WHERE GitHub lives (oauth base), WHAT credentials
// this deployment carries, and WHICH redirect_uri every step of the OAuth flow
// must use. Both /auth/github and /auth/github/callback call the same
// resolvers, so the authorization request and the token exchange can never
// disagree about the redirect_uri again.
//
// Security rules enforced here:
//   - Credential VALUES are never returned, logged or embedded in errors.
//     Helpers expose booleans / hosts / URLs only (client_id and the callback
//     URL are public by design; the client secret never leaves this module).
//   - A missing or unusable configuration fails FAST with a distinct error
//     code (see oauthErr) instead of sending "undefined" to GitHub or letting
//     the user walk halfway into a flow that cannot complete.

export const OAUTH_CALLBACK_PATH = '/auth/github/callback';

// Trim every configured value: a trailing newline pasted into the dashboard
// makes GitHub reject an otherwise-correct secret.
export function cleanVar(v) {
  if (v === undefined || v === null) return '';
  return String(v).trim();
}

// Production is the DEFAULT: cookies are Secure and callback URLs are strict
// unless the deployment explicitly opts into development mode.
export function isDevelopment(env) {
  return cleanVar(env && env.NODE_ENV).toLowerCase() === 'development'
    || cleanVar(env && env.COOKIE_INSECURE) === '1';
}

// Structured, safe error. worker.js turns thrown errors into
// err(e.code, e.status, e.detail) responses — the value of any secret is
// never part of `detail`.
export function oauthErr(code, status, detail) {
  const e = new Error(code);
  e.code = code;
  e.status = status;
  e.detail = detail;
  return e;
}

// Resolve the configured APP_URL origin (injected by AI Studio / Cloud Run).
// Returns null when unset or invalid so standalone Workers keep deriving from
// the incoming request URL.
export function appUrlOrigin(env) {
  const raw = cleanVar(env && env.APP_URL).replace(/\/+$/, '');
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol === 'https:' || u.protocol === 'http:') return u.origin;
  } catch (e) { /* ignore invalid APP_URL */ }
  return null;
}

// True when running behind an HTTPS APP_URL (e.g. AI Studio preview iframe),
// where auth cookies must be SameSite=None; Secure (unpartitioned) and
// cookie-authenticated mutations must validate the exact Origin header.
export function useCrossSiteCookies(env) {
  const origin = appUrlOrigin(env);
  return !!origin && origin.startsWith('https://');
}

// The callback URL that THIS deployment implies when GITHUB_CALLBACK_URL is not
// configured. Prefers APP_URL when present so reverse proxies forwarding
// Host: localhost:3000 still produce the public HTTPS callback URI.
export function expectedCallbackUrl(request, env) {
  const origin = appUrlOrigin(env) || new URL(request.url).origin;
  return origin + OAUTH_CALLBACK_PATH;
}

function normalizeUrl(value) {
  try { return new URL(value).toString(); } catch (e) { return null; }
}

// Resolve + validate the callback URL used by BOTH OAuth steps.
// Returns { url, configured, valid, matchesOrigin, expected }.
export function resolveCallbackUrl(env, request) {
  const raw = cleanVar(env && env.GITHUB_CALLBACK_URL);
  const expectedOrigin = appUrlOrigin(env) || new URL(request.url).origin;
  const expected = expectedOrigin + OAUTH_CALLBACK_PATH;
  if (!raw) {
    return { url: expected, configured: false, valid: true, matchesOrigin: true, expected };
  }
  let u = normalizeUrl(raw);
  if (!u) {
    return { url: raw, configured: true, valid: false, matchesOrigin: false, expected };
  }
  let parsed;
  try { parsed = new URL(u); } catch (e) { parsed = null; }
  const valid = !!parsed && parsed.pathname === OAUTH_CALLBACK_PATH;
  const matchesOrigin = !!parsed && parsed.origin === expectedOrigin;
  return { url: u, configured: true, valid, matchesOrigin, expected };
}

// Full configuration for the OAuth flow. Throws oauthErr on any fatal problem:
//   oauth_client_id_missing      — GITHUB_CLIENT_ID unset
//   oauth_client_secret_missing  — GITHUB_CLIENT_SECRET unset
//   oauth_callback_invalid       — GITHUB_CALLBACK_URL unparseable / wrong path
//   oauth_callback_mismatch      — configured callback lives on another origin
//                                  (production only; in development the local
//                                  wire test harness intentionally forwards
//                                  localhost → 127.0.0.1)
export function resolveOauthConfig(env, request) {
  const clientId = cleanVar(env && env.GITHUB_CLIENT_ID);
  const clientSecret = cleanVar(env && env.GITHUB_CLIENT_SECRET);
  if (!clientId) {
    throw oauthErr('oauth_client_id_missing', 500,
      'GITHUB_CLIENT_ID is not configured on this Worker. Set it in wrangler.jsonc "vars" (it is public) or as a dashboard variable, then redeploy.');
  }
  if (!clientSecret) {
    throw oauthErr('oauth_client_secret_missing', 500,
      'GITHUB_CLIENT_SECRET is not configured on this Worker. Set it as a SECRET (never in wrangler.jsonc, never in git): npx wrangler secret put GITHUB_CLIENT_SECRET, or in the dashboard: Workers & Pages → gitcloud-beta-v2 → Settings → Variables and Secrets → Add → type Secret.');
  }
  const cb = resolveCallbackUrl(env, request);
  if (cb.configured && !cb.valid) {
    throw oauthErr('oauth_callback_invalid', 500,
      `GITHUB_CALLBACK_URL must be the absolute callback URL registered on the GitHub OAuth App and end with ${OAUTH_CALLBACK_PATH} (e.g. ${cb.expected}).`);
  }
  if (!isDevelopment(env) && cb.configured && !cb.matchesOrigin) {
    // A cross-host redirect_uri drops the oauthctx cookie (cookies are
    // host-scoped), so the callback can never validate state. Fail fast.
    const origin = appUrlOrigin(env) || new URL(request.url).origin;
    throw oauthErr('oauth_callback_mismatch', 500,
      `GITHUB_CALLBACK_URL points at a different host than this deployment (${origin}). The OAuth context cookie cannot survive a cross-host redirect. Set GITHUB_CALLBACK_URL to ${cb.expected} — or remove the variable to auto-derive it.`);
  }
  return {
    clientId,
    clientSecret,
    callbackUrl: cb.url,
    callbackConfigured: cb.configured,
    callbackValid: cb.valid,
    callbackMatchesOrigin: cb.matchesOrigin,
    expectedCallbackUrl: cb.expected,
  };
}

// Translate a failed GitHub token-exchange response into a safe, actionable
// error. Only GitHub's own `error` / `error_description` / `error_uri` fields
// are read — an access_token is never surfaced. GitHub's error strings never
// contain the client secret, the code or the token.
const TOKEN_ERROR_HINTS = {
  incorrect_client_credentials:
    'The deployed GITHUB_CLIENT_SECRET does not match the deployed GITHUB_CLIENT_ID. Re-set GITHUB_CLIENT_SECRET with the Client Secret of the SAME GitHub OAuth App (npx wrangler secret put GITHUB_CLIENT_SECRET), then retry — no redeploy needed for secrets.',
  bad_verification_code:
    'The authorization code was invalid, already used, or expired (codes live ~10 minutes and can be exchanged once). Start the login again; if it repeats, GITHUB_CALLBACK_URL must exactly match the callback URL registered on the GitHub OAuth App.',
  redirect_uri_mismatch:
    'The redirect_uri sent to GitHub does not match the Authorization callback URL registered on the GitHub OAuth App. Set GITHUB_CALLBACK_URL to that exact URL (including /auth/github/callback) and redeploy.',
  device_flow_disabled:
    'The OAuth App is not configured for this flow. Use the standard web application flow (authorize → callback).',
};

// Map a GitHub token error to a distinct app-level error code.
export function classifyTokenError(ghError) {
  switch (ghError) {
    case 'incorrect_client_credentials': return 'oauth_client_credentials_invalid';
    case 'bad_verification_code': return 'oauth_code_invalid';
    case 'redirect_uri_mismatch': return 'oauth_callback_mismatch';
    default: return 'oauth_token_exchange_failed';
  }
}

// Returns { code, ghError, ghDescription, hint, reason } — all safe for logs,
// responses and the ?reason= query parameter.
export function describeTokenError(tok, httpStatus) {
  const ghError = cleanVar(tok && tok.error);
  const ghDescription = cleanVar(tok && tok.error_description);
  const hint = TOKEN_ERROR_HINTS[ghError] ||
    (ghDescription
      ? 'Check the Worker logs for the sanitized exchange failure, then verify GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and GITHUB_CALLBACK_URL against the GitHub OAuth App settings.'
      : 'GitHub returned no access token. Check the Worker logs, then verify GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and GITHUB_CALLBACK_URL against the GitHub OAuth App settings.');
  const reason = ghError
    ? (ghDescription ? `${ghError}: ${ghDescription}` : ghError)
    : `HTTP ${httpStatus} from GitHub without an access_token`;
  return {
    code: classifyTokenError(ghError),
    ghError: ghError || null,
    ghDescription: ghDescription || null,
    hint,
    reason: reason.slice(0, 300),
  };
}

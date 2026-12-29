// Authentication: GitHub OAuth + admin/invite registration gate.
//
// Gate: a user may log in only if they are an administrator configured via
// ADMIN_GITHUB_LOGINS, OR they hold a valid (unused) invite code, OR they have
// been approved previously. Random visitors are redirected away.

import { json, err, redirect, html } from './response.js';
import {
  encryptToken, encryptLoginContext, decryptLoginContext,
  newCsrfToken, safeEqual, mockModeActive, requireSecret, secretFingerprint,
} from './security.js';
import { now, loadUser } from './db.js';
import * as sessions from './sessions.js';
import * as gh from './github.js';
import { consume, isAdminLogin, firstByCode, isValid } from './invites.js';
import { readJsonCapped } from './files.js';
import {
  cleanVar, resolveOauthConfig, resolveCallbackUrl, describeTokenError, useCrossSiteCookies,
} from './oauthConfig.js';

const csrfCookie = sessions.csrfCookie;
const clearCookie = sessions.clearCookie;

function defaultQuota(env) {
  const n = parseInt(env.DEFAULT_QUOTA_BYTES, 10);
  return Number.isFinite(n) && n > 0 ? n : 2 * 1024 * 1024 * 1024;
}

// Only same-origin relative paths may be used as the post-login redirect
// target. Rejects absolute URLs, protocol-relative "//host", backslashes and
// control characters — prevents an open redirect via /auth/github?next=...
// Round 003: the horizontal tab (\t), vertical tab (\v) and form feed (\f)
// are also rejected. WHATWG URL parsing strips \t/\n/\r BEFORE resolving, so
// "/\t//evil.com" previously slipped past the "//" check and the callback
// redirected to //evil.com (protocol-relative open redirect). \v/\f are
// blocked defensively the same way.
export function safeNextPath(next) {
  const s = String(next || '/');
  if (s.startsWith('/') && !s.startsWith('//') && !s.includes('\\') && !/[\t\v\f\r\n]/.test(s)) return s;
  return '/';
}

// OAuth endpoints. Overridable with GITHUB_OAUTH_BASE (default https://github.com)
// for GitHub Enterprise Server and for wire-level tests of the real OAuth flow
// (see tests/github-wire.test.js).
export function oauthBase(env) {
  const b = String(env && env.GITHUB_OAUTH_BASE || '').trim().replace(/\/+$/, '');
  return b || 'https://github.com';
}

function oauthCookie(value, env) {
  const parts = [`oauthctx=${encodeURIComponent(value)}`, 'Path=/', 'Max-Age=600', sessions.sameSitePolicy(env), 'HttpOnly'];
  if (sessions.secureCookieEnabled(env)) parts.push('Secure');
  return parts.join('; ');
}

function escAttr(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toSpaNext(next) {
  const s = safeNextPath(next);
  if (s === '/') return '/#/dashboard';
  if (s.startsWith('/#')) return s;
  return '/#' + s;
}

// Minimal CSP-compliant HTML returned to the OAuth popup (zero inline scripts).
// /js/oauth-callback.js posts OAUTH_AUTH_SUCCESS / OAUTH_AUTH_ERROR back to
// window.opener using exact window.location.origin and closes the popup, or
// redirects directly when opened in a standalone browser tab.
function renderOAuthCallbackHtml({ ok, next, error, reason }) {
  const status = ok ? 'ok' : 'error';
  const statusCode = ok ? 200 : 400;
  const message = ok
    ? 'Sign-in successful. Returning to GitCloud...'
    : 'Sign-in could not be completed. Returning to GitCloud...';
  const fallbackHref = ok
    ? toSpaNext(next || '/dashboard')
    : '/#/login?' + new URLSearchParams(reason ? { error: error || 'oauth_token_exchange_failed', reason: String(reason).slice(0, 300) } : { error: error || 'oauth_token_exchange_failed' }).toString();
  const body = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>GitCloud Sign-In</title>
  <style>
    body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e6edf7;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:20px;text-align:center}
    .box{max-width:420px;background:#111a2e;border:1px solid #1e293b;border-radius:14px;padding:24px}
    a{color:#5e8bff}
  </style>
  <script src="/js/oauth-callback.js" defer></script>
</head>
<body id="oauthCb" data-status="${escAttr(status)}" data-next="${escAttr(toSpaNext(next || '/dashboard'))}" data-error="${escAttr(error || '')}" data-reason="${escAttr(String(reason || '').slice(0, 300))}">
  <div class="box">
    <p>${escAttr(message)}</p>
    <p><a id="oauthBack" href="${escAttr(fallbackHref)}">Continue to GitCloud</a></p>
  </div>
</body>
</html>`;
  return html(body, statusCode);
}

// Map a mid-login failure to a friendly error the SPA shows on the login view
// (the SPA is a hash router, so the error must land in the fragment). The
// `reason` parameter carries only safe text (GitHub's own error strings) —
// never a code, secret or token.
function loginErrorRedirect(code, reason, usePopupHtml) {
  if (usePopupHtml) return renderOAuthCallbackHtml({ ok: false, error: code, reason });
  const q = new URLSearchParams({ error: code });
  if (reason) q.set('reason', String(reason).slice(0, 300));
  return redirect(`/#/login?${q}`, 302);
}

function prefersHtml(request) {
  const accept = (request && request.headers && request.headers.get('accept')) || '';
  return accept.includes('text/html');
}

// The shared gate. Pushes session cookies into `cookiesOut`.
// Returns { user } on success or { error }.
export async function finalizeLogin(env, profile, invite, request, cookiesOut) {
  const admin = isAdminLogin(env, profile.login);
  let user = await env.DB.prepare('SELECT * FROM users WHERE github_id = ?').bind(profile.id).first();
  const t = now();
  const encTok = await encryptToken(env, profile._token || null);

  if (admin) {
    if (user) {
      await env.DB.prepare(
        `UPDATE users SET username=?, display_name=?, email=?, avatar_url=?, github_token=?, github_id=?, approved=1, is_admin=1, updated_at=? WHERE id=?`
      ).bind(profile.login, profile.name || profile.login, profile.email || null, profile.avatar_url || null, encTok, profile.id, t, user.id).run();
    } else {
      const info = await env.DB.prepare(
        `INSERT INTO users(github_id, username, display_name, email, avatar_url, github_token, quota_bytes, used_bytes, is_admin, approved, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`
      ).bind(profile.id, profile.login, profile.name || profile.login, profile.email || null, profile.avatar_url || null, encTok, defaultQuota(env), 0, 1, 1, t, t).run();
      user = await loadUser(env, info.meta.last_row_id);
    }
  } else if (user && user.approved) {
    // Returning approved user; refresh profile + token.
    // Round 003: is_admin is re-derived from ADMIN_GITHUB_LOGINS on EVERY
    // login. A non-admin login now writes is_admin=0, so removing a login
    // from ADMIN_GITHUB_LOGINS actually DEMOTES the user at their next login
    // (previously the DB flag outlived the config and kept admin forever).
    await env.DB.prepare(
      `UPDATE users SET username=?, display_name=?, email=?, avatar_url=?, github_token=?, is_admin=0, updated_at=? WHERE id=?`
    ).bind(profile.login, profile.name || profile.login, profile.email || null, profile.avatar_url || null, encTok, t, user.id).run();
  } else {
    // Needs an invite.
    if (!invite) return { error: 'invite_required' };
    const inv = await firstByCode(env, invite);
    if (!isValid(inv)) return { error: 'invite_invalid' };
    const ok = await consume(env, invite);
    if (!ok) return { error: 'invite_invalid' };
    if (user) {
      // Round 003: invite-branch re-approval also resets is_admin (an
      // ex-admin re-joining via invite must not retain the stale DB flag).
      await env.DB.prepare(`UPDATE users SET username=?, display_name=?, email=?, avatar_url=?, github_token=?, github_id=?, approved=1, is_admin=0, updated_at=? WHERE id=?`)
        .bind(profile.login, profile.name || profile.login, profile.email || null, profile.avatar_url || null, encTok, profile.id, t, user.id).run();
    } else {
      const info = await env.DB.prepare(
        `INSERT INTO users(github_id, username, display_name, email, avatar_url, github_token, quota_bytes, used_bytes, is_admin, approved, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`
      ).bind(profile.id, profile.login, profile.name || profile.login, profile.email || null, profile.avatar_url || null, encTok, defaultQuota(env), 0, 0, 1, t, t).run();
      user = await loadUser(env, info.meta.last_row_id);
    }
  }
  user = await loadUser(env, user.id);
  const sess = await sessions.start(env, user.id, request);
  for (const c of sess.cookies) cookiesOut.push(c);
  // Opportunistic GC of expired sessions (cheap, indexed, occasional).
  try { await sessions.gc(env); } catch (e) { /* best-effort */ }
  await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, detail, created_at) VALUES (?,?,?,?,?,?)`)
    .bind(user.id, admin ? 'login.admin' : 'login.github', `user:${user.id}`, request.headers.get('cf-connecting-ip') || '', JSON.stringify({ login: profile.login }), t).run();
  return { user };
}

async function buildGithubAuthorizeUrl(state, popup) {
  const { env, url, request } = state;
  const cfg = resolveOauthConfig(env, request);
  requireSecret(env, 'SHARE_TOKEN_SECRET');   // encrypts the GitHub token at rest (finalizeLogin)
  requireSecret(env, 'SESSION_SECRET');       // encrypts the oauthctx login-context cookie (below)
  const next = safeNextPath(url.searchParams.get('next') || '/');
  const invite = (url.searchParams.get('invite') || '').trim().slice(0, 64);
  const st = newCsrfToken();
  const ctx = await encryptLoginContext(env, JSON.stringify({ state: st, next, invite, popup: !!popup }));
  const params = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: cfg.callbackUrl,
    scope: env.GITHUB_SCOPE || 'repo user:email',
    state: st,
    allow_signup: 'true',
  });
  state.cookies.push(oauthCookie(ctx, env));
  return {
    url: `${oauthBase(env)}/login/oauth/authorize?${params}`,
    callbackUrl: cfg.callbackUrl,
  };
}

// GET /api/auth/github/url?next=&invite=
// Returns the GitHub OAuth authorize URL as JSON and sets the encrypted
// oauthctx cookie (marked popup: true) so an embedded iframe SPA can open
// GitHub directly in a popup without navigating the iframe or opening a
// container route inside the popup.
export async function githubAuthUrl(state) {
  const out = await buildGithubAuthorizeUrl(state, true);
  return json(out);
}

// GET /auth/github?next=&invite=
// Fails fast with a distinct error code if the deployment is not fully
// configured, BEFORE sending the user to GitHub into a flow that could never
// complete. For API callers / tests, thrown oauthErr values become structured
// JSON via worker.js. For browser navigations (Accept: text/html), redirects
// back to /#/login?error=... so the user never sees a raw JSON/white screen.
export async function githubStart(state) {
  try {
    const out = await buildGithubAuthorizeUrl(state, false);
    return redirect(out.url, 302);
  } catch (e) {
    if (e && e.code && prefersHtml(state.request)) {
      return loginErrorRedirect(e.code, e.detail || '', false);
    }
    throw e;
  }
}

// GET /auth/github/callback?code=&state=
//
// Failure handling, all distinguishable (the SPA shows each on the login view):
//   oauth_code_missing            GitHub sent no ?code=
//   oauth_state_missing           the oauthctx cookie never made it back
//                                 (browser dropped it / flow started elsewhere)
//   oauth_context_invalid         cookie present but undecryptable
//                                 (SESSION_SECRET rotated / ctx >10 min old)
//   oauth_state_mismatch          cookie present, state does not match
//   oauth_client_credentials_invalid  GitHub rejected client_id/secret pair
//   oauth_code_invalid            GitHub rejected the authorization code
//   oauth_callback_mismatch       GitHub rejected the redirect_uri
//   oauth_token_exchange_failed   any other token-endpoint refusal
//   oauth_token_network_error     could not reach GitHub at all
//   oauth_profile_failed          /user call failed after a successful exchange
//
// Logs are sanitized: only error codes and HTTP statuses — never the
// authorization code, the client secret or any access token.
export async function githubCallback(state) {
  const { env, url, request } = state;
  const code = url.searchParams.get('code');
  const st = url.searchParams.get('state');
  const ctxBlob = sessions.cookieValue(request, 'oauthctx');
  const hadCtx = !!ctxBlob;
  state.cookies.push(clearCookie('oauthctx', env));
  let ctx = null;
  if (ctxBlob) {
    try {
      ctx = JSON.parse(await decryptLoginContext(env, ctxBlob) || 'null');
    } catch (e) {
      // Safe log: the structured config code ONLY (e.g. SESSION_SECRET_missing
      // — a secret removed mid-login). Never the cookie, key or secret value.
      if (e && e.code) console.error(`[gitcloud] oauth context decrypt config error: ${e.code}`);
      ctx = null;
    }
  }

  const providerError = url.searchParams.get('error');
  const providerErrorDesc = url.searchParams.get('error_description');
  const usePopupHtml = !!(ctx && ctx.popup) || useCrossSiteCookies(env);

  if (providerError) {
    const safeDesc = providerErrorDesc ? String(providerErrorDesc).slice(0, 300) : providerError;
    return loginErrorRedirect('oauth_access_denied', safeDesc, usePopupHtml);
  }
  if (!code) return loginErrorRedirect('oauth_code_missing', 'GitHub did not return an authorization code. Please start the login again.', usePopupHtml);
  if (!hadCtx) return loginErrorRedirect('oauth_state_missing', 'The login context cookie was lost. Start the login again from this site (not from a bookmarked callback URL).', usePopupHtml);
  if (!ctx || typeof ctx !== 'object') return loginErrorRedirect('oauth_context_invalid', 'The login attempt expired (context older than 10 minutes) or the server login-context secret (SESSION_SECRET) changed. Please start the login again.', usePopupHtml);
  if (!st || !safeEqual(ctx.state, st)) {
    console.error('[gitcloud] oauth state mismatch on callback (context present, state did not match)');
    return loginErrorRedirect('oauth_state_mismatch', 'State mismatch. Please try logging in again.', usePopupHtml);
  }

  // Resolve the (already validated) configuration. Same resolver as the start
  // step, so client_id / client_secret / redirect_uri are guaranteed to be the
  // ones the user authorized against.
  let cfg;
  try {
    cfg = resolveOauthConfig(env, request);
  } catch (e) {
    console.error(`[gitcloud] oauth config error at callback: ${e.code}`);
    return loginErrorRedirect(e.code || 'oauth_token_exchange_failed', e.detail || '', usePopupHtml);
  }

  let tok = null;
  let httpStatus = 0;
  try {
    const r = await fetch(`${oauthBase(env)}/login/oauth/access_token`, {
      method: 'POST',
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'gitcloud-web',
      },
      body: new URLSearchParams({
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        code,
        redirect_uri: cfg.callbackUrl,
      }).toString(),
    });
    httpStatus = r.status;
    const raw = await r.text();
    try { tok = JSON.parse(raw); } catch (e) { tok = null; }
  } catch (e) {
    console.error('[gitcloud] oauth token exchange network failure');
    return loginErrorRedirect('oauth_token_network_error', 'Could not reach GitHub to exchange the authorization code. Please try again in a moment.', usePopupHtml);
  }
  if (!tok || tok.error || !tok.access_token) {
    const d = describeTokenError(tok, httpStatus);
    // Sanitized log: GitHub's error code + HTTP status only. No code, no
    // secret, no token — GitHub's error_description never carries those.
    console.error(`[gitcloud] oauth token exchange failed: github_error=${d.ghError || 'none'} http_status=${httpStatus}`);
    return loginErrorRedirect(d.code, d.reason, usePopupHtml);
  }

  let profile;
  try {
    profile = await gh.getUser(env, tok.access_token);
  } catch (e) {
    console.error(`[gitcloud] oauth profile fetch failed: http_status=${e.status || 0}`);
    return loginErrorRedirect('oauth_profile_failed', 'GitHub accepted the login but the profile lookup failed. Please try again.', usePopupHtml);
  }
  profile._token = tok.access_token;
  const result = await finalizeLogin(env, profile, ctx.invite, request, state.cookies);
  // The SPA is a hash router — the error must land in the fragment or the
  // login view will never show it.
  if (result.error) return loginErrorRedirect(result.error, '', usePopupHtml);
  const nextPath = safeNextPath(ctx.next);
  if (usePopupHtml) return renderOAuthCallbackHtml({ ok: true, next: nextPath });
  return redirect(nextPath, 302);
}

// POST /auth/test-login  { login, invite }  — MOCK ONLY (mockModeActive).
// Exercises the same finalizeLogin gate against a synthetic GitHub identity so
// the gate + session can be tested without real GitHub credentials.
// Round 002 hardening: the route requires mockModeActive(env) — i.e.
// GITHUB_MOCK=1 AND an explicit NODE_ENV=development. In production (or with
// NODE_ENV unset) the route is 404 even when GITHUB_MOCK=1 is set, so the
// synthetic-login path can never be reached outside local development. This
// matters because a mock profile with an admin's GitHub login would otherwise
// satisfy isAdminLogin and grant admin WITHOUT any credential.
export async function testLogin(state) {
  const { env, request } = state;
  if (!mockModeActive(env)) return err('not_found', 404);
  let body = {};
  try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const login = String(body.login || '').trim();
  if (!login) return err('login_required', 400);
  // Stable synthetic github_id from the login so the same login maps to one user.
  const idBuf = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode('mock:' + login)));
  const id = (idBuf[0] << 24 | idBuf[1] << 16 | idBuf[2] << 8 | idBuf[3]) >>> 0;
  const profile = { id, login, name: login, email: null, avatar_url: null, _token: 'mock-token-' + login };
  const result = await finalizeLogin(env, profile, body.invite || '', request, state.cookies);
  if (result.error) return err(result.error, 403);
  return json({ ok: true, user: { id: result.user.id, username: result.user.username } });
}

// POST /auth/logout
export async function logout(state) {
  const { env, request } = state;
  const sid = sessions.cookieValue(request, 'sid');
  if (sid) await sessions.destroy(env, sid);
  state.cookies.push(clearCookie('sid', env));
  state.cookies.push(clearCookie('_csrf', env));
  if (state.user) {
    await env.DB.prepare(`INSERT INTO audit_log(user_id, action, ip, created_at) VALUES (?,?,?,?)`)
      .bind(state.user.id, 'logout', request.headers.get('cf-connecting-ip') || '', now()).run();
  }
  return json({ ok: true });
}

// GET /api/me
// Round 003: the user object is an explicit FIELD ALLOWLIST. `state.user` is
// the raw loadUser row, which includes github_token — the AES-256-GCM
// CIPHERTEXT of the user's GitHub token. Returning it handed encrypted
// credential material to every client (and any XSS/extension/proxy), enabled
// offline brute-force of SHARE_TOKEN_SECRET, and violated the project's own
// invariant that secrets never leave the server. Same allowlist approach as
// dashboard.account().
export async function me(state) {
  const { env, user, csrf } = state;
  const safeUser = user ? {
    id: user.id,
    github_id: user.github_id,
    username: user.username,
    display_name: user.display_name,
    email: user.email,
    avatar_url: user.avatar_url,
    quota_bytes: user.quota_bytes,
    used_bytes: user.used_bytes,
    is_admin: !!user.is_admin,
    approved: !!user.approved,
    created_at: user.created_at,
  } : null;
  return json({
    user: safeUser,
    csrf: csrf || null,
    github: {
      oauthConfigured: !!cleanVar(env.GITHUB_CLIENT_ID) && !!cleanVar(env.GITHUB_CLIENT_SECRET),
      clientIdConfigured: !!cleanVar(env.GITHUB_CLIENT_ID),
      clientSecretConfigured: !!cleanVar(env.GITHUB_CLIENT_SECRET),
      shareTokenSecretConfigured: !!cleanVar(env.SHARE_TOKEN_SECRET),
      sessionSecretConfigured: !!cleanVar(env.SESSION_SECRET),
      inviteGated: true,
      adminConfigured: (env.ADMIN_GITHUB_LOGINS || '').trim().length > 0,
      mock: mockModeActive(env),
    },
  });
}

// GET /api/health
//
// Round 003: the ANONYMOUS payload keeps every diagnostic BOOLEAN — operator
// runbooks rely on them ("the blind spot that hid this outage": a missing
// client secret was invisible in old deployments) and booleans carry no
// fingerprinting value. What the anonymous payload no longer discloses are
// the STRING values — NODE_ENV, the OAuth base URL (GitHub Enterprise vs
// cloud) and the exact expected callback URL — which enabled deployment
// fingerprinting and targeted OAuth-phishing lures. Administrators still get
// the full payload including those strings, plus truncated SHA-256
// FINGERPRINTS of the credential secrets and ADMIN_GITHUB_LOGINS (Round 008):
// dashboard secrets
// cannot be read back, so the fingerprint is the only way to confirm WHICH
// value is deployed (e.g. after a deploy accidentally replaced a secret with
// a same-named plain variable). Fingerprints are 16 hex chars of
// SHA-256(trimmed value) — no secret value or substring is ever returned.
//
// Round 008 additions (all booleans, anonymous-safe):
//   shareTokenSecretConfigured / sessionSecretConfigured — the two REQUIRED
//     encryption secrets (SHARE_TOKEN_SECRET: GitHub tokens at rest + share
//     MACs; SESSION_SECRET: OAuth login-context cookie).
//   adminConfigured — ADMIN_GITHUB_LOGINS present (empty = nobody can
//     bootstrap an admin account).
//   dbBinding / assetsBinding / authRateLimitBinding / shareRateLimitBinding
//     — binding presence (D1, static assets, optional rate-limit bindings).
//   configComplete — aggregate: every REQUIRED secret + client id present.
export async function health(state) {
  const { env, request, user } = state;
  const clientIdConfigured = !!cleanVar(env.GITHUB_CLIENT_ID);
  const clientSecretConfigured = !!cleanVar(env.GITHUB_CLIENT_SECRET);
  const shareTokenSecretConfigured = !!cleanVar(env.SHARE_TOKEN_SECRET);
  const sessionSecretConfigured = !!cleanVar(env.SESSION_SECRET);
  const mock = mockModeActive(env);
  const cb = resolveCallbackUrl(env, request); // never throws
  const base = {
    ok: true,
    // Aggregate kept for older clients: OAuth can only work when BOTH exist.
    oauthConfigured: clientIdConfigured && clientSecretConfigured,
    clientIdConfigured,
    clientSecretConfigured,
    shareTokenSecretConfigured,
    sessionSecretConfigured,
    adminConfigured: (env.ADMIN_GITHUB_LOGINS || '').trim().length > 0,
    dbBinding: !!env.DB,
    assetsBinding: !!env.ASSETS,
    authRateLimitBinding: !!env.AUTH_RATE,
    shareRateLimitBinding: !!env.SHARE_RATE,
    callbackUrlConfigured: cb.configured,
    callbackUrlValid: cb.valid,
    callbackMatchesExpected: cb.configured ? cb.url === cb.expected : true,
    // Aggregate kept for older clients: SHARE_TOKEN_SECRET only. Use the two
    // explicit booleans above for the full picture.
    encryptionConfigured: shareTokenSecretConfigured,
    configComplete: clientIdConfigured && clientSecretConfigured &&
      shareTokenSecretConfigured && sessionSecretConfigured,
    inviteGated: true,
    mock,
  };
  if (!user || !user.is_admin) return json(base);
  const fp = (v) => secretFingerprint(v);
  return json({
    ...base,
    env: env.NODE_ENV || 'production',
    expectedCallbackUrl: cb.expected,
    oauthBase: oauthBase(env),
    // Truncated SHA-256 of each secret value — lets the operator verify the
    // deployed value (compare against sha256 of the value they hold) without
    // any value being exposed. Null when unset. ADMIN_GITHUB_LOGINS is
    // included because dashboard-set secrets cannot be read back either.
    secretFingerprints: {
      GITHUB_CLIENT_SECRET: await fp(env.GITHUB_CLIENT_SECRET),
      SHARE_TOKEN_SECRET: await fp(env.SHARE_TOKEN_SECRET),
      SESSION_SECRET: await fp(env.SESSION_SECRET),
      ADMIN_GITHUB_LOGINS: await fp(env.ADMIN_GITHUB_LOGINS),
    },
  });
}

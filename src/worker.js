// GitCloud Worker entry: request pipeline + route table + static assets.

import { findRoute } from './lib/router.js';
import { json, err, text, withCookies } from './lib/response.js';
import * as sessions from './lib/sessions.js';
import * as csrf from './lib/csrf.js';
import { newCsrfToken, mockModeActive } from './lib/security.js';
import { loadUser } from './lib/db.js';

import * as auth from './lib/auth.js';
import * as repos from './lib/repos.js';
import * as files from './lib/files.js';
import * as shares from './lib/shares.js';
import * as dashboard from './lib/dashboard.js';

// route = { method, pattern, handler, auth }
const ROUTES = [
  // auth
  { method: 'GET',  pattern: '/auth/github',           handler: auth.githubStart,    auth: false },
  { method: 'GET',  pattern: '/auth/github/callback',  handler: auth.githubCallback, auth: false },
  { method: 'GET',  pattern: '/auth/github/callback/', handler: auth.githubCallback, auth: false },
  { method: 'GET',  pattern: '/api/auth/github/url',   handler: auth.githubAuthUrl,  auth: false },
  { method: 'POST', pattern: '/auth/test-login',       handler: auth.testLogin,      auth: false },
  { method: 'POST', pattern: '/auth/logout',           handler: auth.logout,         auth: true },
  { method: 'GET',  pattern: '/api/me',                handler: auth.me,             auth: false },
  { method: 'GET',  pattern: '/api/health',            handler: auth.health,         auth: false },

  // repos (github/* and :id differ in segment count, so order is safe)
  { method: 'GET',  pattern: '/api/repos',             handler: repos.list,          auth: true },
  { method: 'POST', pattern: '/api/repos',             handler: repos.create,        auth: true },
  { method: 'GET',  pattern: '/api/repos/github/list', handler: repos.githubList,    auth: true },
  { method: 'POST', pattern: '/api/repos/github/connect', handler: repos.githubConnect, auth: true },
  { method: 'GET',  pattern: '/api/repos/:id',         handler: repos.get,           auth: true },
  { method: 'PATCH',pattern: '/api/repos/:id',         handler: repos.update,        auth: true },
  { method: 'DELETE',pattern: '/api/repos/:id',        handler: repos.remove,        auth: true },

  // folders / files
  { method: 'GET',  pattern: '/api/repos/:repoId/folders', handler: files.listFolders,  auth: true },
  { method: 'POST', pattern: '/api/repos/:repoId/folders', handler: files.createFolder, auth: true },
  { method: 'GET',  pattern: '/api/repos/:repoId/files',   handler: files.listFiles,    auth: true },
  { method: 'POST', pattern: '/api/repos/:repoId/files/start', handler: files.startUpload, auth: true },
  { method: 'PATCH',pattern: '/api/folders/:id',       handler: files.renameFolder,  auth: true },
  { method: 'DELETE',pattern: '/api/folders/:id',      handler: files.deleteFolder,  auth: true },
  { method: 'GET',  pattern: '/api/files/:id',         handler: files.getFile,       auth: true },
  { method: 'PATCH',pattern: '/api/files/:id',         handler: files.renameFile,    auth: true },
  { method: 'DELETE',pattern: '/api/files/:id',        handler: files.deleteFile,    auth: true },
  { method: 'GET',  pattern: '/api/files/:id/download',handler: files.downloadFile,  auth: true },

  // uploads
  { method: 'POST', pattern: '/api/uploads/:id/chunks/:index', handler: files.putChunk,       auth: true },
  { method: 'GET',  pattern: '/api/uploads/:id',            handler: files.uploadStatus,  auth: true },
  { method: 'POST', pattern: '/api/uploads/:id/complete',   handler: files.completeUpload,auth: true },
  { method: 'DELETE',pattern: '/api/uploads/:id',           handler: files.abortUpload,   auth: true },

  // shares (owner)
  { method: 'GET',  pattern: '/api/shares',             handler: shares.list,    auth: true },
  { method: 'POST', pattern: '/api/shares',             handler: shares.create,  auth: true },
  { method: 'GET',  pattern: '/api/shares/:id',         handler: shares.get,     auth: true },
  { method: 'PATCH',pattern: '/api/shares/:id',         handler: shares.update,  auth: true },
  { method: 'DELETE',pattern: '/api/shares/:id',        handler: shares.revoke,  auth: true },

  // dashboard / account / invites
  { method: 'GET',  pattern: '/api/dashboard',          handler: dashboard.dashboard,    auth: true },
  { method: 'GET',  pattern: '/api/account',            handler: dashboard.account,      auth: true },
  { method: 'GET',  pattern: '/api/invites',            handler: dashboard.listInvites,  auth: true },
  { method: 'POST', pattern: '/api/invites',            handler: dashboard.createInvite, auth: true },
  { method: 'DELETE',pattern: '/api/invites/:code',     handler: dashboard.disableInvite,auth: true },

  // shares (recipient, public)
  { method: 'GET',  pattern: '/s/:token',               handler: shares.landing,   auth: false },
  { method: 'POST', pattern: '/s/:token/access',        handler: shares.access,    auth: false },
  { method: 'GET',  pattern: '/api/share/:token',       handler: shares.meta,      auth: false },
  { method: 'GET',  pattern: '/api/share/:token/list',  handler: shares.listFolder,auth: false },
  { method: 'GET',  pattern: '/api/share/:token/download/:fileId', handler: shares.download, auth: false },
  // Editor upload into a shared folder (single-shot + chunked). NOTE: the
  // literal `/upload/start` route must precede `/upload/:uploadId` so the
  // router prefers it (same segment count).
  { method: 'POST', pattern: '/api/share/:token/upload',                         handler: shares.upload,        auth: false },
  { method: 'POST', pattern: '/api/share/:token/upload/start',                   handler: shares.uploadStart,   auth: false },
  { method: 'GET',  pattern: '/api/share/:token/upload/:uploadId',               handler: shares.uploadStatus,  auth: false },
  { method: 'POST', pattern: '/api/share/:token/upload/:uploadId/complete',      handler: shares.uploadComplete,auth: false },
  { method: 'DELETE',pattern: '/api/share/:token/upload/:uploadId',              handler: shares.uploadAbort,   auth: false },
  { method: 'POST', pattern: '/api/share/:token/upload/:uploadId/chunks/:index', handler: shares.uploadChunk,   auth: false },
];

async function attachUser(state) {
  const sess = await sessions.load(state.env, state.request);
  if (sess) {
    state.session = sess;
    state.user = await loadUser(state.env, sess.userId);
    state.csrf = sess.csrf;
  }
}

async function rateLimitAuth(state) {
  const env = state.env;
  if (!env.AUTH_RATE) return true;
  try {
    const { success } = await env.AUTH_RATE.limit({ key: state.ip });
    return success;
  } catch (e) { return true; }
}

// Best-effort rate limiting for PUBLIC share endpoints. Password-protected
// shares are otherwise brute-forceable and every /s/ request costs PBKDF2 CPU.
// Prefers a dedicated SHARE_RATE binding; falls back to AUTH_RATE for the
// password-attempt endpoint only (so share browsing cannot lock out logins).
async function rateLimitShare(state, pathname, method) {
  const env = state.env;
  const binding = env.SHARE_RATE || null;
  const isPasswordAttempt = method === 'POST' && /\/access$/.test(pathname);
  const b = binding || (isPasswordAttempt ? env.AUTH_RATE : null);
  if (!b) return true;
  try {
    const { success } = await b.limit({ key: state.ip });
    return success;
  } catch (e) { return true; }
}

// Baseline security headers for every response we generate (API JSON, share
// HTML, redirects). Static assets get the same via public/_headers.
// Round 003: cache-control no-store — authenticated API responses (including
// /api/me and share-access pages) previously carried no cache directives, so
// a misconfigured shared/interposed cache or the browser disk cache could
// retain one user's authenticated response and serve it to another. Nothing
// generated by the Worker benefits from caching (static assets, which do get
// cached, are served from the ASSETS binding and never pass through here).
const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'cache-control': 'no-store',
  // Round 006: worker-generated HTML (share landing/password pages) now
  // carries a CSP. The landing upload widget was moved to the static asset
  // /js/share-upload.js so `script-src 'self'` is sufficient (no inline
  // script). `style-src 'unsafe-inline'` is required by the small inline
  // <style> blocks on those pages. Static assets get their own (stricter)
  // CSP from public/_headers; this header applies only to responses the
  // Worker generates itself.
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
};

function withSecurityHeaders(resp) {
  if (!resp || !resp.headers) return resp;
  const h = new Headers(resp.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) if (!h.has(k)) h.set(k, v);
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

// Operator misconfiguration warning (once per isolate): GITHUB_MOCK=1 only has
// any effect in explicit development mode. If it is set elsewhere (production
// or NODE_ENV unset) it is IGNORED — mock routing, the insecure dev fallback
// keys and the mock-only /auth/test-login route all stay disabled — but the
// operator should still be told so the stray variable can be removed.
let _mockFlagWarned = false;
function warnIfMockFlagIgnored(env) {
  if (_mockFlagWarned) return;
  if (String(env && env.GITHUB_MOCK || '') === '1' && !mockModeActive(env)) {
    _mockFlagWarned = true;
    console.error('[gitcloud] GITHUB_MOCK=1 is set but IGNORED: mock mode requires NODE_ENV="development". ' +
      'The mock GitHub backend, dev fallback keys and /auth/test-login stay disabled.');
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    warnIfMockFlagIgnored(env);
    const state = {
      request, env, ctx, url,
      params: {},
      user: null, session: null, csrf: null,
      cookies: [],
      ip: request.headers.get('cf-connecting-ip') || '0.0.0.0',
    };

    try {
      await attachUser(state);

      // Ensure a CSRF cookie for the SPA (double-submit).
      if (!state.csrf) {
        const existing = sessions.cookieValue(state.request, '_csrf');
        if (existing) state.csrf = existing;
        else { state.csrf = newCsrfToken(); state.cookies.push(sessions.csrfCookie(state.csrf, env)); }
      }

      // Best-effort rate limiting on /auth/*.
      if (url.pathname.startsWith('/auth/') && !(await rateLimitAuth(state))) {
        return withSecurityHeaders(withCookies(err('rate_limited', 429), state.cookies));
      }

      // Best-effort rate limiting on public share endpoints (brute force / CPU abuse).
      if ((url.pathname.startsWith('/s/') || url.pathname.startsWith('/api/share/')) &&
          !(await rateLimitShare(state, url.pathname, request.method))) {
        return withSecurityHeaders(withCookies(err('rate_limited', 429), state.cookies));
      }

      // CSRF guard on mutating, non-exempt requests.
      if (csrf.isMutating(request.method) && !csrf.passes(state)) {
        return withSecurityHeaders(withCookies(err('csrf_token_invalid', 403), state.cookies));
      }

      const found = findRoute(ROUTES, request.method, url.pathname);
      if (found) {
        state.params = found.params;
        if (found.route.auth && !state.user) {
          return withSecurityHeaders(withCookies(err('unauthorized', 401), state.cookies));
        }
        let resp;
        try {
          resp = await found.route.handler(state);
        } catch (e) {
          // Round 003: error sanitization. Only STRUCTURED errors (thrown with
          // an explicit .code by our own handlers) are serialized to the
          // client. Anything else — a raw D1 error ("UNIQUE constraint
          // failed: ...", schema/table names), a TypeError, an unexpected
          // fetch failure — previously leaked its raw e.message via the
          // `e.code || e.message` fallback. Those now return a generic
          // internal_error; the full detail stays in the server-side log.
          const status = e.status || (e.code ? 400 : 500);
          if (e.code) {
            if (status >= 500) console.error('[gitcloud] handler error', url.pathname, e && e.stack || e);
            resp = err(e.code, status, e.detail);
          } else {
            console.error('[gitcloud] handler error', url.pathname, e && e.stack || e);
            resp = err('internal_error', 500);
          }
        }
        return withSecurityHeaders(withCookies(resp, state.cookies));
      }

      // No API route matched.
      if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/auth/')) {
        return withSecurityHeaders(withCookies(err('not_found', 404), state.cookies));
      }
      if (url.pathname.startsWith('/s/') || url.pathname.startsWith('/share/')) {
        return withSecurityHeaders(withCookies(text('Share not found', 404), state.cookies));
      }
      // Everything else → static assets / SPA.
      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }
      return text('Not found', 404);
    } catch (e) {
      console.error('[gitcloud] pipeline error', e && e.stack || e);
      return withSecurityHeaders(withCookies(err('internal_error', 500), state.cookies));
    }
  },
};

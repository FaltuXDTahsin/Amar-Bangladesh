// CSRF: double-submit cookie. A non-httpOnly `_csrf` cookie is readable by the
// SPA; mutating requests must echo it back in the X-CSRF-Token header.

import { safeEqual } from './security.js';
import { appUrlOrigin, useCrossSiteCookies } from './oauthConfig.js';

// Round 003: the blanket '/auth/' exemption is narrowed to the anon auth
// routes. POST /auth/logout previously rode the blanket exemption (logout
// CSRF): an attacker page could fire a cross-site POST that cleared the
// victim's cookies / revoked their session. SameSite=Lax already blunts the
// DB-revocation part (the sid cookie is not sent on cross-site POSTs), but
// the Set-Cookie clearing responses still fired. logout now requires the
// CSRF header like every other authenticated mutating route (public/js/api.js
// uses the same narrowed list; the test clients mirror it).
const EXEMPT_PREFIXES = ['/auth/github', '/auth/test-login', '/s/', '/api/share/'];
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

export function isExempt(path) {
  return EXEMPT_PREFIXES.some(p => path.startsWith(p));
}

export function isMutating(method) {
  return !SAFE.has(method.toUpperCase());
}

// Returns true if the request passes CSRF. `state.csrf` is the cookie value
// already loaded by the pipeline. When SameSite=None cookies are active (HTTPS
// APP_URL iframe mode), also require the Origin header to match APP_URL exactly.
export function passes(state) {
  const req = state.request;
  if (SAFE.has(req.method.toUpperCase())) return true;
  if (isExempt(state.url.pathname)) return true;
  if (useCrossSiteCookies(state.env)) {
    const origin = req.headers.get('origin') || '';
    if (!origin || origin !== appUrlOrigin(state.env)) return false;
  }
  const headerTok = req.headers.get('x-csrf-token') || req.headers.get('x-csrf') || '';
  return !!headerTok && safeEqual(state.csrf, headerTok);
}

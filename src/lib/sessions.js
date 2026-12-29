// D1-backed sessions for the Worker. Sessions persist across isolates and
// restarts (the in-memory store is not viable on Workers).

import { newSessionId, newCsrfToken } from './security.js';
import { now } from './db.js';
import { useCrossSiteCookies } from './oauthConfig.js';

const SESSION_COOKIE = 'sid';
const CSRF_COOKIE = '_csrf';

export function parseCookies(request) {
  const header = request.headers.get('cookie') || '';
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    // Round 003: a malformed % sequence (e.g. a legacy `theme=100%` cookie
    // from another app on the same host) previously threw URIError out of
    // parseCookies — which runs for EVERY request in attachUser — turning
    // one bad cookie into a hard 500 lockout for that browser until the jar
    // was cleared. Un-decodable values now fall back to the raw string.
    try { out[k] = decodeURIComponent(v); } catch (e) { out[k] = v; }
  }
  return out;
}

export function cookieValue(request, name) {
  return parseCookies(request)[name];
}

// Cookies are Secure by DEFAULT (production is the safe assumption). Only an
// explicit development mode opts out, so a deployment that forgets NODE_ENV
// still gets Secure cookies. Local dev sets NODE_ENV=development in .dev.vars;
// browsers treat http://localhost / http://127.0.0.1 as trustworthy and accept
// Secure cookies there. When an HTTPS APP_URL is configured (AI Studio preview
// iframe), Secure + SameSite=None (unpartitioned) is always required so the
// iframe and top-level OAuth popup share the same cookie jar.
export function secureCookieEnabled(env) {
  if (useCrossSiteCookies(env)) return true;
  if (!env) return true;
  const nodeEnv = String(env.NODE_ENV || '').trim().toLowerCase();
  if (nodeEnv === 'development') return false;
  if (String(env.COOKIE_INSECURE || '').trim() === '1') return false;
  return true;
}

export function sameSitePolicy(env) {
  return useCrossSiteCookies(env) ? 'SameSite=None' : 'SameSite=Lax';
}

function cookie(name, value, env, maxAgeSec) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', `Max-Age=${maxAgeSec}`, sameSitePolicy(env)];
  if (secureCookieEnabled(env)) parts.push('Secure');
  if (name === SESSION_COOKIE) parts.push('HttpOnly');
  return parts.join('; ');
}

export function sessionCookie(value, env) { return cookie(SESSION_COOKIE, value, env, sessionTtlSec(env)); }
export function csrfCookie(value, env) { return cookie(CSRF_COOKIE, value, env, sessionTtlSec(env)); }
// A clearing cookie must repeat the Secure and SameSite attributes: browsers
// refuse to overwrite a cookie with mismatched attributes.
export function clearCookie(name, env) {
  const parts = [`${name}=`, 'Path=/', 'Max-Age=0', sameSitePolicy(env)];
  if (secureCookieEnabled(env)) parts.push('Secure');
  return parts.join('; ');
}

function sessionTtlSec(env) {
  const n = parseInt(env.SESSION_TTL_MS, 10);
  const sec = Number.isFinite(n) && n > 0 ? Math.floor(n / 1000) : 7 * 24 * 3600;
  return sec;
}

// Load the session for the current request. Returns { sid, userId, csrf } or null.
export async function load(env, request) {
  const sid = cookieValue(request, SESSION_COOKIE);
  if (!sid) return null;
  const row = await env.DB.prepare(
    `SELECT id, user_id, csrf, expires_at FROM sessions WHERE id = ? AND expires_at > ?`
  ).bind(sid, now()).first();
  if (!row) return null;
  return { sid: row.id, userId: row.user_id, csrf: row.csrf };
}

// Create a fresh session (regenerate), stamp CSRF, and return cookie strings
// to attach to the response.
export async function start(env, userId, request) {
  const sid = newSessionId();
  const csrf = newCsrfToken();
  const ttl = sessionTtlSec(env);
  await env.DB.prepare(
    `INSERT INTO sessions(id, user_id, csrf, ip, user_agent, created_at, expires_at)
     VALUES (?,?,?,?,?,?,?)`
  ).bind(sid, userId, csrf, request.headers.get('cf-connecting-ip') || '',
         (request.headers.get('user-agent') || '').slice(0, 255), now(), now() + ttl).run();
  return { sid, csrf, cookies: [sessionCookie(sid, env), csrfCookie(csrf, env)] };
}

export async function destroy(env, sid) {
  if (!sid) return;
  await env.DB.prepare('DELETE FROM sessions WHERE id = ?').bind(sid).run();
}

// Opportunistic GC for expired sessions (call occasionally).
export async function gc(env) {
  return env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now()).run();
}

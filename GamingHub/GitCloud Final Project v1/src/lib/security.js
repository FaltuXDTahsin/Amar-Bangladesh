// Web Crypto security primitives for the Worker runtime.
// - AES-256-GCM encryption for GitHub tokens at rest and share access MACs
//   (key derived from SHARE_TOKEN_SECRET via SHA-256).
// - AES-256-GCM encryption of the OAuth login-context cookie (oauthctx:
//   state + next + invite) with a SEPARATE key derived from SESSION_SECRET.
//   Two distinct secrets = two distinct blast radii: rotating
//   SHARE_TOKEN_SECRET no longer kills in-flight logins, and a
//   SESSION_SECRET rotation cannot make stored GitHub tokens undecryptable.
// - PBKDF2-SHA256 for share passwords (scrypt is not available in the Workers
//   runtime; PBKDF2 is the Web Crypto standard).
// - CSPRNG tokens for sessions, CSRF, share URLs.
// - Truncated SHA-256 fingerprints so operators can VERIFY which secret value
//   is deployed (dashboard secrets cannot be read back) without the value
//   ever leaving the server.

const enc = () => new TextEncoder();
const dec = () => new TextDecoder();

export function b64u(bytes) {
  let s = '';
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64u(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(n) {
  const u = new Uint8Array(n);
  crypto.getRandomValues(u);
  return u;
}

export function randomId(n = 16) {
  // hex string
  return [...randomBytes(n)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export function newCsrfToken() { return b64u(randomBytes(24)); }
export function newShareToken() { return b64u(randomBytes(24)); }
export function newSessionId() { return b64u(randomBytes(32)); }

export function safeEqual(a, b) {
  if (a == null || b == null) return false;
  const ab = typeof a === 'string' ? enc().encode(a) : a;
  const bb = typeof b === 'string' ? enc().encode(b) : b;
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

// --- Secret enforcement ---
// Production MUST NOT fall back to a hardcoded key: a publicly-known fallback
// would let anyone decrypt GitHub tokens and forge share-access MACs. The
// fallback is allowed ONLY in explicit development mode (local dev and the
// automated test harnesses set NODE_ENV=development), so `wrangler dev` keeps
// working without a secret while a misconfigured production deployment fails
// safely (500 config error) instead of silently encrypting with a public key.
//
// GITHUB_MOCK is deliberately NOT a route into unsafe mode: mock mode and the
// insecure fallbacks are gated on an EXPLICIT `NODE_ENV=development`
// (mockModeActive). A production deployment (or one with NODE_ENV unset —
// secure-by-default) that sets GITHUB_MOCK=1 gets NEITHER the mock GitHub
// backend NOR the fallback keys, and the mock-only /auth/test-login route is
// disabled (404). See also src/lib/github.js and src/lib/auth.js#testLogin.

// Explicit development mode: NODE_ENV must be exactly 'development'.
// Anything else (production, unset, typo) is treated as production-like —
// the same secure-by-default posture as sessions.secureCookieEnabled and
// oauthConfig.isDevelopment.
export function isDevelopmentMode(env) {
  return String(env && env.NODE_ENV || '').trim().toLowerCase() === 'development';
}

// Mock GitHub backend + mock-only routes. Active ONLY when the environment is
// explicitly development AND GITHUB_MOCK=1. In production the flag is ignored
// (and worker.js logs a loud warning so operators notice the misconfiguration).
export function mockModeActive(env) {
  return isDevelopmentMode(env) && String(env && env.GITHUB_MOCK || '') === '1';
}

export function isUnsafeMode(env) {
  if (!env) return true;
  // Deliberately narrow: ONLY explicit development. GITHUB_MOCK alone must
  // never re-enable the insecure fallback keys (Round 002 finding).
  return isDevelopmentMode(env);
}

// Returns the secret, or throws a structured config error in production when
// it is missing/blank. The thrown error carries .code/.status so worker.js
// serializes it as a safe 500 (the value of the secret is never included).
export function requireSecret(env, name) {
  const s = String(env && env[name] || '').trim();
  if (s) return s;
  if (isUnsafeMode(env)) return 'dev-insecure-' + name;
  const e = new Error(name + '_missing');
  e.code = name + '_missing';
  e.status = 500;
  e.detail = name + ' is not configured on this Worker. Set it as a SECRET (npx wrangler secret put ' + name + ' or the dashboard Variables and Secrets page), then redeploy/restart. Refusing to use an insecure fallback in production.';
  throw e;
}

// --- AES-256-GCM encryption (token-at-rest + OAuth login context) ---
const _keyCache = new Map(); // secret string -> CryptoKey

async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}

async function aesKey(secret) {
  let k = _keyCache.get(secret);
  if (k) return k;
  const raw = await sha256(enc().encode(secret));
  k = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  _keyCache.set(secret, k);
  return k;
}

// Blob format: 12-byte random IV || ciphertext || 16-byte GCM tag, base64url.

export async function encryptWithSecret(secret, plain) {
  if (!plain) return null;
  const key = await aesKey(secret);
  const iv = randomBytes(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc().encode(plain)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0); out.set(ct, iv.length);
  return b64u(out);
}

// Decrypt a blob produced by encryptWithSecret. Returns null for
// malformed/undecryptable input (e.g. after a secret rotation). The CALLER is
// responsible for resolving the secret with requireSecret() so a MISSING
// PRODUCTION SECRET is not swallowed here: requireSecret throws a structured
// 500 config error so the deployment fails safely instead of silently
// treating every blob as undecryptable.
export async function decryptWithSecret(secret, blob) {
  if (!blob) return null;
  const key = await aesKey(secret);
  try {
    const buf = unb64u(blob);
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return dec().decode(pt);
  } catch (e) {
    return null;
  }
}

// GitHub tokens at rest + anything else keyed to SHARE_TOKEN_SECRET.
export async function encryptToken(env, plain) {
  return encryptWithSecret(await requireSecret(env, 'SHARE_TOKEN_SECRET'), plain);
}

export async function decryptToken(env, blob) {
  return decryptWithSecret(await requireSecret(env, 'SHARE_TOKEN_SECRET'), blob);
}

// The OAuth login-context cookie (oauthctx: state + next + invite) is keyed
// to SESSION_SECRET, NOT to SHARE_TOKEN_SECRET. Both secrets are REQUIRED in
// production (requireSecret throws a structured 500 config error there and
// only falls back to a dev key under explicit NODE_ENV=development).
export async function encryptLoginContext(env, plain) {
  return encryptWithSecret(await requireSecret(env, 'SESSION_SECRET'), plain);
}

export async function decryptLoginContext(env, blob) {
  return decryptWithSecret(await requireSecret(env, 'SESSION_SECRET'), blob);
}

// --- Safe secret diagnostics ---
// Truncated SHA-256 of the (trimmed) secret value. Lets an operator confirm
// WHICH value is deployed — dashboard secrets cannot be read back, and
// "wrong value silently deployed" was a real outage mode — without the value
// ever appearing in a response, log or error. 64 bits of a SHA-256 preimage is
// not invertible for high-entropy secrets (openssl rand -hex 32 = 256 bits).
export async function secretFingerprint(value) {
  const s = String(value == null ? '' : value).trim();
  if (!s) return null;
  const digest = await crypto.subtle.digest('SHA-256', enc().encode(s));
  return [...new Uint8Array(digest).slice(0, 8)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// Safe filename validation (defense in depth): rejects empty names, path
// separators, control characters, reserved dot-names and absurd lengths.
// Unicode names are explicitly allowed.
export function validName(name) {
  const s = String(name == null ? '' : name);
  if (!s.trim()) return false;
  if (s.length > 255) return false;
  if (s === '.' || s === '..') return false;
  if (/[\\/]/.test(s)) return false;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(s)) return false;
  return true;
}

// --- PBKDF2-SHA256 share passwords ---
function pbkdf2Iter(env) {
  const n = parseInt(env.PBKDF2_ITERATIONS, 10);
  return Number.isFinite(n) && n > 1000 ? n : 200000;
}

export async function hashPassword(env, password) {
  if (!password) return null;
  const iter = pbkdf2Iter(env);
  const salt = randomBytes(16);
  const baseKey = await crypto.subtle.importKey('raw', enc().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, baseKey, 256));
  return `pbkdf2$${iter}$${b64u(salt)}$${b64u(bits)}`;
}

export async function verifyPassword(env, password, stored) {
  if (!stored || !password) return false;
  const parts = String(stored).split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  try {
    const iter = parseInt(parts[1], 10);
    if (!Number.isFinite(iter) || iter < 1) return false;
    const salt = unb64u(parts[2]);
    const want = unb64u(parts[3]);
    const baseKey = await crypto.subtle.importKey('raw', enc().encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, baseKey, 256));
    return safeEqual(bits, want);
  } catch (e) {
    return false;
  }
}

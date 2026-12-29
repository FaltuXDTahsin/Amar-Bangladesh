// Sharing: owner CRUD + public recipient endpoints.
// Permissions: viewer (metadata only, no download), downloader (+ download),
// editor (+ upload into the shared folder, anonymous, no login required —
// implemented below via the same chunked-Git-blob cores as the owner flow;
// files land in the owner's repo and count against the owner's quota).
// Password protection uses a signed access cookie (works for anonymous
// recipients, no login required).

import { json, err, html, redirect } from './response.js';
import { now } from './db.js';
import { hashPassword, verifyPassword, newShareToken, b64u, safeEqual, requireSecret, validName } from './security.js';
import { serializeShare, serializeFile, rowFile, rowFolder } from './serialize.js';
import { streamFile, createUploadSession, putChunkCore, completeUploadCore, readBodyCapped, readJsonCapped, maxFileBytes } from './files.js';
import * as sessions from './sessions.js';

function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

async function shareAccessMac(env, token, salt = '') {
  // requireSecret throws a structured 500 in production when SHARE_TOKEN_SECRET
  // is missing — the MAC must never be computed with a publicly-known fallback
  // key there (it would make password-protected shares forgeable).
  //
  // Round 004 audit: the MAC is bound to the share's CURRENT password hash
  // (salt). The previous MAC covered only the token, so changing a share's
  // password did NOT invalidate access cookies that had been issued under the
  // old password — a holder kept download access for the rest of the 24 h
  // cookie lifetime. PBKDF2 uses a random salt per hash, so any password
  // change produces a new MAC input and old cookies fail the password gate.
  const secret = requireSecret(env, 'SHARE_TOKEN_SECRET');
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode('share:' + token + ':' + salt)));
  return b64u(sig);
}

function accessCookieName(token) { return `sh_${token}`; }
// Secure flag follows the SAME secure-by-default logic as session cookies
// (secureCookieEnabled): secure unless the deployment explicitly opts into
// development mode. Previously this checked NODE_ENV === 'production' exactly,
// which left share cookies non-Secure when NODE_ENV was unset.
// Round 003: both share cookies are HttpOnly — the JS clients (SPA, share
// landing widget) only need them to be SENT; nothing reads them from script.
function accessCookie(token, value, env) {
  const parts = [`${accessCookieName(token)}=${encodeURIComponent(value)}`, 'Path=/', `Max-Age=${24 * 3600}`, 'SameSite=Lax', 'HttpOnly'];
  if (sessions.secureCookieEnabled(env)) parts.push('Secure');
  return parts.join('; ');
}
function seenCookieName(token) { return `seen_${token}`; }

// The seen cookie marks "this browser already consumed one counted use of the
// share". Its value MUST be unforgeable: a plain `seen_<token>=1` set by the
// client would let anyone bypass max_uses without ever receiving the cookie
// from the server (Round 002 finding). The value is an HMAC-SHA256 over the
// share token, keyed with SHARE_TOKEN_SECRET (the same secret as the
// password-access MAC). If the secret is unavailable (misconfigured
// production), requireSecret's structured error is swallowed HERE ONLY and
// the cookie is treated as absent — counting then happens on EVERY access,
// which is the fail-safe direction for max_uses (strict enforcement, and no
// new 500 blast radius for passwordless shares).
async function seenCookieMac(env, token) {
  let secret;
  try { secret = requireSecret(env, 'SHARE_TOKEN_SECRET'); }
  catch (e) { return null; }
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode('seen:' + token)));
  return b64u(sig);
}

async function seenCookieValid(env, token, value) {
  if (!value) return false;
  const mac = await seenCookieMac(env, token);
  if (!mac) return false;
  return safeEqual(String(value), mac);
}

function seenCookie(token, value, env) {
  const parts = [`${seenCookieName(token)}=${encodeURIComponent(value)}`, 'Path=/', `Max-Age=${6 * 3600}`, 'SameSite=Lax', 'HttpOnly'];
  if (sessions.secureCookieEnabled(env)) parts.push('Secure');
  return parts.join('; ');
}

// Resolve + validate a share. Throws an Error with .code/.status on failure.
//
// Round 004 FIX (independent review): max_uses is deliberately NOT checked
// here. resolveShare is shared by the landing page, the password gate and the
// content endpoints; rejecting an exhausted share at this layer made it
// impossible for a recipient who had ALREADY consumed a counted use (and holds
// the server-issued signed seen cookie) to keep using the link. Exhaustion is
// enforced in authorizeShare()/landing()/access() AFTER the signed cookie has
// been validated. Existence, revocation and expiry are unconditional and stay
// here.
async function resolveShare(env, token) {
  const s = await env.DB.prepare('SELECT * FROM shares WHERE token = ?').bind(token).first();
  if (!s) { const e = new Error('share_not_found'); e.code = 'share_not_found'; e.status = 404; throw e; }
  if (s.revoked) { const e = new Error('share_revoked'); e.code = 'share_revoked'; e.status = 410; throw e; }
  if (s.expires_at != null && s.expires_at < now()) { const e = new Error('share_expired'); e.code = 'share_expired'; e.status = 410; throw e; }
  return s;
}

function shareExhausted(s) {
  return s.max_uses != null && s.use_count >= s.max_uses;
}

// Share password brute-force limiter (Round 003) — D1-backed, per share + IP,
// independent of the optional Workers rate-limiting bindings (the shipped
// wrangler.jsonc configures none, so the binding-based limiter is inert by
// default). After PW_ATTEMPT_LIMIT password attempts within PW_WINDOW_SEC,
// POST /s/:token/access answers 429 until the window expires. A SUCCESSFUL
// password deletes the row (window reset). This table lives in migration
// 0003_round3_hardening.sql.
//
// Round 004 audit (R4-2): the Round 003 implementation read the counter and
// only wrote it AFTER PBKDF2 verification, with a read-then-upsert pattern.
// N concurrent guesses all observed attempts=0 / fresh=false, each ran
// PBKDF2, and each upsert reset the row to attempts=1 — the limiter never
// reached the lockout under parallel load, defeating the throttle entirely.
// The reservation below is ONE serialized D1 statement executed BEFORE the
// (expensive) password verification: every concurrent request receives its
// own attempt number and the (LIMIT+1)th is rejected before PBKDF2 runs.
const PW_ATTEMPT_LIMIT = 10;
const PW_WINDOW_SEC = 15 * 60;

// Atomically reserve one password attempt for share+IP. Creates the row or
// increments it, resetting the window when the previous one has expired.
// `INSERT ... ON CONFLICT ... DO UPDATE` is a single write, so concurrent
// callers cannot lose increments (SQLite serializes writes).
async function sharePwReserveAttempt(env, shareId, ip) {
  const t = now();
  const row = await env.DB.prepare(
    `INSERT INTO share_pw_attempts(share_id, ip, window_start, attempts)
     VALUES (?,?,?,1)
     ON CONFLICT(share_id, ip) DO UPDATE SET
       window_start = CASE WHEN (? - share_pw_attempts.window_start) >= ? THEN excluded.window_start ELSE share_pw_attempts.window_start END,
       attempts = CASE WHEN (? - share_pw_attempts.window_start) >= ? THEN 1 ELSE share_pw_attempts.attempts + 1 END
     RETURNING attempts, window_start`
  ).bind(shareId, ip, t, t, PW_WINDOW_SEC, t, PW_WINDOW_SEC).first();
  // Opportunistic sweep of long-expired windows (indexed, tiny table).
  try { await env.DB.prepare('DELETE FROM share_pw_attempts WHERE window_start < ?').bind(now() - 3600).run(); } catch (e) { /* best-effort */ }
  return row || { attempts: 1, window_start: t };
}

// authorizeShare: resolve + password gate + signed-seen-cookie validation +
// use_count bump.
//
// Round 002 hardening (max-uses bypass):
//  1. The client-controlled seen_<token> cookie is honored ONLY when it
//     carries the server-issued HMAC (seenCookieValid). A forged/plainly
//     guessed cookie value is treated as "not seen", so the access IS counted.
//  2. The increment is a single conditional atomic UPDATE
//     (`... WHERE id = ? AND (max_uses IS NULL OR use_count < max_uses)`).
//     D1/SQLite serializes writes, so two concurrent first-time requests can
//     never both push use_count past max_uses: the loser of the race matches
//     zero rows (meta.changes === 0) and gets a structured 410
//     share_exhausted instead of access.
//
// Round 004 FIX (independent review): the signed seen cookie is validated
// BEFORE the max_uses gate. A legitimate recipient who already consumed one
// counted use keeps access to an exhausted share (landing, meta, list,
// download and editor upload); a NEW recipient — including one presenting a
// forged or tampered seen cookie — has no valid signature, falls through to
// the conditional UPDATE and is rejected once the share is exhausted. The
// atomic conditional UPDATE is unchanged, so concurrent first-time requests
// still cannot overshoot max_uses.
async function authorizeShare(state, token) {
  const { env, request } = state;
  const s = await resolveShare(env, token);
  if (s.password_hash) {
    const mac = await shareAccessMac(env, token, s.password_hash || '');
    const got = sessions.cookieValue(request, accessCookieName(token));
    if (!got || !safeEqual(got, mac)) { const e = new Error('password_required'); e.code = 'password_required'; e.status = 401; throw e; }
  }
  // A valid server-signed seen cookie means this browser already consumed one
  // counted use: retain access even after max_uses has been reached.
  const seen = sessions.cookieValue(request, seenCookieName(token));
  const seenValid = await seenCookieValid(env, token, seen);
  if (seenValid) return s;
  // New recipient (or forged/tampered cookie): count atomically if the share
  // has a use limit. The conditional UPDATE is the authoritative gate.
  if (s.max_uses != null) {
    const r = await env.DB.prepare(
      'UPDATE shares SET use_count = use_count + 1 WHERE id = ? AND (max_uses IS NULL OR use_count < max_uses)'
    ).bind(s.id).run();
    if (!r.meta || r.meta.changes === 0) {
      const e = new Error('share_exhausted'); e.code = 'share_exhausted'; e.status = 410; throw e;
    }
  }
  // Issue the seen cookie only AFTER a successful count (never on failure).
  const mac = await seenCookieMac(env, token);
  if (mac) state.cookies.push(seenCookie(token, mac, env));
  return s;
}

async function isDescendantFolder(env, folderId, ancestorId) {
  // Bounded walk (Round 003): a folder-parent cycle (reachable only via a
  // rename TOCTOU) would previously loop here forever on a PUBLIC endpoint,
  // hanging the request until the wall-clock kill. The walk now fails CLOSED
  // after MAX_TREE_DEPTH hops — treated as in-scope-blocked rather than
  // hanging. Normal trees are nowhere near this depth.
  const MAX_TREE_DEPTH = 256;
  let cur = folderId;
  let depth = 0;
  while (cur != null) {
    if (Number(cur) === Number(ancestorId)) return true;
    if (++depth > MAX_TREE_DEPTH) return true; // fail closed
    const row = await env.DB.prepare('SELECT parent_id FROM folders WHERE id = ?').bind(cur).first();
    if (!row) return false;
    cur = row.parent_id;
  }
  return false;
}

// ---- Owner endpoints (require auth) ----
export async function create(state) {
  const { env, user, request } = state;
  let body = {}; try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const kind = body.kind === 'folder' ? 'folder' : 'file';
  const permission = ['viewer', 'downloader', 'editor'].includes(body.permission) ? body.permission : 'viewer';
  if (kind === 'file') {
    if (!body.fileId) return err('fileId_required', 400);
    const f = await env.DB.prepare('SELECT id FROM files WHERE id = ? AND user_id = ?').bind(body.fileId, user.id).first();
    if (!f) return err('file_not_found', 404);
  } else {
    if (!body.folderId) return err('folderId_required', 400);
    const fo = await env.DB.prepare('SELECT id FROM folders WHERE id = ? AND user_id = ?').bind(body.folderId, user.id).first();
    if (!fo) return err('folder_not_found', 404);
  }
  const neverExpires = !!body.neverExpires;
  const ttlMs = parseInt(body.ttlMs, 10);
  const expiresAt = neverExpires ? null : (Number.isFinite(ttlMs) && ttlMs > 0 ? now() + Math.floor(ttlMs / 1000) : null);
  const passwordHash = body.password ? await hashPassword(env, String(body.password)) : null;
  // Round 003: maxUses is validated BEFORE the INSERT — parseInt garbage
  // (NaN) or a negative value previously flowed straight into the bind
  // (NaN -> raw D1 error / 500 leak) or created a self-DoS share.
  const maxUsesRaw = body.maxUses != null ? parseInt(body.maxUses, 10) : null;
  if (body.maxUses != null && (!Number.isFinite(maxUsesRaw) || maxUsesRaw < 0)) return err('invalid_max_uses', 400);
  const maxUses = maxUsesRaw;
  const token = newShareToken();
  const t = now();
  const info = await env.DB.prepare(
    `INSERT INTO shares(token, owner_id, file_id, folder_id, kind, permission, password_hash, max_uses, use_count, expires_at, revoked, note, created_at, updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
  ).bind(token, user.id, kind === 'file' ? body.fileId : null, kind === 'folder' ? body.folderId : null,
         kind, permission, passwordHash, Number.isFinite(maxUses) ? maxUses : null, 0, expiresAt, 0, String(body.note || '').slice(0, 300) || null, t, t).run();
  const s = await env.DB.prepare('SELECT * FROM shares WHERE id = ?').bind(info.meta.last_row_id).first();
  return json({ share: serializeShare(s, { owner: true }), url: `/s/${token}` });
}

export async function list(state) {
  const { env, user } = state;
  const { results } = await env.DB.prepare('SELECT * FROM shares WHERE owner_id = ? ORDER BY created_at DESC').bind(user.id).all();
  return json({ shares: (results || []).map(s => serializeShare(s, { owner: true })), total: (results || []).length });
}

export async function get(state) {
  const { env, user, params } = state;
  const s = await env.DB.prepare('SELECT * FROM shares WHERE id = ? AND owner_id = ?').bind(params.id, user.id).first();
  if (!s) return err('not_found', 404);
  return json({ share: serializeShare(s, { owner: true }) });
}

export async function update(state) {
  const { env, user, params, request } = state;
  const s = await env.DB.prepare('SELECT * FROM shares WHERE id = ? AND owner_id = ?').bind(params.id, user.id).first();
  if (!s) return err('not_found', 404);
  let body = {}; try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const fields = []; const args = [];
  if (['viewer', 'downloader', 'editor'].includes(body.permission)) { fields.push('permission = ?'); args.push(body.permission); }
  // Round 003: parseInt garbage (NaN) / negative values are rejected with a
  // structured 400 instead of reaching the bind layer (NaN bind -> raw D1
  // error surfaced as a 500 with internal details).
  let expiresAtVal = null;
  if (body.expiresAt !== undefined) {
    if (body.expiresAt == null) expiresAtVal = null;
    else {
      expiresAtVal = parseInt(body.expiresAt, 10);
      if (!Number.isFinite(expiresAtVal) || expiresAtVal < 0) return err('invalid_expires_at', 400);
    }
    fields.push('expires_at = ?'); args.push(expiresAtVal);
  }
  if (body.note !== undefined) { fields.push('note = ?'); args.push(body.note ? String(body.note).slice(0, 300) : null); }
  if (body.maxUses !== undefined) {
    let mu = null;
    if (body.maxUses != null) {
      mu = parseInt(body.maxUses, 10);
      if (!Number.isFinite(mu) || mu < 0) return err('invalid_max_uses', 400);
    }
    fields.push('max_uses = ?'); args.push(mu);
  }
  if (body.password !== undefined) {
    if (body.password == null || body.password === '') { fields.push('password_hash = ?'); args.push(null); }
    else { fields.push('password_hash = ?'); args.push(await hashPassword(env, String(body.password))); }
  }
  fields.push('updated_at = ?'); args.push(now()); args.push(s.id);
  await env.DB.prepare(`UPDATE shares SET ${fields.join(', ')} WHERE id = ?`).bind(...args).run();
  const updated = await env.DB.prepare('SELECT * FROM shares WHERE id = ?').bind(s.id).first();
  return json({ share: serializeShare(updated, { owner: true }) });
}

export async function revoke(state) {
  const { env, user, params } = state;
  const s = await env.DB.prepare('SELECT * FROM shares WHERE id = ? AND owner_id = ?').bind(params.id, user.id).first();
  if (!s) return err('not_found', 404);
  await env.DB.prepare('UPDATE shares SET revoked = 1, updated_at = ? WHERE id = ?').bind(now(), s.id).run();
  await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, created_at) VALUES (?,?,?,?,?)`)
    .bind(user.id, 'share.revoke', `share:${s.id}`, state.ip, now()).run();
  return json({ ok: true });
}

// ---- Recipient endpoints (public) ----
export async function landing(state) {
  const { env, request } = state;
  const token = state.params.token;
  let s;
  try { s = await resolveShare(env, token); }
  catch (e) { return html(`<h1>${esc(e.code || 'share_not_found')}</h1><p>This share is no longer available.</p>`, e.status || 404); }
  // Round 004: exhaustion is enforced here WITHOUT rejecting the whole share
  // in resolveShare. A browser that already consumed a counted use holds the
  // server-signed seen cookie and keeps seeing the landing page; a NEW
  // visitor on an exhausted share gets a 410 page instead of the link.
  const seen = sessions.cookieValue(request, seenCookieName(token));
  if (shareExhausted(s) && !(await seenCookieValid(env, token, seen))) {
    return html('<h1>share_exhausted</h1><p>This share has reached its maximum number of uses.</p>', 410);
  }
  const needsPassword = !!s.password_hash;
  const hasAccess = !needsPassword || safeEqual(sessions.cookieValue(request, accessCookieName(token)) || '', await shareAccessMac(env, token, s.password_hash || ''));
  if (needsPassword && !hasAccess) {
    return html(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Shared — GitCloud</title>
      <style>body{font-family:system-ui,sans-serif;max-width:420px;margin:60px auto;padding:0 16px;color:#222}
      form{display:flex;flex-direction:column;gap:8px}input{padding:10px;font-size:16px}button{padding:10px;font-size:16px;cursor:pointer}</style></head>
      <body><h1>🔒 Password required</h1><p>This share is protected. Enter the password to continue.</p>
      <form method="post" action="/s/${esc(token)}/access"><input name="password" type="password" placeholder="Password" required autofocus>
      <button type="submit">Unlock</button></form></body></html>`);
  }
  const isViewer = s.permission === 'viewer';
  const dlHref = s.kind === 'file' ? `/api/share/${token}/download/${s.file_id}` : `/api/share/${token}/list`;
  const canUpload = s.kind === 'folder' && s.permission === 'editor';
  const uploadWidget = canUpload ? `
    <hr style="border:none;border-top:1px solid #e2e8f0;margin:24px 0">
    <h2 style="font-size:18px;margin:0 0 8px">⬆ Upload to this folder</h2>
    <p class="muted">You have editor permission. Files are uploaded in chunks into the shared folder.</p>
    <input id="uf-file" type="file" style="margin:8px 0">
    <div><button class="btn" id="uf-go">Upload</button> <span id="uf-status" class="muted"></span></div>
    <script src="/js/share-upload.js" data-token="${esc(token)}" defer></script>` : '';
  return html(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Shared — GitCloud</title>
    <style>body{font-family:system-ui,sans-serif;max-width:520px;margin:60px auto;padding:0 16px;color:#222}
    .btn{display:inline-block;padding:12px 18px;margin:8px 8px 0 0;border-radius:8px;text-decoration:none;background:#2563eb;color:#fff;border:none;font-size:15px;cursor:pointer}
    .btn.alt{background:#64748b}.muted{color:#64748b;font-size:14px}</style></head>
    <body><h1>☁ GitCloud share</h1><p class="muted">${esc(s.kind)} · permission: <b>${esc(s.permission)}</b></p>
    <p><a class="btn" href="/api/share/${esc(token)}">Open</a>${isViewer ? '' : `<a class="btn alt" href="${esc(dlHref)}">Download</a>`}</p>
    ${uploadWidget}
    <p class="muted">Shared via GitCloud.</p></body></html>`);
}

export async function access(state) {
  const { env, request } = state;
  const token = state.params.token;
  let s;
  try { s = await resolveShare(env, token); } catch (e) { return html(`<h1>${esc(e.code)}</h1>`, e.status || 404); }
  if (!s.password_hash) return redirect(`/s/${token}`, 302);
  // Round 004: exhausted shares admit ONLY an existing signed seen-cookie
  // recipient (so the password can be re-entered once the access cookie
  // expires). A NEW visitor is rejected before password verification or
  // brute-force bookkeeping — an exhausted share grants nothing new.
  const seen = sessions.cookieValue(request, seenCookieName(token));
  if (shareExhausted(s) && !(await seenCookieValid(env, token, seen))) {
    return html('<h1>share_exhausted</h1><p>This share has reached its maximum number of uses.</p>', 410);
  }
  // Round 004 audit (R4-5): the public form body is read through
  // readBodyCapped (4 KiB). request.formData() previously buffered whatever
  // the client sent before any size check — an anonymous memory-exhaustion
  // vector on a public endpoint. The cap is enforced against the ACTUAL
  // streamed bytes (missing/lying Content-Length included). Reading the
  // (bounded) body BEFORE reserving an attempt avoids abandoning request
  // bodies on the 429 fast path.
  let raw;
  try { raw = await readBodyCapped(request, 4096, 'password_too_large'); }
  catch (e) { if (e.code) return html('<h1>Password too large</h1><p>The request body was rejected.</p>', e.status); throw e; }
  let form = new Map();
  try {
    const inner = new Request('http://form.internal/', {
      method: 'POST',
      headers: { 'content-type': request.headers.get('content-type') || 'application/x-www-form-urlencoded' },
      body: raw,
    });
    form = await inner.formData();
  } catch (e) { form = new Map(); }
  // Round 004 audit (R4-2): reserve one attempt ATOMICALLY before PBKDF2.
  // The old read-then-upsert limiter lost every increment under concurrent
  // requests (each upsert reset attempts to 1), so parallel guessing was
  // never throttled. A single serialized INSERT ... ON CONFLICT gives each
  // caller its own attempt number; the (LIMIT+1)th is refused before PBKDF2.
  const att = await sharePwReserveAttempt(env, s.id, state.ip);
  if (att.attempts > PW_ATTEMPT_LIMIT) {
    return html('<h1>Too many attempts</h1><p>Try again in a few minutes.</p>', 429);
  }
  const pw = form.get('password') || '';
  const ok = await verifyPassword(env, String(pw), s.password_hash);
  if (!ok) {
    return html('<h1>Wrong password</h1><p><a href="/s/' + esc(token) + '">Try again</a></p>', 401);
  }
  // Success: reset the attempt window for this share+IP.
  try { await env.DB.prepare('DELETE FROM share_pw_attempts WHERE share_id = ? AND ip = ?').bind(s.id, state.ip).run(); } catch (e) { /* best-effort */ }
  state.cookies.push(accessCookie(token, await shareAccessMac(env, token, s.password_hash || ''), env));
  return redirect(`/s/${token}`, 302);
}

export async function meta(state) {
  const { env } = state;
  const token = state.params.token;
  let s;
  try { s = await authorizeShare(state, token); } catch (e) { return err(e.code || 'share_error', e.status || 400); }
  if (s.kind === 'file') {
    const f = await env.DB.prepare('SELECT id, name, size_bytes, mime_type, created_at FROM files WHERE id = ?').bind(s.file_id).first();
    return json({ share: serializeShare(s), file: f ? rowFile(f) : null });
  }
  const fo = await env.DB.prepare('SELECT id, name, path, parent_id FROM folders WHERE id = ?').bind(s.folder_id).first();
  return json({ share: serializeShare(s), folder: fo ? rowFolder(fo) : null });
}

export async function listFolder(state) {
  const { env } = state;
  const token = state.params.token;
  let s;
  try { s = await authorizeShare(state, token); } catch (e) { return err(e.code || 'share_error', e.status || 400); }
  if (s.kind !== 'folder') return err('not_a_folder', 400);
  const fo = await env.DB.prepare('SELECT * FROM folders WHERE id = ?').bind(s.folder_id).first();
  if (!fo) return err('folder_missing', 404);
  const subs = await env.DB.prepare('SELECT id, name, path, parent_id FROM folders WHERE parent_id = ? ORDER BY name').bind(fo.id).all();
  const files = await env.DB.prepare('SELECT id, name, size_bytes, mime_type, created_at FROM files WHERE folder_id = ? ORDER BY name').bind(fo.id).all();
  return json({ folder: rowFolder(fo), folders: (subs.results || []).map(rowFolder), files: (files.results || []).map(rowFile), permission: s.permission });
}

export async function download(state) {
  const { env } = state;
  const token = state.params.token;
  let s;
  try { s = await authorizeShare(state, token); } catch (e) { return err(e.code || 'share_error', e.status || 400); }
  if (s.permission === 'viewer') return err('download_not_allowed', 403);
  const fileId = state.params.fileId;
  // Scope check.
  if (s.kind === 'file') {
    if (Number(fileId) !== Number(s.file_id)) return err('out_of_scope', 403);
  } else {
    const f = await env.DB.prepare('SELECT folder_id FROM files WHERE id = ?').bind(fileId).first();
    if (!f) return err('not_found', 404);
    const inScope = Number(f.folder_id) === Number(s.folder_id) || await isDescendantFolder(env, f.folder_id, s.folder_id);
    if (!inScope) return err('out_of_scope', 403);
  }
  const f = await env.DB.prepare('SELECT * FROM files WHERE id = ?').bind(fileId).first();
  if (!f) return err('not_found', 404);
  return streamFile(env, f, state.request);
}

// ---- Editor upload (recipient, public) ----
// An anonymous holder of an editor folder-share link can upload into the
// shared folder (and its subfolders are not addressable directly — uploads
// always land in the shared folder itself). Files are stored through the same
// chunked Git-blob cores as owner uploads: the file row belongs to the share
// owner, storage goes to the owner's repo, and the bytes count against the
// owner's quota. Access is re-verified on every request (validity, permission,
// password cookie), and the optional MAX_SHARE_UPLOAD_BYTES env caps the
// single-shot request size (the chunked endpoints have no application cap).

function fail(e) { return err(e.code || 'share_error', e.status || 400, e.detail); }

// Resolve + authorize the share for uploading; returns { share, folder } or throws.
async function editorContext(state, token) {
  const env = state.env;
  const s = await authorizeShare(state, token);
  if (s.kind !== 'folder') { const e = new Error('not_a_folder'); e.code = 'not_a_folder'; e.status = 400; throw e; }
  if (s.permission !== 'editor') { const e = new Error('upload_not_allowed'); e.code = 'upload_not_allowed'; e.status = 403; throw e; }
  const folder = await env.DB.prepare('SELECT * FROM folders WHERE id = ?').bind(s.folder_id).first();
  if (!folder) { const e = new Error('folder_missing'); e.code = 'folder_missing'; e.status = 404; throw e; }
  return { share: s, folder };
}

// The quota holder for share uploads is the share owner.
async function ownerOf(env, share) {
  return env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(share.owner_id).first();
}

// Load an upload session that was created through this share.
async function shareSession(env, token, uploadId) {
  return env.DB.prepare('SELECT * FROM upload_sessions WHERE id = ? AND share_token = ?').bind(uploadId, token).first();
}

// Exported for tests: effective single-shot cap (operator value or 64 MiB default).
export function shareUploadCap(env) {
  const n = parseInt(env.MAX_SHARE_UPLOAD_BYTES, 10);
  // Round 002: a DEFAULT cap now applies (64 MiB) even when the operator has
  // not set MAX_SHARE_UPLOAD_BYTES. The single-shot endpoint buffers the whole
  // body in Worker memory; without a cap a single request could exhaust the
  // isolate. Large transfers must use the chunked endpoints, which enforce
  // MAX_CHUNK_SIZE per chunk and only materialize one chunk at a time.
  return Number.isFinite(n) && n > 0 ? n : 64 * 1024 * 1024;
}

// POST /api/share/:token/upload  — single-shot editor upload.
// Accepts multipart/form-data (field `file`) or a raw body with the name in
// the `x-file-name` header (or `?name=`). For large files use the chunked
// endpoints below (`/upload/start`, `/upload/:id/chunks/:index`, `/complete`).
export async function upload(state) {
  const { env, request } = state;
  const token = state.params.token;
  let ctx;
  try { ctx = await editorContext(state, token); } catch (e) { return fail(e); }
  const owner = await ownerOf(env, ctx.share);
  if (!owner) return err('owner_missing', 404);

  const cap = shareUploadCap(env);
  let bytes, name, mime;
  const ct = request.headers.get('content-type') || '';
  if (ct.includes('multipart/form-data')) {
    // The raw multipart body is buffered ONLY up to the effective cap by
    // readBodyCapped, then parsed from that bounded buffer — memory-safe
    // regardless of the client. A present Content-Length over the cap is
    // still rejected before any buffering (fast path); a MISSING header is
    // fine because the cap is enforced against the actual streamed bytes
    // (some legitimate intermediaries strip Content-Length from multipart
    // bodies, so requiring the header would break compatible clients).
    const clen = parseInt(request.headers.get('content-length') || '0', 10);
    if (clen > cap) return err('share_upload_too_large', 413, { max: cap });
    let raw;
    try { raw = await readBodyCapped(request, cap, 'share_upload_too_large'); }
    catch (e) { if (e.code) return err(e.code, e.status, { max: cap }); throw e; }
    const inner = new Request('http://multipart.internal/', {
      method: 'POST', headers: { 'content-type': ct }, body: raw,
    });
    let form;
    try { form = await inner.formData(); } catch (e) { return err('bad_body', 400); }
    const f = form.get('file');
    if (!f || typeof f === 'string') return err('file_required', 400);
    bytes = new Uint8Array(await f.arrayBuffer());
    name = String(f.name || '');
    mime = f.type || 'application/octet-stream';
  } else {
    // Raw body: fast-path Content-Length pre-check, then the AUTHORITATIVE
    // streamed cap (readBodyCapped aborts as soon as the actual bytes exceed
    // the cap — covering a missing or lying Content-Length — without ever
    // buffering the oversized body in full).
    const clen = parseInt(request.headers.get('content-length') || '0', 10);
    if (clen > cap) return err('share_upload_too_large', 413, { max: cap });
    try { bytes = await readBodyCapped(request, cap, 'share_upload_too_large'); }
    catch (e) { if (e.code) return err(e.code, e.status, { max: cap }); throw e; }
    name = request.headers.get('x-file-name') || state.url.searchParams.get('name') || '';
    mime = ct && !ct.includes('octet-stream') ? ct.split(';')[0].trim() : 'application/octet-stream';
  }
  name = name.trim();
  if (!name) return err('name_required', 400);
  if (!validName(name)) return err('invalid_name', 400);
  if (bytes.length === 0) return err('empty_file', 400);
  if (bytes.length > cap) return err('share_upload_too_large', 413, { max: cap });
  // Round 003: the operator-imposed per-file cap (MAX_FILE_BYTES) now applies
  // to share uploads too — it previously gated only the owner flow, so an
  // editor-share recipient could bypass it (bounded only by owner quota).
  const fileCap = maxFileBytes(env);
  if (fileCap != null && bytes.length > fileCap) return err('file_too_large', 413, { max: fileCap });

  const q = await env.DB.prepare('SELECT quota_bytes, used_bytes FROM users WHERE id = ?').bind(owner.id).first();
  if (q.used_bytes + bytes.length > q.quota_bytes) {
    return err('quota_exceeded', 413, { used: q.used_bytes, quota: q.quota_bytes, needed: bytes.length });
  }

  // One session, chunked internally at the SESSION's chunk_size so each Git
  // blob satisfies the per-chunk size contract that putChunkCore enforces,
  // then completed through the shared core. (Previously this loop sliced at
  // MAX_CHUNK_SIZE while the session was created with the DEFAULT chunk size,
  // so any single-shot upload larger than the default chunk failed at complete
  // with `incomplete`.)
  const sess = await createUploadSession(env, {
    userId: owner.id, repoId: ctx.folder.repo_id, folderId: ctx.folder.id,
    name, size: bytes.length, mimeType: mime, shareToken: token,
  });
  try {
    const mc = Math.max(1, sess.chunk_size || 8 * 1024 * 1024);
    for (let off = 0, idx = 0; off < bytes.length; off += mc, idx++) {
      await putChunkCore(env, owner, sess, idx, bytes.subarray(off, Math.min(bytes.length, off + mc)));
    }
    const result = await completeUploadCore(env, owner, sess, {
      ip: state.ip, auditAction: 'share.upload', auditDetail: JSON.stringify({ share: ctx.share.id, via: 'share-single-shot' }),
    });
    return json(result);
  } catch (e) {
    try { await env.DB.prepare(`DELETE FROM upload_sessions WHERE id = ? AND status = 'open'`).bind(sess.id).run(); } catch (e2) { /* best-effort */ }
    if (e.code) return fail(e);
    throw e;
  }
}

// POST /api/share/:token/upload/start  { name, size, mimeType, chunkSize, sha256 }
export async function uploadStart(state) {
  const { env, request } = state;
  const token = state.params.token;
  let ctx;
  try { ctx = await editorContext(state, token); } catch (e) { return fail(e); }
  const owner = await ownerOf(env, ctx.share);
  if (!owner) return err('owner_missing', 404);
  let body = {}; try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const name = String(body.name || '').trim();
  if (!name) return err('name_required', 400);
  if (!validName(name)) return err('invalid_name', 400);
  const size = parseInt(body.size, 10);
  if (!Number.isSafeInteger(size) || size < 0) return err('invalid_size', 400);
  // Round 003: MAX_FILE_BYTES applies to the chunked share upload too.
  const fileCap = maxFileBytes(env);
  if (fileCap != null && size > fileCap) return err('file_too_large', 413, { max: fileCap });
  const q = await env.DB.prepare('SELECT quota_bytes, used_bytes FROM users WHERE id = ?').bind(owner.id).first();
  if (q.used_bytes + size > q.quota_bytes) {
    return err('quota_exceeded', 413, { used: q.used_bytes, quota: q.quota_bytes, needed: size });
  }
  const sess = await createUploadSession(env, {
    userId: owner.id, repoId: ctx.folder.repo_id, folderId: ctx.folder.id,
    name, size, mimeType: body.mimeType, chunkSize: body.chunkSize, sha256: body.sha256, shareToken: token,
  });
  return json({ uploadId: sess.id, chunkSize: sess.chunk_size, chunksTotal: sess.chunks_total, received: [], size, sha256: body.sha256 || null });
}

// GET /api/share/:token/upload/:uploadId — resume status for a share session.
export async function uploadStatus(state) {
  const { env } = state;
  const token = state.params.token;
  try { await editorContext(state, token); } catch (e) { return fail(e); }
  const sess = await shareSession(env, token, state.params.uploadId);
  if (!sess) return err('not_found', 404);
  const rec = await env.DB.prepare('SELECT idx FROM upload_chunks WHERE upload_id = ? ORDER BY idx').bind(sess.id).all();
  return json({ uploadId: sess.id, chunksTotal: sess.chunks_total, chunkSize: sess.chunk_size, received: (rec.results || []).map(r => r.idx) });
}

// POST /api/share/:token/upload/:uploadId/chunks/:index — raw chunk bytes.
export async function uploadChunk(state) {
  const { env, request } = state;
  const token = state.params.token;
  let ctx;
  try { ctx = await editorContext(state, token); } catch (e) { return fail(e); }
  const owner = await ownerOf(env, ctx.share);
  const sess = await shareSession(env, token, state.params.uploadId);
  if (!sess || !owner) return err('not_found', 404);
  const idx = parseInt(state.params.index, 10);
  if (!Number.isFinite(idx)) return err('invalid_index', 400);
  // Round 003 FIX (closes the gap the Round 002 sweep missed HERE): the size
  // cap is enforced against the ACTUAL streamed body via readBodyCapped, not
  // just the client-controlled Content-Length. This endpoint previously did
  // `await request.arrayBuffer()` after only a Content-Length pre-check, so a
  // chunked-TE body (no header) or a lying header got FULLY BUFFERED in
  // Worker memory before putChunkCore could reject it — an unbounded anonymous
  // memory-exhaustion vector on a public endpoint. Mirrors the owner flow
  // (files.js putChunk) exactly.
  const cap = Math.max(1, parseInt(env.MAX_CHUNK_SIZE, 10) || 8 * 1024 * 1024) + 1024;
  const clen = parseInt(request.headers.get('content-length') || '0', 10);
  if (clen > cap) return err('chunk_too_large', 413);
  let buf;
  try { buf = await readBodyCapped(request, cap, 'chunk_too_large'); }
  catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  try {
    const received = await putChunkCore(env, owner, sess, idx, buf);
    return json({ ok: true, index: idx, received });
  } catch (e) {
    if (e.code) return fail(e);
    throw e;
  }
}

// DELETE /api/share/:token/upload/:uploadId — recipient-side abort (Round 003).
// Mirrors the owner abort: the editor who started a share upload can abandon
// it (e.g. after a network failure) instead of waiting for the 24h expiry.
// Scope: the session must belong to THIS share (shareSession binding) and the
// session must still be 'open'.
export async function uploadAbort(state) {
  const { env } = state;
  const token = state.params.token;
  let ctx;
  try { ctx = await editorContext(state, token); } catch (e) { return fail(e); }
  const sess = await shareSession(env, token, state.params.uploadId);
  if (!sess) return err('not_found', 404);
  if (sess.status && sess.status !== 'open') return err('session_not_open', 409);
  await env.DB.prepare('DELETE FROM upload_sessions WHERE id = ?').bind(sess.id).run();
  return json({ ok: true });
}

// POST /api/share/:token/upload/:uploadId/complete
export async function uploadComplete(state) {
  const { env } = state;
  const token = state.params.token;
  let ctx;
  try { ctx = await editorContext(state, token); } catch (e) { return fail(e); }
  const owner = await ownerOf(env, ctx.share);
  const sess = await shareSession(env, token, state.params.uploadId);
  if (!sess || !owner) return err('not_found', 404);
  try {
    const result = await completeUploadCore(env, owner, sess, {
      ip: state.ip, auditAction: 'share.upload', auditDetail: JSON.stringify({ share: ctx.share.id, via: 'share-chunked' }),
    });
    return json(result);
  } catch (e) {
    if (e.code) return fail(e);
    throw e;
  }
}

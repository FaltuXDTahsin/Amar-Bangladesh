// GitCloud Round 004 security regression tests.
//
// The independent review of Round 003 found that the max_uses fix was
// INCOMPLETE: resolveShare() still rejected every exhausted share outright:
//
//     if (s.max_uses != null && s.use_count >= s.max_uses) throw share_exhausted
//
// before authorizeShare() could validate an existing server-signed
// `seen_<token>` cookie. Consequence: a legitimate recipient who had already
// consumed one counted use (and therefore held the unforgeable seen cookie)
// was locked out the moment max_uses was reached — exactly the opposite of
// the intended "one use per browser" semantics.
//
// Round 004 fix under test:
//   * resolveShare() validates existence / revocation / expiry ONLY.
//   * authorizeShare() validates the signed seen cookie BEFORE the max_uses
//     gate: valid cookie -> retained access (even when exhausted); otherwise
//     the single conditional atomic UPDATE decides (new recipients, forged
//     and tampered cookies get 410 once exhausted).
//   * landing() and access() enforce exhaustion only for visitors WITHOUT a
//     valid signed seen cookie (existing recipients keep their page and can
//     re-enter the password after the access cookie expires).
//   * meta, list, download and every editor-upload route call authorizeShare,
//     so they inherit the same semantics.
//
// Layers: worker-level against a fresh local D1 (unstable_dev + GITHUB_MOCK=1
// in explicit NODE_ENV=development). No real credentials are used or needed.

import { execSync } from 'node:child_process';
import { unstable_dev } from 'wrangler';

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function main() {
  console.log('== Unit: Round 004 source invariants (static review anchors) ==');
  {
    // Static assertions keep a future refactor from silently reintroducing the
    // blanket rejection. They read the real production source (not a copy).
    const { readFileSync } = await import('node:fs');
    const src = readFileSync(new URL('../src/lib/shares.js', import.meta.url), 'utf8');
    const resolveBody = src.slice(src.indexOf('async function resolveShare'), src.indexOf('function shareExhausted'));
    assert(!/share_exhausted/.test(resolveBody),
      'resolveShare() contains NO max_uses / share_exhausted rejection');
    assert(/revoked/.test(resolveBody) && /expires_at/.test(resolveBody),
      'resolveShare() still validates revocation and expiry');
    const authBody = src.slice(src.indexOf('async function authorizeShare'), src.indexOf('async function isDescendantFolder'));
    const seenIdx = authBody.indexOf('seenCookieValid');
    const updateIdx = authBody.indexOf('use_count = use_count + 1');
    assert(seenIdx > -1 && updateIdx > -1 && seenIdx < updateIdx,
      'authorizeShare() validates the signed seen cookie BEFORE the conditional UPDATE');
    assert(/WHERE id = \? AND \(max_uses IS NULL OR use_count < max_uses\)/.test(authBody),
      'authorizeShare() keeps the atomic conditional use-count UPDATE');
  }

  // ========================================================================
  console.log('== Worker-level: fresh local D1, development instance (mock active) ==');
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local',
      { cwd: new URL('..', import.meta.url).pathname, stdio: 'pipe' });
  } catch (e) {
    console.log('  (migration apply output suppressed — likely already applied)');
  }

  const worker = await unstable_dev('src/worker.js', {
    experimental: { disableExperimentalWarning: true },
    vars: {
      GITHUB_MOCK: '1',
      SHARE_TOKEN_SECRET: 'test-share-secret',
      SESSION_SECRET: 'test-session-secret',
      ADMIN_GITHUB_LOGINS: 'admin-tester',
      DEFAULT_QUOTA_BYTES: '2147483648',
      MAX_CHUNK_SIZE: '8388608',
      NODE_ENV: 'development',
      GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
      MAX_SHARE_UPLOAD_BYTES: '10485760',
    },
  });

  // Owner-side jar (session + CSRF). Public recipient requests below pass
  // explicit Cookie headers and never touch this jar, so no cookie bleeds
  // between scenarios.
  const jar = new Map();
  let csrf = '';
  async function fetchRetry503(w, path, opts) {
    const first = await w.fetch(path, opts);
    if (first.status === 503) { await sleep(600); return w.fetch(path, opts); }
    return first;
  }
  async function req(path, opts = {}, useJar = true) {
    opts.headers = opts.headers || {};
    if (useJar && jar.size) opts.headers['Cookie'] = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    const res = await fetchRetry503(worker, path, opts);
    if (useJar) {
      for (const c of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
        const [pair] = c.split(';');
        const i = pair.indexOf('=');
        if (i > 0) jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
      }
      if (jar.has('_csrf')) csrf = decodeURIComponent(jar.get('_csrf'));
    }
    return res;
  }
  function H() { return { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' }; }
  function cookiesFrom(res, prefix) {
    return (res.headers.getSetCookie ? res.headers.getSetCookie() : [])
      .filter(c => c.startsWith(prefix));
  }
  function seenCookieFrom(res) {
    const c = cookiesFrom(res, 'seen_')[0];
    if (!c) return null;
    const [pair] = c.split(';');
    const i = pair.indexOf('=');
    return { name: pair.slice(0, i).trim(), value: pair.slice(i + 1).trim(), raw: c };
  }
  function accessCookieFrom(res) {
    const c = cookiesFrom(res, 'sh_')[0];
    if (!c) return null;
    const [pair] = c.split(';');
    const i = pair.indexOf('=');
    return { name: pair.slice(0, i).trim(), value: pair.slice(i + 1).trim(), pair };
  }

  try {
    // --- setup -----------------------------------------------------------
    const login = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    assert(login.status === 200, 'setup: test-login works in development + GITHUB_MOCK=1');

    const uid = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
    const repoRes = await (await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: `round4-${uid}`, provider: 'github', fullName: `admin-tester/round4-${uid}` }) })).json();
    const repoId = repoRes.repo.id;
    const start = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'base.bin', size: 16 }) })).json();
    await req(`/api/uploads/${start.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: '0123456789ABCDEF' });
    const comp = await (await req(`/api/uploads/${start.uploadId}/complete`, { method: 'POST', headers: H() })).json();
    const baseFileId = comp.file.id;
    const fo = await (await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: `round4-folder-${uid}` }) })).json();
    const folderId = fo.folder.id;
    assert(!!baseFileId && !!folderId, 'setup: 16-byte file + folder created');

    async function makeFileShare({ maxUses = null, password = null, permission = 'downloader', ttlMs = null } = {}) {
      const body = { kind: 'file', fileId: baseFileId, permission };
      if (maxUses !== null) body.maxUses = maxUses;
      if (password) body.password = password;
      if (ttlMs) body.ttlMs = ttlMs;
      const r = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify(body) })).json();
      return r.share;
    }
    async function makeFolderShare({ maxUses = null, permission = 'downloader' } = {}) {
      const body = { kind: 'folder', folderId, permission };
      if (maxUses !== null) body.maxUses = maxUses;
      const r = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify(body) })).json();
      return r.share;
    }
    async function useCount(shareId) {
      return (await (await req(`/api/shares/${shareId}`)).json()).share.useCount;
    }
    const dlPath = (token) => `/api/share/${token}/download/${baseFileId}`;
    const cookieHeader = (c) => `${c.name}=${c.value}`;

    // ====================================================================
    console.log('  -- R4-A: exhausted share, EXISTING valid signed seen cookie retains access --');
    {
      const sh = await makeFileShare({ maxUses: 1 });
      const first = await req(dlPath(sh.token), {}, false);
      const sc = seenCookieFrom(first);
      assert(first.status === 200 && sc && sc.value.length >= 20,
        'first download consumes the single use and issues a signed seen cookie');
      assert(await useCount(sh.id) === 1, 'use_count === 1 after first access');

      const second = await req(dlPath(sh.token), { headers: { Cookie: cookieHeader(sc) } }, false);
      assert(second.status === 200,
        'existing signed-cookie recipient RETAINS download access after max_uses (regression fixed)',
        `got ${second.status}`);

      const meta = await req(`/api/share/${sh.token}`, { headers: { Cookie: cookieHeader(sc) } }, false);
      assert(meta.status === 200,
        'existing signed-cookie recipient retains /api/share meta access after exhaustion', `got ${meta.status}`);

      const landing = await req(`/s/${sh.token}`, { headers: { Cookie: cookieHeader(sc) } }, false);
      const landingBody = await landing.text();
      assert(landing.status === 200 && /Download/.test(landingBody) && !/share_exhausted/.test(landingBody),
        'existing signed-cookie recipient retains the landing page after exhaustion', `got ${landing.status}`);

      assert(await useCount(sh.id) === 1, 'retained accesses do NOT increment use_count (still 1)');
    }

    // ====================================================================
    console.log('  -- R4-B: NEW visitor after exhaustion is rejected everywhere --');
    {
      const sh = await makeFileShare({ maxUses: 1 });
      const first = await req(dlPath(sh.token), {}, false);
      const sc = seenCookieFrom(first);
      assert(first.status === 200 && sc, 'share consumed by the first (only) use');

      const dl = await req(dlPath(sh.token), {}, false);
      assert(dl.status === 410 && (await dl.json()).error === 'share_exhausted',
        'new visitor download after exhaustion -> 410 share_exhausted', `got ${dl.status}`);

      const meta = await req(`/api/share/${sh.token}`, {}, false);
      assert(meta.status === 410 && (await meta.json()).error === 'share_exhausted',
        'new visitor meta after exhaustion -> 410 share_exhausted', `got ${meta.status}`);

      const landing = await req(`/s/${sh.token}`, {}, false);
      const lb = await landing.text();
      assert(landing.status === 410 && /share_exhausted/.test(lb),
        'new visitor landing after exhaustion -> 410 page (not the normal link page)', `got ${landing.status}`);

      assert(await useCount(sh.id) === 1, 'rejected new visitors never bump use_count');
    }

    // ====================================================================
    console.log('  -- R4-C: forged and tampered seen cookies after exhaustion --');
    {
      const sh = await makeFileShare({ maxUses: 1 });
      const first = await req(dlPath(sh.token), {}, false);
      const sc = seenCookieFrom(first);
      assert(first.status === 200 && sc, 'setup: share exhausted with a valid seen cookie');

      const f1 = await req(dlPath(sh.token), { headers: { Cookie: `seen_${sh.token}=1` } }, false);
      assert(f1.status === 410 && (await f1.json()).error === 'share_exhausted',
        'forged plain "1" cookie rejected after exhaustion', `got ${f1.status}`);

      const f2 = await req(dlPath(sh.token), { headers: { Cookie: `seen_${sh.token}=Zm9yZ2VkLWNvb2tpZQ` } }, false);
      assert(f2.status === 410, 'garbage seen cookie rejected after exhaustion', `got ${f2.status}`);

      const tampered = sc.value.slice(0, -2) + (sc.value.endsWith('AA') ? 'BB' : 'AA');
      const t1 = await req(dlPath(sh.token), { headers: { Cookie: `seen_${sh.token}=${tampered}` } }, false);
      assert(t1.status === 410 && (await t1.json()).error === 'share_exhausted',
        'tampered signed cookie rejected after exhaustion (signature mismatch)', `got ${t1.status}`);

      // Cross-share replay: a valid seen cookie for another token does not
      // validate for this token (MAC input is token-bound).
      const other = await makeFileShare({ maxUses: 5 });
      const otherFirst = await req(dlPath(other.token), {}, false);
      const otherSc = seenCookieFrom(otherFirst);
      const replay = await req(dlPath(sh.token), { headers: { Cookie: cookieHeader(otherSc) } }, false);
      assert(otherFirst.status === 200 && replay.status === 410,
        'a valid seen cookie from ANOTHER share cannot be replayed (token-bound MAC)', `got ${replay.status}`);

      assert(await useCount(sh.id) === 1, 'forged/tampered cookies never bump use_count');
    }

    // ====================================================================
    console.log('  -- R4-D: password-protected share after exhaustion --');
    {
      const sh = await makeFileShare({ maxUses: 1, password: 'pw-exhaust' });
      const land0 = await req(`/s/${sh.token}`, {}, false);
      const lb0 = await land0.text();
      assert(land0.status === 200 && /Password required/.test(lb0),
        'password share (not yet used) shows the password form');

      const wrong = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=wrong-pw', redirect: 'manual',
      });
      assert(wrong.status === 401, 'wrong password -> 401 before any use is consumed');

      const ok = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=pw-exhaust', redirect: 'manual',
      });
      const access = accessCookieFrom(ok);
      assert(ok.status === 302 && !!access,
        'correct password -> 302 + access cookie', `got ${ok.status}`);

      // First download with the access cookie: consumes the single use and
      // issues the signed seen cookie.
      const dl = await req(dlPath(sh.token), { headers: { Cookie: access.pair } }, false);
      const seen = seenCookieFrom(dl);
      assert(dl.status === 200 && seen, 'first download counts the use and issues the seen cookie');
      assert(await useCount(sh.id) === 1, 'use_count === 1 after the password share single use');

      // Retained: valid access + valid seen cookies keep working.
      const retained = await req(dlPath(sh.token), { headers: { Cookie: `${access.pair}; ${seen.name}=${seen.value}` } }, false);
      assert(retained.status === 200, 'password share: existing signed-cookie recipient retains download after exhaustion', `got ${retained.status}`);
      const meta = await req(`/api/share/${sh.token}`, { headers: { Cookie: `${access.pair}; ${seen.name}=${seen.value}` } }, false);
      assert(meta.status === 200, 'password share: existing signed-cookie recipient retains meta after exhaustion', `got ${meta.status}`);

      // New visitor: landing is the exhausted page, NOT the password form.
      const nvLand = await req(`/s/${sh.token}`, {}, false);
      const nvBody = await nvLand.text();
      assert(nvLand.status === 410 && /share_exhausted/.test(nvBody) && !/Password required/.test(nvBody),
        'password share: new visitor sees exhausted page, not the password form', `got ${nvLand.status}`);

      // New visitor: even the CORRECT password grants nothing after exhaustion.
      const nvAccess = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=pw-exhaust', redirect: 'manual',
      });
      assert(nvAccess.status === 410 && cookiesFrom(nvAccess, 'sh_').length === 0,
        'password share: correct password from a NEW visitor after exhaustion -> 410 and NO access cookie', `got ${nvAccess.status}`);

      // Access cookie without the seen cookie (e.g. seen cookie expired) is a
      // new visitor and is rejected.
      const noSeen = await req(dlPath(sh.token), { headers: { Cookie: access.pair } }, false);
      assert(noSeen.status === 410, 'access cookie alone (no signed seen cookie) is rejected after exhaustion', `got ${noSeen.status}`);

      // Access cookie gone but seen cookie valid: password gate still applies
      // (401) and the recipient can re-enter the password (access() admits
      // seen-cookie holders even on an exhausted share).
      const needsPw = await req(dlPath(sh.token), { headers: { Cookie: cookieHeader(seen) } }, false);
      assert(needsPw.status === 401 && (await needsPw.json()).error === 'password_required',
        'seen cookie alone still passes the password gate requirement (401, not 410)', `got ${needsPw.status}`);
      const reAuth = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: cookieHeader(seen) },
        body: 'password=pw-exhaust', redirect: 'manual',
      });
      assert(reAuth.status === 302 && cookiesFrom(reAuth, 'sh_').length === 1,
        'existing seen-cookie recipient can re-enter the password on an exhausted share', `got ${reAuth.status}`);
    }

    // ====================================================================
    console.log('  -- R4-E: expiry still wins over a valid seen cookie --');
    {
      const sh = await makeFileShare({ maxUses: 1, ttlMs: 1000 });
      const first = await req(dlPath(sh.token), {}, false);
      const sc = seenCookieFrom(first);
      assert(first.status === 200 && sc, 'setup: expiring share consumed once');
      await sleep(2300); // expires_at = now()+1s (integer seconds); cross the second boundary
      const dl = await req(dlPath(sh.token), { headers: { Cookie: cookieHeader(sc) } }, false);
      assert(dl.status === 410 && (await dl.json()).error === 'share_expired',
        'expired share rejects even a valid seen cookie (expiry precedes the use-count gate)', `got ${dl.status}`);
      const landing = await req(`/s/${sh.token}`, { headers: { Cookie: cookieHeader(sc) } }, false);
      const lb = await landing.text();
      assert(landing.status === 410 && /share_expired/.test(lb),
        'expired share landing reports share_expired even with a valid seen cookie', `got ${landing.status}`);
    }

    // ====================================================================
    console.log('  -- R4-F: revocation still wins over a valid seen cookie --');
    {
      const sh = await makeFileShare({ maxUses: 1 });
      const first = await req(dlPath(sh.token), {}, false);
      const sc = seenCookieFrom(first);
      assert(first.status === 200 && sc, 'setup: share consumed once before revocation');
      const rev = await req(`/api/shares/${sh.id}`, { method: 'DELETE', headers: H() });
      assert(rev.status === 200, 'owner revoked the share');
      const dl = await req(dlPath(sh.token), { headers: { Cookie: cookieHeader(sc) } }, false);
      assert(dl.status === 410 && (await dl.json()).error === 'share_revoked',
        'revoked share rejects even a valid seen cookie', `got ${dl.status}`);
      const landing = await req(`/s/${sh.token}`, { headers: { Cookie: cookieHeader(sc) } }, false);
      const lb = await landing.text();
      assert(landing.status === 410 && /share_revoked/.test(lb),
        'revoked share landing reports share_revoked even with a valid seen cookie', `got ${landing.status}`);
    }

    // ====================================================================
    console.log('  -- R4-G: atomicity + retained access under concurrency --');
    {
      const sh = await makeFileShare({ maxUses: 1 });
      const results = await Promise.all(
        Array.from({ length: 8 }, () => req(dlPath(sh.token), {}, false))
      );
      const wins = results.filter(r => r.status === 200);
      const losses = results.filter(r => r.status === 410);
      assert(wins.length === 1 && losses.length === 7,
        '8 parallel first-time requests at max_uses=1: exactly 1 grant, 7x 410', JSON.stringify(results.map(r => r.status)));
      assert(await useCount(sh.id) === 1, 'use_count never exceeds 1 after the race');
      const winner = wins[0];
      const sc = seenCookieFrom(winner);
      assert(sc, 'the race winner holds the signed seen cookie');

      const mixed = await Promise.all([
        ...Array.from({ length: 4 }, () => req(dlPath(sh.token), { headers: { Cookie: cookieHeader(sc) } }, false)),
        ...Array.from({ length: 4 }, () => req(dlPath(sh.token), {}, false)),
      ]);
      const mixed200 = mixed.filter(r => r.status === 200).length;
      const mixed410 = mixed.filter(r => r.status === 410).length;
      assert(mixed200 === 4 && mixed410 === 4,
        'parallel mix: 4 signed-cookie requests retained, 4 new visitors rejected', JSON.stringify(mixed.map(r => r.status)));
      assert(await useCount(sh.id) === 1, 'mixed concurrency leaves use_count at exactly 1');
    }

    // ====================================================================
    console.log('  -- R4-H: list route (folder share) honors the same semantics --');
    {
      const sh = await makeFolderShare({ maxUses: 1, permission: 'downloader' });
      const l1 = await req(`/api/share/${sh.token}/list`, {}, false);
      const sc = seenCookieFrom(l1);
      assert(l1.status === 200 && sc, 'first folder list consumes the use and issues the seen cookie');
      const l2 = await req(`/api/share/${sh.token}/list`, { headers: { Cookie: cookieHeader(sc) } }, false);
      assert(l2.status === 200, 'folder list retained for the signed-cookie recipient after exhaustion', `got ${l2.status}`);
      const l3 = await req(`/api/share/${sh.token}/list`, {}, false);
      assert(l3.status === 410 && (await l3.json()).error === 'share_exhausted',
        'folder list rejected for a new visitor after exhaustion', `got ${l3.status}`);
      assert(await useCount(sh.id) === 1, 'folder list retained access does not recount');
    }

    // ====================================================================
    console.log('  -- R4-I: editor upload routes honor the same semantics --');
    {
      const sh = await makeFolderShare({ maxUses: 1, permission: 'editor' });
      const up = (cookie) => req(`/api/share/${sh.token}/upload`, {
        method: 'POST',
        headers: Object.assign(
          { 'Content-Type': 'application/octet-stream', 'x-file-name': `r4-${Math.floor(Math.random() * 1e6)}.bin` },
          cookie ? { Cookie: cookie } : {}
        ),
        body: new Uint8Array(16).fill(65),
      }, false);
      const u1 = await up(null);
      const sc = seenCookieFrom(u1);
      assert(u1.status === 200 && sc, 'first editor upload consumes the use and issues the seen cookie');
      const u2 = await up(cookieHeader(sc));
      assert(u2.status === 200, 'editor upload retained for the signed-cookie recipient after exhaustion', `got ${u2.status}`);
      const u3 = await up(null);
      assert(u3.status === 410 && (await u3.json()).error === 'share_exhausted',
        'new visitor editor upload rejected after exhaustion', `got ${u3.status}`);
      assert(await useCount(sh.id) === 1, 'editor upload retained access does not recount');
    }

    // ====================================================================
    console.log('  -- R4-J: unlimited shares and max_uses=0 boundary --');
    {
      const sh = await makeFileShare({ maxUses: null });
      const statuses = [];
      for (let i = 0; i < 3; i++) statuses.push((await req(dlPath(sh.token), {}, false)).status);
      assert(statuses.every(s => s === 200), 'unlimited share keeps granting without a seen cookie', JSON.stringify(statuses));
      assert(await useCount(sh.id) === 0, 'unlimited share never counts uses');

      const zero = await makeFileShare({ maxUses: 0 });
      const zl = await req(`/s/${zero.token}`, {}, false);
      const zlb = await zl.text();
      assert(zl.status === 410 && /share_exhausted/.test(zlb),
        'max_uses=0 share landing is exhausted immediately', `got ${zl.status}`);
      const zd = await req(dlPath(zero.token), {}, false);
      assert(zd.status === 410 && (await zd.json()).error === 'share_exhausted',
        'max_uses=0 share grants no access', `got ${zd.status}`);
    }

    // ====================================================================
    console.log('  -- R4-K: password brute-force limiter is atomic under concurrency --');
    {
      const sh = await makeFileShare({ maxUses: null, password: 'concurrent-pw' });
      const post = (pw) => fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `password=${encodeURIComponent(pw)}`, redirect: 'manual',
      });
      // 12 parallel wrong passwords: the atomic reservation gives each caller
      // its own attempt number. Exactly 10 reach PBKDF2 (401), the other 2 are
      // refused before verification (429). The old read-then-upsert limiter
      // returned 12x 401 and reset the counter to 1, never locking.
      const results = await Promise.all(Array.from({ length: 12 }, () => post('wrong-pw')));
      const c401 = results.filter(r => r.status === 401).length;
      const c429 = results.filter(r => r.status === 429).length;
      assert(c401 === 10 && c429 === 2,
        '12 concurrent wrong passwords: exactly 10 verify (401), 2 refused pre-PBKDF2 (429)',
        JSON.stringify(results.map(r => r.status)));
      const after = await post('wrong-pw');
      assert(after.status === 429,
        'limiter stays locked after the concurrent batch (increments are not lost)', `got ${after.status}`);
      const correct = await post('concurrent-pw');
      assert(correct.status === 429,
        'the CORRECT password is also locked while the window is active (fail closed)', `got ${correct.status}`);
    }

    // ====================================================================
    console.log('  -- R4-L: owner-private share note is not exposed to recipients --');
    {
      const created = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({
        kind: 'file', fileId: baseFileId, permission: 'downloader', note: 'OWNER-PRIVATE-NOTE',
      }) })).json();
      const share = created.share;
      assert(share.note === 'OWNER-PRIVATE-NOTE', 'owner create response includes the private note');

      const ownerGet = await (await req(`/api/shares/${share.id}`)).json();
      assert(ownerGet.share.note === 'OWNER-PRIVATE-NOTE', 'owner GET /api/shares/:id includes the private note');

      const ownerList = await (await req('/api/shares')).json();
      const listed = ownerList.shares.find(s => s.id === share.id);
      assert(listed && listed.note === 'OWNER-PRIVATE-NOTE', 'owner list /api/shares includes the private note');

      const metaRes = await req(`/api/share/${share.token}`, {}, false);
      const metaText = await metaRes.text();
      assert(metaRes.status === 200 && !metaText.includes('OWNER-PRIVATE-NOTE') && !/"note"/.test(metaText),
        'recipient GET /api/share/:token does NOT expose the owner-private note', metaText.slice(0, 200));

      const upd = await (await req(`/api/shares/${share.id}`, {
        method: 'PATCH', headers: H(), body: JSON.stringify({ note: 'OWNER-PRIVATE-NOTE-2' }),
      })).json();
      assert(upd.share.note === 'OWNER-PRIVATE-NOTE-2', 'owner PATCH response includes the updated private note');
      const meta2 = await (await req(`/api/share/${share.token}`, {}, false)).text();
      assert(!meta2.includes('OWNER-PRIVATE-NOTE-2'), 'recipient meta after update still hides the note');
    }

    // ====================================================================
    console.log('  -- R4-M: password rotation invalidates previously issued access cookies --');
    {
      const sh = await makeFileShare({ maxUses: null, password: 'old-pw' });
      const first = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=old-pw', redirect: 'manual',
      });
      const access = accessCookieFrom(first);
      assert(first.status === 302 && access, 'old password grants an access cookie');
      const before = await req(dlPath(sh.token), { headers: { Cookie: access.pair } }, false);
      assert(before.status === 200, 'access cookie works before the rotation');

      const patch = await req(`/api/shares/${sh.id}`, { method: 'PATCH', headers: H(), body: JSON.stringify({ password: 'new-pw' }) });
      assert(patch.status === 200, 'owner rotated the share password');

      const after = await req(dlPath(sh.token), { headers: { Cookie: access.pair } }, false);
      assert(after.status === 401 && (await after.json()).error === 'password_required',
        'OLD access cookie is invalidated by the password rotation (MAC bound to the password hash)',
        `got ${after.status}`);
      const oldPwNow = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=old-pw', redirect: 'manual',
      });
      assert(oldPwNow.status === 401, 'old password no longer verifies after rotation', `got ${oldPwNow.status}`);
      const newPw = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=new-pw', redirect: 'manual',
      });
      const access2 = accessCookieFrom(newPw);
      assert(newPw.status === 302 && access2, 'new password grants a fresh access cookie', `got ${newPw.status}`);
      const afterNew = await req(dlPath(sh.token), { headers: { Cookie: access2.pair } }, false);
      assert(afterNew.status === 200, 'new access cookie works after the rotation');
    }

    // ====================================================================
    console.log('  -- R4-N: /s/:token/access body is size-capped --');
    {
      const sh = await makeFileShare({ maxUses: null, password: 'cap-pw' });
      // Normal form body first (proves the cap does not break real clients).
      const ok = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=cap-pw', redirect: 'manual',
      });
      assert(ok.status === 302, 'normal password form still works with the body cap', `got ${ok.status}`);

      // Oversized body LAST on this instance: the 413 aborts the request body
      // without draining it, which can make wrangler's LOCAL relay restart the
      // isolate for whatever request would follow (the round-002 artifact). It
      // is the final request of the suite.
      const big = new Uint8Array(100 * 1024).fill(65);
      const bigRes = await fetchRetry503(worker, `/s/${sh.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: big, redirect: 'manual',
      });
      assert(bigRes.status === 413, 'oversized /access body is rejected 413 before parsing', `got ${bigRes.status}`);
    }
  } catch (e) {
    fail++; failures.push(`worker-level suite crashed: ${e && e.stack || e}`); console.log(`  ✗ worker-level suite crashed: ${e && e.stack || e}`);
  } finally {
    await worker.stop();
  }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) { console.log('Failures:'); for (const f of failures) console.log('  - ' + f); process.exit(1); }
}

main().catch(e => { console.error(e); process.exit(1); });

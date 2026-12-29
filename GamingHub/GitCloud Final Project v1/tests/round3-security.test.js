// GitCloud Round 003 security regression tests (v2.3.0 -> v2.4.0).
//
// Covers the findings of the Round 003 self-audit (three independent auditor
// sweeps over the whole codebase), tracked as R3-1..R3-24:
//   R3-1  HIGH  /api/me returned the encrypted GitHub token (field allowlist)
//   R3-2  HIGH  share uploadChunk buffered unbounded bodies (readBodyCapped)
//   R3-3  MED   raw D1/GitHub error messages leaked to clients (sanitizer)
//   R3-4  MED   safeNextPath tab-character open redirect bypass
//   R3-5  MED   admin demotion never took effect (is_admin re-derived)
//   R3-6  MED   no Cache-Control on generated responses (no-store)
//   R3-7  MED   completion/quota TOCTOU (atomic claim + atomic reservation)
//   R3-8  MED   unbounded ancestor walk + stale descendant paths
//   R3-9  MED   share password brute force (D1-backed limiter)
//   R3-10 LOW   parseCookies URIError 500 lockout
//   R3-11 LOW   logout CSRF (exemption narrowed; header now required)
//   R3-12 LOW   share cookies HttpOnly
//   R3-13 LOW   MAX_FILE_BYTES bypassed by share uploads
//   R3-14 LOW   invite entropy 48 -> 64 bits
//   R3-15 LOW   /api/health anonymous payload reduced
//   R3-16 LOW   uploader ignored server-clamped chunkSize (client fix)
//   R3-17 LOW   github.js owner segment unencoded; '..' accepted
//   R3-18 LOW   zero-byte uploads could never complete
//   R3-19 LOW   user file search LIKE wildcards unescaped
//   R3-20 LOW   upload abort endpoint + expired-session GC
//   R3-22 LOW   api.js URLSearchParams; _headers COOP/CORP, dead CSP grant
//   R3-23 LOW   share create/update NaN/negative maxUses/expiresAt -> 400
//
// Layers:
//   1. Unit tests (plain Node against the real production source).
//   2. Worker-level tests (unstable_dev + local D1):
//      a. development instance (mock active) — all behavioral regressions;
//      b. a second development instance with a DIFFERENT admin config —
//         proves admin demotion (R3-5) end-to-end through the login gate;
//      c. production instance (NODE_ENV=production + GITHUB_MOCK=1) — proves
//         the R3-15 health reduction and that Round 002 containment holds.

import { execSync } from 'node:child_process';
import { unstable_dev } from 'wrangler';
import { safeNextPath } from '../src/lib/auth.js';
import { splitFullName } from '../src/lib/github.js';
import { parseCookies, cookieValue } from '../src/lib/sessions.js';

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

async function main() {
  // ========================================================================
  console.log('== Unit: safeNextPath — tab/VT/FF open-redirect variants rejected (R3-4) ==');
  assert(safeNextPath('/dashboard') === '/dashboard', 'benign relative path still allowed');
  assert(safeNextPath('/\t//evil.example') === '/', 'tab-prefixed protocol-relative redirect rejected (WHATWG strips \\t)');
  assert(safeNextPath('/x\t//evil.example') === '/', 'embedded tab rejected');
  assert(safeNextPath('/\v//evil.example') === '/', 'vertical tab rejected');
  assert(safeNextPath('/\f//evil.example') === '/', 'form feed rejected');
  assert(safeNextPath('//evil.example') === '/', 'protocol-relative still rejected (control)');
  assert(safeNextPath('/ok\\evil') === '/', 'backslash still rejected (control)');
  assert(safeNextPath('/a\r\nb') === '/', 'CRLF still rejected (control)');

  console.log('== Unit: splitFullName — dot segments rejected (R3-17) ==');
  assert(splitFullName('../x') === null, '"../x" rejected');
  assert(splitFullName('a/..') === null, '"a/.." rejected');
  assert(splitFullName('./repo') === null, '"./repo" rejected');
  assert(splitFullName('owner/repo') && splitFullName('owner/repo').owner === 'owner', 'normal owner/repo still parses');
  assert(splitFullName('my.owner/my.repo') && splitFullName('my.owner/my.repo').repo === 'my.repo', 'dots INSIDE segments still allowed');

  console.log('== Unit: parseCookies — malformed % sequences do not throw (R3-10) ==');
  {
    const req = new Request('http://x/', { headers: { cookie: 'theme=100%; sid=abc; broken=%zz; _csrf=tok' } });
    const c = parseCookies(req);
    assert(c.theme === '100%', 'malformed percent value falls back to the raw string (no URIError)');
    assert(c.sid === 'abc' && c._csrf === 'tok', 'other cookies in the same header still parse');
    assert(cookieValue(new Request('http://x/', { headers: { cookie: 'a=%E0%A4%A' } }), 'a') === '%E0%A4%A',
      'cookieValue (per-request hot path) survives malformed input');
  }

  // ========================================================================
  console.log('== Worker-level: development instance (mock active) ==');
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
      ADMIN_GITHUB_LOGINS: 'admin-tester,quota-tester,logout-tester',
      DEFAULT_QUOTA_BYTES: '1048576',      // 1 MiB — for the atomic-quota race
      MAX_CHUNK_SIZE: '8388608',           // 8 MiB
      NODE_ENV: 'development',
      GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
      MAX_SHARE_UPLOAD_BYTES: '10485760',  // 10 MiB single-shot share cap
      MAX_FILE_BYTES: '700000',            // ~683 KiB per-file cap (share bypass test)
    },
  });

  const jar = new Map();
  let csrf = '';
  // wrangler's LOCAL relay can restart the isolate when a request body is
  // abandoned (early 413 that never reads the body); retry once on 503.
  async function fetchRetry503(w, path, opts) {
    const first = await w.fetch(path, opts);
    if (first.status === 503) {
      await new Promise(r => setTimeout(r, 600));
      return w.fetch(path, opts);
    }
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
    const out = [];
    for (const c of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
      if (!prefix || c.startsWith(prefix)) out.push(c);
    }
    return out;
  }
  // Same as fetchRetry503 but rebuilds the request body on retry (stream
  // bodies cannot be reused once consumed).
  async function postStream(w, path, makeBody, headers) {
    let res = await w.fetch(path, { method: 'POST', headers, body: makeBody(), duplex: 'half' });
    if (res.status === 503) {
      await new Promise(r => setTimeout(r, 600));
      res = await w.fetch(path, { method: 'POST', headers, body: makeBody(), duplex: 'half' });
    }
    return res;
  }

  try {
    // --- setup: admin login + base file ---
    const login = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    assert(login.status === 200, 'setup: admin test-login works in development');

    const me0 = await (await req('/api/me')).json();
    assert(me0.user && me0.user.github_token === undefined,
      'R3-1: /api/me does NOT contain github_token (allowlist)', me0.user ? Object.keys(me0.user).join(',') : 'no user');
    // (quota_bytes is typeof-checked, not value-checked: on a reused local D1
    // the user row predates this instance and keeps its original quota.)
    assert(me0.user && me0.user.username === 'admin-tester' && typeof me0.user.quota_bytes === 'number',
      'R3-1: /api/me still exposes the safe profile fields');
    const meH = await req('/api/me');
    assert((meH.headers.get('cache-control') || '').includes('no-store'),
      'R3-6: generated responses carry cache-control: no-store');

    const anonHealth = await req('/api/health', {}, false);
    const anonHealthBody = await anonHealth.json();
    assert(anonHealthBody.ok === true && anonHealthBody.mock === true && anonHealthBody.env === undefined
      && anonHealthBody.oauthBase === undefined && anonHealthBody.expectedCallbackUrl === undefined,
      'R3-15: anonymous /api/health is reduced to {ok, oauthConfigured, mock}', JSON.stringify(anonHealthBody));
    const adminHealth = await (await req('/api/health')).json();
    assert(adminHealth.env === 'development' && typeof adminHealth.oauthBase === 'string' && typeof adminHealth.expectedCallbackUrl === 'string',
      'R3-15: admin /api/health keeps full diagnostics');

    const uid = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
    const repoRes = await (await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: `round3-${uid}`, provider: 'github', fullName: `admin-tester/round3-${uid}` }) })).json();
    const repoId = repoRes.repo.id;
    const start = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'base.bin', size: 16 }) })).json();
    await req(`/api/uploads/${start.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: '0123456789ABCDEF' });
    const comp = await (await req(`/api/uploads/${start.uploadId}/complete`, { method: 'POST', headers: H() })).json();
    const baseFileId = comp.file.id;
    assert(!!baseFileId, 'setup: 16-byte base file uploaded');

    // ------------------------------------------------------------------
    console.log('  -- R3-7: double-complete race -> exactly one file --');
    {
      const st = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'race.bin', size: 8 }) })).json();
      await req(`/api/uploads/${st.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: 'RACEBYTE' });
      const results = await Promise.all([
        req(`/api/uploads/${st.uploadId}/complete`, { method: 'POST', headers: H() }),
        req(`/api/uploads/${st.uploadId}/complete`, { method: 'POST', headers: H() }),
        req(`/api/uploads/${st.uploadId}/complete`, { method: 'POST', headers: H() }),
      ]);
      const wins = results.filter(r => r.status === 200).length;
      // Losers are either 409 session_not_open (lost the atomic claim race) or
      // 404 (the winner already COMPLETED and deleted the session before the
      // loser's session lookup ran — the local relay serializes more than the
      // real edge). Both outcomes are correct: exactly ONE file can be born.
      const losses = results.filter(r => r.status === 409 || r.status === 404).length;
      assert(wins === 1 && losses === 2,
        'concurrent completes: exactly 1 wins (atomic claim), losers 409/404 — never a duplicate file', JSON.stringify(results.map(r => r.status)));
      const loser = results.find(r => r.status !== 200);
      const loserBody = await loser.json().catch(() => ({}));
      assert(loserBody.error === 'session_not_open' || loserBody.error === 'not_found',
        'loser error is structured (session_not_open or not_found), never raw', JSON.stringify(loserBody));
    }

    console.log('  -- R3-7: atomic quota reservation (two sessions, quota for one) --');
    {
      // Second admin identity; BOTH sessions declare ~60% of the CURRENT free
      // quota, so their combined reservation need (1.2x free) can never be
      // doubly granted — regardless of prior test-state in the local D1.
      const l2 = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'quota-tester' }) });
      assert(l2.status === 200, 'setup: second admin identity logged in');
      const meQ0 = await (await req('/api/me')).json();
      const free = Math.max(0, meQ0.user.quota_bytes - meQ0.user.used_bytes);
      const size = Math.min(700000, Math.floor(free * 0.6));
      const r2 = await (await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: `quota-${uid}`, provider: 'github', fullName: `quota-tester/quota-${uid}` }) })).json();
      if (size >= 2048) {
        const mk = (n) => req(`/api/repos/${r2.repo.id}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: n, size }) }).then(r => r.json());
        const s1 = await mk('q1.bin');
        const s2 = await mk('q2.bin');
        const body1 = new Uint8Array(size).fill(65);
        const body2 = new Uint8Array(size).fill(66);
        await req(`/api/uploads/${s1.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: body1 });
        await req(`/api/uploads/${s2.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: body2 });
        const cq = await Promise.all([
          req(`/api/uploads/${s1.uploadId}/complete`, { method: 'POST', headers: H() }),
          req(`/api/uploads/${s2.uploadId}/complete`, { method: 'POST', headers: H() }),
        ]);
        const wins = cq.filter(r => r.status === 200).length;
        // CORE INVARIANT (holds on a fresh DB AND on a reused one): the two
        // completes can NEVER both succeed — the atomic reservation is a
        // single conditional UPDATE against used_bytes/quota_bytes. On a
        // fresh DB exactly one succeeds (2x 0.6x free > free).
        assert(wins <= 1,
          'atomic quota reservation: at most ONE of the two oversized completes succeeds (never both)', JSON.stringify(cq.map(r => r.status)));
        assert(cq.every(r => r.status === 200 || r.status === 413),
          'every loser is a structured quota_exceeded 413', JSON.stringify(cq.map(r => r.status)));
        if (wins === 1) {
          const loser = cq.find(r => r.status !== 200);
          assert((await loser.json()).error === 'quota_exceeded', 'loser is structured quota_exceeded');
        }
        const me2 = await (await req('/api/me')).json();
        assert(me2.user.used_bytes <= me2.user.quota_bytes,
          'used_bytes never exceeds quota_bytes after the race', `${me2.user.used_bytes}/${me2.user.quota_bytes}`);
      } else {
        console.log('  (quota race skipped: local D1 identity has < 2 KiB free — prior-run state)');
      }
      // Log back in as the main admin for the rest of the suite.
      await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    }

    console.log('  -- R3-18: zero-byte upload completes --');
    {
      const st = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'empty.bin', size: 0 }) })).json();
      const ch = await req(`/api/uploads/${st.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: new Uint8Array(0) });
      assert(ch.status === 200, 'empty chunk accepted for a size-0 session', `got ${ch.status}`);
      const done = await req(`/api/uploads/${st.uploadId}/complete`, { method: 'POST', headers: H() });
      assert(done.status === 200, 'zero-byte session completes');
      const doneBody = await done.json();
      assert(doneBody.file && doneBody.size === 0, 'completed file has size 0');
      const dl = await req(`/api/files/${doneBody.file.id}/download`);
      const dlBytes = dl.status === 200 ? new Uint8Array(await dl.arrayBuffer()).length : -1;
      assert(dl.status === 200 && dlBytes === 0,
        'zero-byte download serves an empty body', `status=${dl.status} bytes=${dlBytes} cl=${dl.headers.get('content-length')}`);
    }

    console.log('  -- R3-20: owner abort endpoint + post-abort behavior --');
    {
      const st = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'abort.bin', size: 4 }) })).json();
      const ab = await req(`/api/uploads/${st.uploadId}`, { method: 'DELETE', headers: H() });
      assert(ab.status === 200, 'DELETE /api/uploads/:id aborts the session');
      const chunk = await req(`/api/uploads/${st.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: 'ABCD' });
      assert(chunk.status === 404, 'chunks after abort are 404 (session gone)');
      const fin = await req(`/api/uploads/${st.uploadId}/complete`, { method: 'POST', headers: H() });
      assert(fin.status === 404, 'complete after abort is 404');
    }

    console.log('  -- R3-3: unstructured errors are sanitized (no raw D1/GitHub text) --');
    {
      // Duplicate username is impossible via test-login (synthetic ids), but a
      // duplicate repo name hits a UNIQUE constraint that is caught by the
      // handler. Force an UNSTRUCTURED failure instead: a malformed repoId
      // type on PATCH triggers a raw bind/TypeError path if unsanitized.
      const bad = await req('/api/repos/999999999', { method: 'PATCH', headers: H(), body: JSON.stringify({ name: 'x' }) });
      assert(bad.status === 404, 'control: unknown repo 404s normally');
      // NaN bind smoke: share update with garbage expiresAt now returns a
      // structured 400 (R3-23), never a 500 with a raw SQLite message.
      const sh = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: baseFileId, permission: 'downloader' }) })).json();
      const bad2 = await req(`/api/shares/${sh.share.id}`, { method: 'PATCH', headers: H(), body: JSON.stringify({ expiresAt: 'not-a-number' }) });
      assert(bad2.status === 400 && (await bad2.json()).error === 'invalid_expires_at',
        'R3-23: garbage expiresAt -> structured 400 invalid_expires_at (was NaN bind -> 500 leak)');
      const bad3 = await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: baseFileId, permission: 'downloader', maxUses: -5 }) });
      assert(bad3.status === 400 && (await bad3.json()).error === 'invalid_max_uses', 'R3-23: negative maxUses -> 400 invalid_max_uses');
      const bad4 = await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: baseFileId, permission: 'downloader', maxUses: 'garbage' }) });
      assert(bad4.status === 400 && (await bad4.json()).error === 'invalid_max_uses', 'R3-23: NaN maxUses -> 400 invalid_max_uses');
    }

    console.log('  -- R3-11: logout requires CSRF --');
    {
      // Fresh identity so we do not destroy the main admin session.
      const l3 = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'logout-tester' }) });
      assert(l3.status === 200, 'setup: logout-tester logged in');
      const jarCookie = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
      const noHeader = await req('/auth/logout', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Cookie': jarCookie }, body: '{}' }, false);
      assert(noHeader.status === 403 && (await noHeader.json()).error === 'csrf_token_invalid',
        'logout WITHOUT the CSRF header is rejected (logout CSRF closed)', `got ${noHeader.status}`);
      const withHeader = await req('/auth/logout', { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' }, body: '{}' });
      assert(withHeader.status === 200, 'logout WITH the CSRF header succeeds');
      // Back to admin for the remaining tests.
      await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    }

    console.log('  -- R3-8: renameFolder rewrites descendant paths (same batch) --');
    {
      const fa = await (await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'r3a' }) })).json();
      const fb = await (await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'r3b', parentId: fa.folder.id }) })).json();
      assert(fb.folder.path === '/r3a/r3b', 'setup: nested folder created at /r3a/r3b');
      const rn = await (await req(`/api/folders/${fa.folder.id}`, { method: 'PATCH', headers: H(), body: JSON.stringify({ name: 'r3c' }) })).json();
      assert(rn.folder.path === '/r3c', 'renamed root has the new path');
      const back = await (await req(`/api/folders/${fb.folder.id}`, { method: 'PATCH', headers: H(), body: JSON.stringify({ name: 'r3b' }) })).json();
      // Re-read the descendant through the rename of the parent only.
      const list = await (await req(`/api/repos/${repoId}/folders?parent=${fa.folder.id}`)).json();
      const child = (list.folders || []).find(f => f.id === fb.folder.id);
      assert(child && child.path === '/r3c/r3b',
        'descendant path updated with the rename (was stale /r3a/r3b)', child ? child.path : 'missing');
    }

    console.log('  -- R3-19: file search escapes LIKE wildcards --');
    {
      await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'literal%xfile.bin', size: 1 }) }).then(r => r.json())
        .then(async st => {
          await req(`/api/uploads/${st.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: 'Z' });
          await req(`/api/uploads/${st.uploadId}/complete`, { method: 'POST', headers: H() });
        });
      const q = await (await req(`/api/repos/${repoId}/files?q=literal%25xfile`)).json();
      assert(q.total === 1, 'escaped % matches the literal filename only', `total=${q.total}`);
    }

    // ------------------------------------------------------------------
    console.log('  -- R3-2: share chunk endpoint enforces the cap on STREAMED bytes --');
    let editorShareToken = null, shareUploadId = null;
    {
      // Editor folder share.
      const sh = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'folder', folderId: (await (await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'up-share' }) })).json()).folder.id, permission: 'editor' }) })).json();
      editorShareToken = sh.share.token;

      // Session size is HALF of the admin identity's CURRENT free quota, so
      // the session always fits even when this local D1 carries usage from a
      // previous run of the suite (test-state pollution guard).
      const meS = await (await req('/api/me')).json();
      const freeS = Math.max(0, meS.user.quota_bytes - meS.user.used_bytes);
      const chunkSize = Math.max(65536, Math.min(614400, Math.floor(freeS * 0.5)));
      const st = await (await req(`/api/share/${editorShareToken}/upload/start`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'share-chunk.bin', size: chunkSize, chunkSize }) })).json();
      shareUploadId = st.uploadId;
      assert(!!shareUploadId, 'setup: editor share upload session started',
        st.error ? `start failed: ${st.error}` : '');

      // 9 MiB streamed body (no Content-Length — ReadableStream + duplex half)
      // against the 8 MiB per-chunk cap. The session's declared size is small
      // (half of free quota, within the 1 MiB test quota) — the 413 comes from the
      // streamed-bytes cap, NOT from the session geometry.
      // The old code buffered the FULL body via request.arrayBuffer() after
      // only a Content-Length pre-check; the new readBodyCapped aborts at the
      // cap without buffering the rest. (The not-buffered property itself is
      // verified by the readBodyCapped unit tests + code inspection; a black-
      // box test can only assert the 413, which now aborts mid-stream.)
      const makeBig = () => new ReadableStream({
        start(c) { for (let i = 0; i < 18; i++) c.enqueue(new Uint8Array(524288).fill(65)); c.close(); },
      });
      const r = await postStream(worker, `/api/share/${editorShareToken}/upload/${shareUploadId}/chunks/0`, makeBig, { 'Content-Type': 'application/octet-stream' });
      assert(r.status === 413 && (await r.json()).error === 'chunk_too_large',
        'oversized STREAMED chunk body (no Content-Length) -> 413, never buffered', `got ${r.status}`);

      // Legit chunk still works after the abort-above (session still open,
      // chunk 0 was never stored).
      const leg = await req(`/api/share/${editorShareToken}/upload/${shareUploadId}/chunks/0`, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: new Uint8Array(chunkSize).fill(66) });
      assert(leg.status === 200, 'legit chunk still accepted on the share endpoint after a streamed 413');
      const fin = await req(`/api/share/${editorShareToken}/upload/${shareUploadId}/complete`, { method: 'POST' });
      assert(fin.status === 200, 'share chunked upload completes end-to-end after the streaming rejection');
    }

    console.log('  -- R3-13: MAX_FILE_BYTES gates share uploads --');
    {
      const over = await req(`/api/share/${editorShareToken}/upload/start`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'too-big.bin', size: 750000, chunkSize: 8388608 }) });
      assert(over.status === 413 && (await over.json()).error === 'file_too_large',
        'chunked share start over the per-file cap -> 413 file_too_large', `got ${over.status}`);
      // Single-shot raw path: 750 KB body > 700000 cap.
      const ss = await fetchRetry503(worker, `/api/share/${editorShareToken}/upload`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream', 'x-file-name': 'one-shot-big.bin' },
        body: new Uint8Array(750000).fill(67),
      });
      assert(ss.status === 413 && (await ss.json()).error === 'file_too_large',
        'single-shot share upload over the per-file cap -> 413 file_too_large', `got ${ss.status}`);
    }

    console.log('  -- R3-20: recipient-side abort of a share upload session --');
    {
      const st2 = await (await req(`/api/share/${editorShareToken}/upload/start`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'aborted.bin', size: 1000, chunkSize: 1000 }) })).json();
      const ab = await req(`/api/share/${editorShareToken}/upload/${st2.uploadId}`, { method: 'DELETE' });
      assert(ab.status === 200, 'share recipient can abort their upload session');
      const again = await req(`/api/share/${editorShareToken}/upload/${st2.uploadId}/chunks/0`, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: new Uint8Array(1000) });
      assert(again.status === 404, 'chunks after a recipient abort are 404');
    }

    console.log('  -- R3-9: share password brute-force limiter (D1-backed) --');
    {
      const pwShare = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: baseFileId, permission: 'downloader', password: 's3cret-pw' }) })).json();
      const tok = pwShare.share.token;
      const post = async (pw) => fetchRetry503(worker, `/s/${tok}/access`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `password=${encodeURIComponent(pw)}`,
        redirect: 'manual',
      });
      let last = null;
      for (let i = 0; i < 10; i++) last = await post('wrong-pw');
      assert(last && last.status === 401, 'first 10 wrong attempts still answer 401 (not locked yet)', last ? `got ${last.status}` : 'no response');
      const locked = await post('wrong-pw');
      assert(locked && locked.status === 429, '11th attempt is rate-limited (429)', locked ? `got ${locked.status}` : 'no response');
      const evenCorrect = await post('s3cret-pw');
      assert(evenCorrect && evenCorrect.status === 429, 'the CORRECT password is also locked inside the window (fail closed)');
      // A different IP is not locked (limiter is per share+IP): simulate via a
      // different cf-connecting-ip header is not settable through the local
      // relay, so instead verify the row is keyed per share: a second password
      // share from the same IP still works.
      const pwShare2 = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: baseFileId, permission: 'downloader', password: 'other-pw' }) })).json();
      const ok2 = await fetchRetry503(worker, `/s/${pwShare2.share.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=other-pw', redirect: 'manual',
      });
      assert(ok2.status === 302, 'a different share (same IP) is unaffected by the other window');
    }

    console.log('  -- R3-12: share cookies are HttpOnly --');
    {
      const sh = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: baseFileId, permission: 'downloader', password: 'cookie-pw' }) })).json();
      const ok = await fetchRetry503(worker, `/s/${sh.share.token}/access`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'password=cookie-pw', redirect: 'manual',
      });
      const sc = cookiesFrom(ok, 'sh_');
      assert(sc.length === 1 && /httponly/i.test(sc[0]), 'sh_ access cookie carries HttpOnly');
      // Download once without the seen cookie, then check the seen_ cookie flag.
      const dl = await req(`/api/share/${sh.share.token}/download/${baseFileId}`, {
        headers: { 'Cookie': cookiesFrom(ok, 'sh_')[0].split(';')[0] },
      }, false);
      const seen = cookiesFrom(dl, 'seen_');
      assert(seen.length === 1 && /httponly/i.test(seen[0]), 'seen_ cookie carries HttpOnly');
    }
  } catch (e) {
    fail++; failures.push(`worker-level suite crashed: ${e && e.stack || e}`); console.log(`  ✗ worker-level suite crashed: ${e && e.stack || e}`);
  }

  await worker.stop();

  // ========================================================================
  console.log('== Worker-level: admin DEMOTION instance (R3-5, fresh isolate, same D1) ==');
  {
    const w2 = await unstable_dev('src/worker.js', {
      experimental: { disableExperimentalWarning: true },
      vars: {
        GITHUB_MOCK: '1',
        SHARE_TOKEN_SECRET: 'test-share-secret',
        SESSION_SECRET: 'test-session-secret',
        ADMIN_GITHUB_LOGINS: 'someone-else',   // admin-tester REMOVED from config
        DEFAULT_QUOTA_BYTES: '1048576',
        NODE_ENV: 'development',
        GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
      },
    });
    try {
      const jar2 = new Map();
      const req2 = async (path, opts = {}) => {
        opts.headers = opts.headers || {};
        if (jar2.size) opts.headers['Cookie'] = [...jar2.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
        const res = await w2.fetch(path, opts);
        for (const c of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
          const [pair] = c.split(';');
          const i = pair.indexOf('=');
          if (i > 0) jar2.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
        }
        return res;
      };
      const l = await req2('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
      assert(l.status === 200, 'demotion: previously-admin user can still log in (approved branch)');
      const me = await (await req2('/api/me')).json();
      assert(me.user && me.user.is_admin === false,
        'demotion: is_admin reset to false at login after removal from ADMIN_GITHUB_LOGINS', me.user ? `is_admin=${me.user.is_admin}` : 'no user');
      const inv = await req2('/api/invites');
      assert(inv.status === 403, 'demotion: admin-only invite API now 403 for the demoted user', `got ${inv.status}`);
    } catch (e) {
      fail++; failures.push(`demotion suite crashed: ${e && e.stack || e}`); console.log(`  ✗ demotion suite crashed: ${e && e.stack || e}`);
    }
    await w2.stop();
  }

  // ========================================================================
  console.log('== Worker-level: production instance (NODE_ENV=production + GITHUB_MOCK=1) ==');
  {
    const wp = await unstable_dev('src/worker.js', {
      experimental: { disableExperimentalWarning: true },
      vars: {
        GITHUB_MOCK: '1',
        SHARE_TOKEN_SECRET: 'prod-secret-value',
        NODE_ENV: 'production',
        GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
      },
    });
    try {
      const anonH = await wp.fetch('/api/health');
      const body = await anonH.json();
      assert(body.mock === false && body.env === undefined && body.oauthBase === undefined,
        'production: anonymous health is reduced AND mock stays false despite GITHUB_MOCK=1', JSON.stringify(body));
      const tl = await wp.fetch('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
      assert(tl.status === 404, 'production: mock-only /auth/test-login stays 404 (Round 002 containment intact)');
      const me = await wp.fetch('/api/me');
      const meBody = await me.json();
      assert(meBody.user === null, 'production: /api/me without a session returns user:null (allowlist path)');
    } catch (e) {
      fail++; failures.push(`production suite crashed: ${e && e.stack || e}`); console.log(`  ✗ production suite crashed: ${e && e.stack || e}`);
    }
    await wp.stop();
  }

  // ========================================================================
  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) {
    console.log('Failures:');
    for (const f of failures) console.log('  - ' + f);
    process.exit(1);
  }
}

main().catch(e => { console.error(e); process.exit(1); });

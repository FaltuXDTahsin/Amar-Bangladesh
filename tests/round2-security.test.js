// GitCloud Round 002 security regression tests.
//
// Covers the three findings from the Round 001 independent review:
//   F1 — SHARE MAX-USES BYPASS (src/lib/shares.js):
//        the client-controlled seen_<token> cookie could be forged to skip
//        use-counting entirely, and the use_count increment was a plain
//        read-then-write (TOCTOU) that concurrent requests could outrun.
//        Fix: HMAC-signed seen cookies + a single conditional atomic UPDATE.
//   F2 — PRODUCTION MOCK MODE RISK (src/lib/security.js, github.js, auth.js):
//        GITHUB_MOCK=1 alone enabled the insecure dev fallback keys, the
//        in-memory mock storage backend and the mock-only /auth/test-login
//        route — even in production (where a mock profile bearing an admin's
//        GitHub login granted admin with zero credentials).
//        Fix: mockModeActive() requires an explicit NODE_ENV=development.
//   F3 — CHUNK UPLOAD SIZE VALIDATION (src/lib/files.js, shares.js):
//        size caps relied on the client-controlled Content-Length header and
//        then buffered request.arrayBuffer() in full; a missing (chunked TE)
//        or lying Content-Length smuggled unbounded bodies into memory.
//        Fix: readBodyCapped() enforces the cap against the ACTUAL streamed
//        bytes; putChunkCore additionally enforces an exact per-chunk size
//        contract that bounds stored bytes by the quota-checked session size.
//
// Layers:
//   1. Unit tests (plain Node against the real production source).
//   2. Worker-level tests (unstable_dev + local D1):
//      a. development instance (mock active) — F1 bypass/concurrency, F3
//         transport-level edge cases, editor share uploads;
//      b. production instance (NODE_ENV=production + GITHUB_MOCK=1) — proves
//         mock-only routes and mock status are disabled in production.

import { execSync } from 'node:child_process';
import { unstable_dev } from 'wrangler';
import {
  encryptToken, requireSecret, mockModeActive, isUnsafeMode, isDevelopmentMode,
} from '../src/lib/security.js';
import { usingMock } from '../src/lib/github.js';
import { readBodyCapped } from '../src/lib/files.js';
import { shareUploadCap } from '../src/lib/shares.js';

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

function streamOf(chunks) {
  return new ReadableStream({
    start(c) { for (const ch of chunks) c.enqueue(ch); c.close(); },
  });
}

async function main() {
  // ========================================================================
  console.log('== Unit: production/mock mode matrix (security.js, github.js) ==');
  const MATRIX = [
    [{ NODE_ENV: 'production', GITHUB_MOCK: '1' }, { mock: false, unsafe: false, dev: false }],
    [{ NODE_ENV: 'production' },                  { mock: false, unsafe: false, dev: false }],
    [{ GITHUB_MOCK: '1' },                        { mock: false, unsafe: false, dev: false }],
    [{},                                          { mock: false, unsafe: false, dev: false }],
    [{ NODE_ENV: 'DEVELOPMENT', GITHUB_MOCK: '1' }, { mock: true, unsafe: true, dev: true }],
    [{ NODE_ENV: 'development', GITHUB_MOCK: '1' }, { mock: true, unsafe: true, dev: true }],
    [{ NODE_ENV: 'development' },                   { mock: false, unsafe: true, dev: true }],
  ];
  for (const [env, want] of MATRIX) {
    const label = JSON.stringify(env);
    assert(mockModeActive(env) === want.mock, `mockModeActive(${label}) === ${want.mock}`);
    assert(isUnsafeMode(env) === want.unsafe, `isUnsafeMode(${label}) === ${want.unsafe}`);
    assert(isDevelopmentMode(env) === want.dev, `isDevelopmentMode(${label}) === ${want.dev}`);
    assert(usingMock(env) === want.mock, `github.js usingMock(${label}) === ${want.mock} (mock storage backend routing)`);
  }

  // Production + GITHUB_MOCK=1 must NOT resurrect the insecure fallback keys.
  let threw = null;
  try { requireSecret({ NODE_ENV: 'production', GITHUB_MOCK: '1' }, 'SHARE_TOKEN_SECRET'); } catch (e) { threw = e; }
  assert(threw && threw.code === 'SHARE_TOKEN_SECRET_missing' && threw.status === 500,
    'requireSecret refuses fallback key with GITHUB_MOCK=1 in production');
  threw = null;
  try { await encryptToken({ NODE_ENV: 'production', GITHUB_MOCK: '1' }, 'github-token'); } catch (e) { threw = e; }
  assert(threw && threw.code === 'SHARE_TOKEN_SECRET_missing',
    'encryptToken refuses production encryption under GITHUB_MOCK=1 without a real secret');
  assert(requireSecret({ NODE_ENV: 'development', GITHUB_MOCK: '1' }, 'SHARE_TOKEN_SECRET') === 'dev-insecure-SHARE_TOKEN_SECRET',
    'development + GITHUB_MOCK=1 keeps the dev fallback (local harnesses still work)');

  // ========================================================================
  console.log('== Unit: readBodyCapped — size enforced on ACTUAL bytes, not Content-Length ==');
  {
    // Missing Content-Length entirely (chunked TE style): 128 KiB against a 65 KiB cap.
    let e1 = null;
    try {
      await readBodyCapped(new Request('http://x/', {
        method: 'POST', duplex: 'half',
        body: streamOf([new Uint8Array(65536), new Uint8Array(65536)]),
      }), 65536 + 1024);
    } catch (e) { e1 = e; }
    assert(e1 && e1.code === 'chunk_too_large' && e1.status === 413,
      'missing Content-Length: oversized streamed body aborts with structured 413');

    // Lying Content-Length: header says 100, body is 128 KiB.
    let e2 = null;
    try {
      await readBodyCapped(new Request('http://x/', {
        method: 'POST', body: new Uint8Array(2 * 65536).buffer,
        headers: { 'content-length': '100' },
      }), 65536 + 1024);
    } catch (e) { e2 = e; }
    assert(e2 && e2.code === 'chunk_too_large' && e2.status === 413,
      'lying Content-Length (100): actual 128 KiB body still aborts at the cap');

    // Body exactly at the cap is buffered fully (no false positive).
    const ok = await readBodyCapped(new Request('http://x/', {
      method: 'POST', body: new Uint8Array(65536).buffer,
    }), 65536);
    assert(ok.length === 65536, 'body exactly at cap is accepted in full');

    // Bodyless request yields an empty buffer.
    const empty = await readBodyCapped(new Request('http://x/'), 1024);
    assert(empty.length === 0, 'bodyless request yields an empty buffer');
  }

  console.log('== Unit: single-shot share upload cap ==');
  assert(shareUploadCap({}) === 64 * 1024 * 1024, 'shareUploadCap defaults to 64 MiB when MAX_SHARE_UPLOAD_BYTES is unset');
  assert(shareUploadCap({ MAX_SHARE_UPLOAD_BYTES: '1048576' }) === 1048576, 'shareUploadCap honors the operator override');
  assert(shareUploadCap({ MAX_SHARE_UPLOAD_BYTES: 'not-a-number' }) === 64 * 1024 * 1024, 'shareUploadCap ignores non-numeric overrides');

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
      ADMIN_GITHUB_LOGINS: 'admin-tester',
      DEFAULT_QUOTA_BYTES: '2147483648',
      MAX_CHUNK_SIZE: '8388608',
      NODE_ENV: 'development',
      GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
      MAX_SHARE_UPLOAD_BYTES: '10485760', // 10 MiB operator cap for single-shot share uploads
    },
  });

  const jar = new Map();
  let csrf = '';
  // wrangler's LOCAL relay can restart the isolate when a request body is
  // abandoned (mid-stream cancel, or an early 413 that never reads the body);
  // the 503 body itself instructs retrying. Production Cloudflare terminates
  // abandoned uploads at the edge without such a restart. This helper retries
  // once on that specific local artifact.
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
  const seenCookieFrom = (res) => {
    for (const c of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
      if (c.startsWith('seen_')) {
        const [pair] = c.split(';');
        const i = pair.indexOf('=');
        return { name: pair.slice(0, i).trim(), value: pair.slice(i + 1).trim() };
      }
    }
    return null;
  };

  try {
    // --- setup: admin login + a GitHub-mock repo with one 16-byte file ---
    const login = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    assert(login.status === 200, 'F2 control: /auth/test-login WORKS in development + GITHUB_MOCK=1 (route alive)');
    const health = await (await req('/api/health')).json();
    assert(health.mock === true, 'F2 control: /api/health reports mock:true in development + GITHUB_MOCK=1');

    const uid = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
    const repoRes = await (await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: `round2-${uid}`, provider: 'github', fullName: `admin-tester/round2-${uid}` }) })).json();
    const repoId = repoRes.repo.id;
    const start = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'base.bin', size: 16 }) })).json();
    await req(`/api/uploads/${start.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: '0123456789ABCDEF' });
    const comp = await (await req(`/api/uploads/${start.uploadId}/complete`, { method: 'POST', headers: H() })).json();
    const baseFileId = comp.file.id;
    assert(comp.status === undefined || comp.file, 'setup: 16-byte base file uploaded');

    async function makeFileShare(maxUses) {
      const r = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: baseFileId, permission: 'downloader', maxUses }) })).json();
      return r.share;
    }
    async function useCount(shareId) {
      return (await (await req(`/api/shares/${shareId}`)).json()).share.useCount;
    }
    const dlPath = (token) => `/api/share/${token}/download/${baseFileId}`;

    // ------------------------------------------------------------------
    console.log('  -- F1: forged seen cookies are counted, max_uses enforced --');
    // (a) forged `seen_<token>=1` (the exact bypass from the review) cannot
    //     avoid counting: two accesses exhaust max_uses=2, the third gets 410.
    const sh1 = await makeFileShare(2);
    const forged = { 'Cookie': `seen_${sh1.token}=1` };
    const a1 = await req(dlPath(sh1.token), { headers: forged }, false);
    const a2 = await req(dlPath(sh1.token), { headers: forged }, false);
    const a3 = await req(dlPath(sh1.token), { headers: forged }, false);
    assert(a1.status === 200 && a2.status === 200, 'forged seen cookie does NOT skip counting (uses 1-2 granted)', `got ${a1.status}/${a2.status}`);
    assert(a3.status === 410 && (await a3.json()).error === 'share_exhausted',
      'forged seen cookie: share exhausts at max_uses (previously unlimited)', `got ${a3.status}`);
    assert(await useCount(sh1.id) === 2, 'use_count reflects both forged-cookie accesses');

    // (b) a garbage forged value is equally counted.
    const sh2 = await makeFileShare(1);
    const g1 = await req(dlPath(sh2.token), { headers: { 'Cookie': `seen_${sh2.token}=Zm9yZ2VkLWNvb2tpZQ` } }, false);
    const g2 = await req(dlPath(sh2.token), { headers: { 'Cookie': `seen_${sh2.token}=Zm9yZ2VkLWNvb2tpZQ` } }, false);
    assert(g1.status === 200 && g2.status === 410 && await useCount(sh2.id) === 1,
      'garbage seen cookie value is never honored as "already seen"');

    // (c) the SERVER-ISSUED signed cookie IS honored (no double counting).
    const sh3 = await makeFileShare(3);
    const first = await req(dlPath(sh3.token), {}, false);
    const sc = seenCookieFrom(first);
    assert(first.status === 200 && sc && sc.value !== '1' && sc.value.length >= 20,
      'server issues an HMAC-signed seen cookie (not a forgeable "1")', sc ? `len=${sc.value.length}` : 'no seen cookie');
    assert(await useCount(sh3.id) === 1, 'first access counted once');
    const second = await req(dlPath(sh3.token), { headers: { 'Cookie': `${sc.name}=${sc.value}` } }, false);
    const third = await req(dlPath(sh3.token), { headers: { 'Cookie': `${sc.name}=${sc.value}` } }, false);
    assert(second.status === 200 && third.status === 200, 'legit recipient can reuse the link with the signed cookie');
    assert(await useCount(sh3.id) === 1, 'signed seen cookie prevents double counting (use_count stays 1)');

    // (d) a tampered signed cookie is rejected and the access IS counted.
    const tampered = sc.value.slice(0, -2) + (sc.value.endsWith('AA') ? 'BB' : 'AA');
    const t1 = await req(dlPath(sh3.token), { headers: { 'Cookie': `${sc.name}=${tampered}` } }, false);
    assert(t1.status === 200 && await useCount(sh3.id) === 2,
      'tampered seen cookie treated as unseen: access counted again');

    // (e) CONCURRENCY: max_uses=1 under 8 parallel first-time requests —
    //     exactly one grant, everyone else 410, use_count never exceeds 1.
    const sh4 = await makeFileShare(1);
    const results = await Promise.all(
      Array.from({ length: 8 }, () => req(dlPath(sh4.token), {}, false).then(r => r.status))
    );
    const wins = results.filter(s => s === 200).length;
    const losses = results.filter(s => s === 410).length;
    assert(wins === 1 && losses === 7,
      'concurrent requests: exactly 1 of 8 grants at max_uses=1 (atomic conditional UPDATE)', JSON.stringify(results));
    assert(await useCount(sh4.id) === 1, 'use_count === 1 after the race (never exceeded)');

    // (f) unlimited shares are unaffected by counting.
    const sh5 = await makeFileShare(null);
    const unlim = [];
    for (let i = 0; i < 5; i++) unlim.push(await req(dlPath(sh5.token), { headers: { 'Cookie': `seen_${sh5.token}=1` } }, false));
    assert(unlim.every(r => r.status === 200), 'share without max_uses keeps granting (no accidental exhaustion)');

    // ------------------------------------------------------------------
    console.log('  -- F3: chunk upload size validation at the HTTP boundary --');
    // (a) inflation attack: declared size=100000 (quota-checked), then an
    //     oversized 150000-byte chunk — caught by the exact-size contract,
    //     which the old max-chunk cap (8 MiB) never triggered for.
    const inf = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'inflate.bin', size: 100000, chunkSize: 100000 }) })).json();
    const rInf = await req(`/api/uploads/${inf.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: new Uint8Array(150000) });
    const jInf = await rInf.json();
    const infDetail = typeof jInf.detail === 'string' ? JSON.parse(jInf.detail) : jInf.detail; // err() stringifies object details
    assert(rInf.status === 400 && jInf.error === 'chunk_size_mismatch' && infDetail && infDetail.expected === 100000,
      'oversized chunk vs declared size -> 400 chunk_size_mismatch (storage inflation blocked)', JSON.stringify(jInf));

    // (b) non-final chunk smaller than the contract also rejected.
    const und = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'under.bin', size: 200000, chunkSize: 100000 }) })).json();
    assert(und.chunksTotal === 2, 'session split into 2 chunks of 100000');
    const rUnd = await req(`/api/uploads/${und.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: new Uint8Array(50000) });
    assert(rUnd.status === 400 && (await rUnd.json()).error === 'chunk_size_mismatch',
      'non-final chunk must match chunk_size exactly (50000 != 100000 rejected)');

    // (c) legit exact-size chunks still complete + download intact.
    const leg = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'exact.bin', size: 200000, chunkSize: 100000 }) })).json();
    const c0 = await req(`/api/uploads/${leg.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: new Uint8Array(100000).fill(65) });
    const c1 = await req(`/api/uploads/${leg.uploadId}/chunks/1`, { method: 'POST', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: new Uint8Array(100000).fill(66) });
    assert(c0.status === 200 && c1.status === 200, 'exact-size chunks accepted');
    const legComp = await (await req(`/api/uploads/${leg.uploadId}/complete`, { method: 'POST', headers: H() })).json();
    assert(legComp.file && legComp.file.size === 200000, 'exact-size session completes');
    const dl = await req(`/api/files/${legComp.file.id}/download`);
    const dlBytes = new Uint8Array(await dl.arrayBuffer());
    assert(dlBytes.length === 200000 && dlBytes[0] === 65 && dlBytes[100000] === 66, 'downloaded bytes match chunk layout (200000)');

    // (d) missing Content-Length + LEGIT small stream body works end to end.
    //     (The oversized-stream abort cases run in a dedicated instance below:
    //     canceling a request body mid-stream makes wrangler's LOCAL relay
    //     restart the isolate for the next request — a local-dev artifact
    //     with a documented retry; production Cloudflare terminates canceled
    //     uploads at the edge without any such restart.)
    const small = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'smallstream.bin', size: 16 }) })).json();
    const rSmall = await worker.fetch(`/api/uploads/${small.uploadId}/chunks/0`, {
      method: 'POST', duplex: 'half',
      body: streamOf([new Uint8Array(16).fill(67)]),
      headers: { 'Cookie': [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; '), 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' },
    });
    assert(rSmall.status === 200 && (await rSmall.json()).ok === true, 'missing Content-Length: legit 16-byte stream chunk accepted');

    // ------------------------------------------------------------------
    console.log('  -- F3: single-shot share upload (editor) --');
    const fo = await (await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'round2-folder' }) })).json();
    const folderId = fo.folder.id;
    const esh = (await (await req("/api/shares", { method: "POST", headers: H(), body: JSON.stringify({ kind: "folder", folderId, permission: "editor" }) })).json()).share;

    // (a) 5 MiB single-shot upload (chunks internally at the 4 MiB session
    //     chunk size). Before Round 002 this failed 409 `incomplete` because
    //     the loop sliced at MAX_CHUNK_SIZE while the session used the default.
    const payload5 = new Uint8Array(5 * 1024 * 1024).fill(77);
    const up5 = await worker.fetch(`/api/share/${esh.token}/upload`, {
      method: 'POST', body: payload5,
      headers: { 'Content-Type': 'application/octet-stream', 'x-file-name': 'singleshota.bin' },
    });
    const j5 = await up5.json();
    assert(up5.status === 200 && j5.file && j5.file.size === 5 * 1024 * 1024,
      'single-shot 5 MiB editor upload completes (previously 409 incomplete)', JSON.stringify(j5).slice(0, 120));

    // (c) chunked share upload session starts for the editor flow, BEFORE the
    //     body-abandoning over-cap test below (see the note there).
    const shStart = await fetchRetry503(worker, `/api/share/${esh.token}/upload/start`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'sharebig.bin', size: 9437184 }),
    });
    const shStartBody = await shStart.json();
    assert(shStart.status === 200, 'share chunked upload session starts (editor)');

    // (b) oversized single-shot (11 MiB > 10 MiB operator cap) rejected
    //     BEFORE buffering via the Content-Length pre-check. NOTE: this is
    //     deliberately the LAST request served by this instance — the server
    //     answers 413 without reading the body, which makes wrangler's LOCAL
    //     relay restart the isolate for whatever request would follow (the
    //     main-instance tests are done at this point).
    const bigBuf = new Uint8Array(11 * 1024 * 1024).fill(78);
    const upBig = await fetchRetry503(worker, `/api/share/${esh.token}/upload`, {
      method: 'POST', body: bigBuf,
      headers: { 'Content-Type': 'application/octet-stream', 'x-file-name': 'toobig.bin' },
    });
    const jBig = await upBig.json();
    assert(upBig.status === 413 && jBig.error === 'share_upload_too_large',
      'single-shot share upload over the cap -> 413 before buffering');
  } finally {
    await worker.stop();
  }

  // ========================================================================
  console.log('== Worker-level: dedicated instance for mid-body abort cases ==');
  console.log('  (canceling an oversized request body makes wrangler\'s LOCAL relay');
  console.log('   restart the isolate for the following request — the 503 text itself');
  console.log('   instructs retrying; production has no such local-relay restart)');
  const abortWorker = await unstable_dev('src/worker.js', {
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
    },
  });
  try {
    // POST-after-abort may hit the local relay restart (503) once; the body
    // says to retry. areq/fetchRetry503 (defined above) handles that.
    const ajar = new Map();
    let acsrf = '';
    async function areq(path, opts = {}, useJar = true) {
      opts.headers = opts.headers || {};
      if (useJar && ajar.size) opts.headers['Cookie'] = [...ajar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
      const res = await fetchRetry503(abortWorker, path, opts);
      if (useJar) {
        for (const c of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
          const [pair] = c.split(';');
          const i = pair.indexOf('=');
          if (i > 0) ajar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
        }
        if (ajar.has('_csrf')) acsrf = decodeURIComponent(ajar.get('_csrf'));
      }
      return res;
    }
    const AH = () => ({ 'X-CSRF-Token': acsrf, 'Content-Type': 'application/json' });

    await areq('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    const auid = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
    const arepo = await (await areq('/api/repos', { method: 'POST', headers: AH(), body: JSON.stringify({ name: `round2-abort-${auid}`, provider: 'github', fullName: `admin-tester/round2-abort-${auid}` }) })).json();
    const arepoId = arepo.repo.id;

    // (a) owner chunk: missing Content-Length + oversized 9 MiB stream -> 413.
    const big = await (await areq(`/api/repos/${arepoId}/files/start`, { method: 'POST', headers: AH(), body: JSON.stringify({ name: 'bigstream.bin', size: 9437184 }) })).json();
    const rBig = await fetchRetry503(abortWorker, `/api/uploads/${big.uploadId}/chunks/0`, {
      method: 'POST', duplex: 'half',
      body: streamOf([new Uint8Array(8 * 1024 * 1024), new Uint8Array(1024 * 1024)]), // 9 MiB, no Content-Length
      headers: { 'Cookie': [...ajar.entries()].map(([k, v]) => `${k}=${v}`).join('; '), 'X-CSRF-Token': acsrf, 'Content-Type': 'application/octet-stream' },
    });
    assert(rBig.status === 413 && (await rBig.json()).error === 'chunk_too_large',
      'missing Content-Length: 9 MiB streamed chunk rejected 413 at the 8 MiB cap (memory never exceeds cap)');

    // (b) share chunk endpoint: same missing-CL oversize -> 413.
    const afo = await (await areq(`/api/repos/${arepoId}/folders`, { method: 'POST', headers: AH(), body: JSON.stringify({ name: 'abort-folder' }) })).json();
    const aesh = (await (await areq('/api/shares', { method: 'POST', headers: AH(), body: JSON.stringify({ kind: 'folder', folderId: afo.folder.id, permission: 'editor' }) })).json()).share;
    const shStart = await areq(`/api/share/${aesh.token}/upload/start`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'sharebig.bin', size: 9437184 }) }, false);
    const shStartBody = await shStart.json();
    assert(shStart.status === 200, 'abort-instance: share chunked upload session starts (editor)');
    const shBig = await fetchRetry503(abortWorker, `/api/share/${aesh.token}/upload/${shStartBody.uploadId}/chunks/0`, {
      method: 'POST', duplex: 'half',
      body: streamOf([new Uint8Array(8 * 1024 * 1024 + 2048)]),
      headers: { 'Content-Type': 'application/octet-stream' },
    });
    assert(shBig.status === 413 && (await shBig.json()).error === 'chunk_too_large',
      'share chunk endpoint: missing Content-Length oversized stream -> 413');

    // (c) after both aborts, a fresh GET still works on this instance.
    const h2 = await areq('/api/health', {}, false);
    assert(h2.status === 200, 'instance still healthy after mid-body aborts');
  } finally {
    await abortWorker.stop();
  }

  // ========================================================================
  console.log('== Worker-level: production instance (NODE_ENV=production + GITHUB_MOCK=1) ==');
  const prodWorker = await unstable_dev('src/worker.js', {
    experimental: { disableExperimentalWarning: true },
    vars: {
      GITHUB_MOCK: '1',                    // deliberately set in "production": must be IGNORED
      SHARE_TOKEN_SECRET: 'prod-test-secret',
      ADMIN_GITHUB_LOGINS: 'admin-tester',
      NODE_ENV: 'production',
    },
  });
  try {
    const tl = await prodWorker.fetch('/auth/test-login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ login: 'admin-tester' }),
    });
    assert(tl.status === 404, 'F2: /auth/test-login is 404 in production even with GITHUB_MOCK=1 (no credential-less admin login)');

    const health = await (await prodWorker.fetch('/api/health')).json();
    assert(health.mock === false, 'F2: /api/health reports mock:false in production despite GITHUB_MOCK=1');

    const me = await (await prodWorker.fetch('/api/me')).json();
    assert(me.github && me.github.mock === false, 'F2: /api/me reports github.mock:false in production despite GITHUB_MOCK=1');
  } finally {
    await prodWorker.stop();
  }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) { console.log('Failures:'); for (const f of failures) console.log('  - ' + f); process.exit(1); }
}

main().catch(e => { console.error(e); process.exit(1); });

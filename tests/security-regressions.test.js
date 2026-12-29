// GitCloud security regression tests — added by the Round 1 engineering audit.
//
// Two layers:
//   1. Unit-level tests of the hardened crypto/config helpers
//      (src/lib/security.js, src/lib/auth.js#safeNextPath) — run in plain Node
//      against the REAL production source (Web Crypto is available in Node).
//   2. Worker-level integration tests via unstable_dev/Miniflare + GITHUB_MOCK=1
//      verifying: security headers on API responses, filename validation,
//      suffix-Range download correctness, and the non-GitHub repo guard.
//
// Every test here corresponds to a confirmed Round 1 finding.

import { execSync } from 'node:child_process';
import { unstable_dev } from 'wrangler';
import {
  encryptToken, decryptToken, requireSecret, validName, hashPassword, verifyPassword,
} from '../src/lib/security.js';
import { safeNextPath } from '../src/lib/auth.js';

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

const PROD = { NODE_ENV: 'production' };                       // no secrets at all
const DEV = { NODE_ENV: 'development' };                       // dev fallback allowed
const PROD_WITH_SECRET = { NODE_ENV: 'production', SHARE_TOKEN_SECRET: 'prod-secret-1' };

async function main() {
  console.log('== Unit: production secret enforcement (security.js) ==');

  let threw = null;
  try { await encryptToken(PROD, 'github-token-abc'); } catch (e) { threw = e; }
  assert(threw && threw.code === 'SHARE_TOKEN_SECRET_missing',
    'encryptToken in production WITHOUT secret refuses (no insecure fallback)', threw && threw.code);

  threw = null;
  try { await decryptToken(PROD, 'AAAA'); } catch (e) { threw = e; }
  assert(threw && threw.code === 'SHARE_TOKEN_SECRET_missing',
    'decryptToken in production WITHOUT secret refuses', threw && threw.code);

  threw = null;
  try { requireSecret(PROD, 'SESSION_SECRET'); } catch (e) { threw = e; }
  assert(threw && threw.code === 'SESSION_SECRET_missing' && threw.status === 500,
    'requireSecret throws structured 500 for any missing production secret');

  assert(requireSecret(PROD_WITH_SECRET, 'SHARE_TOKEN_SECRET') === 'prod-secret-1' &&
         requireSecret(DEV, 'SHARE_TOKEN_SECRET') === 'dev-insecure-SHARE_TOKEN_SECRET',
    'requireSecret returns real value in prod / dev fallback only in dev');

  // Dev fallback still works (local dev + mock harnesses stay functional).
  const blob = await encryptToken(DEV, 'hello-token');
  assert((await decryptToken(DEV, blob)) === 'hello-token', 'dev-mode encrypt/decrypt roundtrip still works');

  // Production with a real secret: roundtrip + rotation behavior preserved.
  const pBlob = await encryptToken(PROD_WITH_SECRET, 'secret-payload');
  assert((await decryptToken(PROD_WITH_SECRET, pBlob)) === 'secret-payload', 'production roundtrip works with secret');
  assert((await decryptToken(PROD_WITH_SECRET, blob)) === null, 'decrypt across a rotated secret returns null (no throw)');

  // GCM tamper detection.
  const tampered = pBlob.slice(0, -4) + (pBlob.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  assert((await decryptToken(PROD_WITH_SECRET, tampered)) === null, 'tampered ciphertext rejected by GCM auth tag');

  console.log('== Unit: password hashing ==');
  const hp = await hashPassword(PROD_WITH_SECRET, 'hunter2');
  assert(hp.startsWith('pbkdf2$') && (await verifyPassword(PROD_WITH_SECRET, 'hunter2', hp)), 'PBKDF2 hash verifies correct password');
  assert(!(await verifyPassword(PROD_WITH_SECRET, 'hunter3', hp)), 'PBKDF2 hash rejects wrong password');
  assert(!(await verifyPassword(PROD_WITH_SECRET, 'hunter2', 'garbage')), 'malformed stored hash rejected');

  console.log('== Unit: safe filename validation (validName) ==');
  assert(validName('photo.png'), 'plain name accepted');
  assert(validName('résumé 文件.tar.gz'), 'unicode names accepted');
  assert(!validName(''), 'empty name rejected');
  assert(!validName('   '), 'whitespace-only name rejected');
  assert(!validName('.'), '"." rejected');
  assert(!validName('..'), '".." rejected');
  assert(!validName('a/b'), 'path separator rejected');
  assert(!validName('a\\\\b'), 'backslash rejected');
  assert(!validName('..\\\\x'), 'traversal prefix rejected');
  assert(!validName('bad\\u0000name'), 'control character rejected');
  assert(!validName('x'.repeat(256)), '>255 chars rejected');
  assert(validName('x'.repeat(255)), '255 chars accepted');

  console.log('== Unit: open-redirect guard (auth.js safeNextPath) ==');
  assert(safeNextPath('/dashboard') === '/dashboard', 'relative path allowed');
  assert(safeNextPath('/a?b=c') === '/a?b=c', 'relative path with query allowed');
  assert(safeNextPath('https://evil.example') === '/', 'absolute URL rejected');
  assert(safeNextPath('//evil.example') === '/', 'protocol-relative URL rejected');
  assert(safeNextPath('/\\\\evil.example') === '/', 'backslash trick rejected');
  assert(safeNextPath('/x\\r\\nSet-Cookie: 1') === '/', 'CRLF injection rejected');
  assert(safeNextPath(undefined) === '/' && safeNextPath('') === '/', 'missing next defaults to /');

  console.log('== Worker-level regressions (unstable_dev + GITHUB_MOCK) ==');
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
    },
  });
  // Unique suffix so repeated runs against the same persistent local D1 never
  // collide on UNIQUE(user_id, name).
  const uid = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);

  async function req(path, opts = {}, cookies) {
    opts.headers = opts.headers || {};
    if (cookies && cookies.size) opts.headers['Cookie'] = [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    // wrangler's LOCAL relay can restart the isolate after a request whose
    // body the server rejects without reading (413 fast path) — the 503 body
    // instructs retrying. Local-dev artifact only; retry once.
    let res = await worker.fetch(path, opts);
    if (res.status === 503) {
      await new Promise(r => setTimeout(r, 600));
      res = await worker.fetch(path, opts);
    }
    if (cookies) {
      for (const c of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
        const [pair] = c.split(';');
        const i = pair.indexOf('=');
        if (i > 0) cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
      }
    }
    return res;
  }

  try {
    // --- security headers on generated responses ---
    const health = await req('/api/health');
    assert(health.headers.get('x-content-type-options') === 'nosniff', 'API response carries X-Content-Type-Options: nosniff');
    assert(health.headers.get('x-frame-options') === 'DENY', 'API response carries X-Frame-Options: DENY');
    assert(health.headers.get('referrer-policy') === 'no-referrer', 'API response carries Referrer-Policy: no-referrer');
    const nf = await req('/api/nope');
    assert(nf.status === 404 && nf.headers.get('x-content-type-options') === 'nosniff', '404 API response carries security headers too');

    // --- login (mock) ---
    const jar = new Map();
    const login = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) }, jar);
    assert(login.status === 200, 'mock admin login ok');
    const csrf = jar.get('_csrf');
    const H = { 'X-CSRF-Token': csrf ? decodeURIComponent(csrf) : '', 'Content-Type': 'application/json' };

    // --- filename validation at the API boundary ---
    const r1 = await req('/api/repos', { method: 'POST', headers: H, body: JSON.stringify({ name: `sec-regression-${uid}`, provider: 'local' }) }, jar);
    assert(r1.status === 200, 'local repo created for tests');
    const repoId = (await r1.json()).repo.id;

    const badNames = ['a/b', '..', '.', 'bad\\u0000name', 'tr\\\\av'];
    let allRejected = true;
    for (const n of badNames) {
      const r = await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H, body: JSON.stringify({ name: n }) }, jar);
      if (r.status !== 400 || ((await r.json()).error !== 'invalid_name')) { allRejected = false; console.log(`    -> name ${JSON.stringify(n)} returned ${r.status}`); }
    }
    assert(allRejected, 'folder creation rejects path separators / dot names / control chars');

    // --- non-GitHub repo upload fails safely (not a 500) ---
    const su = await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H, body: JSON.stringify({ name: 'hello.txt', size: 11 }) }, jar);
    const suBody = await su.json();
    assert(su.status === 200, 'upload session starts on local repo (token exists)');
    const chunk = await req(`/api/uploads/${suBody.uploadId}/chunks/0`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/octet-stream' }, body: 'hello world' }, jar);
    assert(chunk.status === 400 && (await chunk.json()).error === 'repo_not_github',
      'chunk into non-GitHub repo -> 400 repo_not_github (previously a 500 crash)');

    // --- suffix Range download ---
    const grepo = await req('/api/repos', { method: 'POST', headers: H, body: JSON.stringify({ name: `sec-regression-gh-${uid}`, provider: 'github', fullName: 'admin-tester/sec-regression-gh' }) }, jar);
    assert(grepo.status === 200, 'github-mock repo created');
    const gRepoId = (await grepo.json()).repo.id;
    const start = await req(`/api/repos/${gRepoId}/files/start`, { method: 'POST', headers: H, body: JSON.stringify({ name: 'range.bin', size: 16 }) }, jar);
    const sBody = await start.json();
    const payload = '0123456789ABCDEF';
    await req(`/api/uploads/${sBody.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': H['X-CSRF-Token'], 'Content-Type': 'application/octet-stream' }, body: payload }, jar);
    const comp = await req(`/api/uploads/${sBody.uploadId}/complete`, { method: 'POST', headers: H }, jar);
    assert(comp.status === 200, '16-byte file uploaded (single chunk)');
    const fileRow = (await comp.json()).file;

    const dlAll = await req(`/api/files/${fileRow.id}/download`, {}, jar);
    const full = new TextDecoder().decode(await dlAll.arrayBuffer());
    assert(full === payload, 'full download intact');

    const dlSuf = await req(`/api/files/${fileRow.id}/download`, { headers: { Range: 'bytes=-4' } }, jar);
    const suf = new TextDecoder().decode(await dlSuf.arrayBuffer());
    assert(dlSuf.status === 206 && suf === 'CDEF' && dlSuf.headers.get('content-range') === 'bytes 12-15/16',
      'suffix Range bytes=-4 returns FINAL 4 bytes (RFC-correct)', `got ${JSON.stringify(suf)} status ${dlSuf.status}`);

    const dlMid = await req(`/api/files/${fileRow.id}/download`, { headers: { Range: 'bytes=4-7' } }, jar);
    const mid = new TextDecoder().decode(await dlMid.arrayBuffer());
    assert(mid === '4567', 'normal Range bytes=4-7 still correct');

    // --- oversized chunk rejected via content-length pre-check (no buffering) ---
    const start2 = await req(`/api/repos/${gRepoId}/files/start`, { method: 'POST', headers: H, body: JSON.stringify({ name: 'big.bin', size: 20000000 }) }, jar);
    const s2 = await start2.json();
    const big = new Uint8Array(9 * 1024 * 1024); // > MAX_CHUNK_SIZE (8 MiB) + 1024
    const oc = await req(`/api/uploads/${s2.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': H['X-CSRF-Token'], 'Content-Type': 'application/octet-stream' }, body: big }, jar);
    assert(oc.status === 413 && (await oc.json()).error === 'chunk_too_large', 'oversized chunk rejected 413 by content-length pre-check');

    // --- share password gate still enforced + no secret leakage ---
    const fo = await req(`/api/repos/${gRepoId}/folders`, { method: 'POST', headers: H, body: JSON.stringify({ name: 'shareme' }) }, jar);
    const folderId = (await fo.json()).folder.id;
    const sh = await req('/api/shares', { method: 'POST', headers: H, body: JSON.stringify({ kind: 'folder', folderId, permission: 'editor', password: 'pw123' }) }, jar);
    const share = (await sh.json()).share;
    const shRes = await req(`/api/share/${share.token}/list`);
    assert(shRes.status === 401 && (await shRes.json()).error === 'password_required', 'password-protected share blocks anonymous list');
    const shUp = await req(`/api/share/${share.token}/upload/start`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'x.txt', size: 1 }) }, new Map());
    assert(shUp.status === 401, 'password-protected share blocks anonymous editor upload');

    const wrongPw = await req(`/s/${share.token}/access`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'password=wrong', redirect: 'manual' }, new Map());
    assert(wrongPw.status === 401, 'wrong share password rejected');
    const rightPw = await req(`/s/${share.token}/access`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'password=pw123', redirect: 'manual' }, new Map());
    assert(rightPw.status === 302, 'correct share password accepted');
  } finally {
    await worker.stop();
  }

  console.log(`\\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) { console.log('Failures:'); for (const f of failures) console.log('  - ' + f); process.exit(1); }
}

main().catch(e => { console.error(e); process.exit(1); });

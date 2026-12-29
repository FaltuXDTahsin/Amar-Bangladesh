// GitCloud Round 005 security regression tests.
//
// Round 004 closed the reviewed max_uses regression and four follow-up
// findings. The Round 005 audit sweep then targeted the remaining documented
// gaps in the same risk class:
//
//   R5-1  MEDIUM  JSON request bodies were read with request.json() on EVERY
//          JSON endpoint, which buffers the entire body before parsing. The
//          known-limitations list carried this as item #11 since Round 2
//          ("JSON endpoints have no application-level body cap; Cloudflare's
//          plan-level request size limit is the external bound"). A single
//          oversized body on any metadata endpoint could pressure Worker
//          memory. Fix: readJsonCapped() enforces a 64 KiB cap against the
//          ACTUAL streamed bytes (readBodyCapped) and parses from the bounded
//          buffer; oversized bodies get a structured 413 body_too_large and
//          invalid JSON still gets 400 bad_body.
//
//   R5-2  LOW     Recipient-facing folder rows serialized the OWNER's
//          repo-internal `path` and `parentId` to anonymous share recipients
//          via GET /api/share/:token/list and /api/share/:token (folder
//          shares). Data minimization: rowFolder() now returns only id + name
//          (owner endpoints still use serializeFolder() with the full path).
//
// Layers: unit tests against the real source + worker-level against a fresh
// local D1 (unstable_dev + GITHUB_MOCK=1 in explicit development). No real
// credentials are used or needed.
//
// Body-abandon note: a 413 from readBodyCapped aborts the request body
// without draining it, which can make wrangler's LOCAL relay restart the
// isolate for whatever request would follow (the documented round-002
// artifact). The oversized-body tests therefore run on DEDICATED instances
// where the 413 is the LAST request; side effects are checked afterwards on a
// separate verifier instance. Production Cloudflare terminates abandoned
// bodies at the edge without such a restart.

import { execSync } from 'node:child_process';
import { unstable_dev } from 'wrangler';
import { readJsonCapped } from '../src/lib/files.js';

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

const VARS = {
  GITHUB_MOCK: '1',
  SHARE_TOKEN_SECRET: 'test-share-secret',
  SESSION_SECRET: 'test-session-secret',
  ADMIN_GITHUB_LOGINS: 'admin-tester',
  DEFAULT_QUOTA_BYTES: '2147483648',
  MAX_CHUNK_SIZE: '8388608',
  NODE_ENV: 'development',
  GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
};

// Cookie-jar client bound to one worker instance.
function makeClient(w) {
  const jar = new Map();
  let csrf = '';
  async function fetchRetry503(path, opts) {
    const first = await w.fetch(path, opts);
    if (first.status === 503) { await new Promise(r => setTimeout(r, 600)); return w.fetch(path, opts); }
    return first;
  }
  async function req(path, opts = {}, useJar = true) {
    opts.headers = opts.headers || {};
    if (useJar && jar.size) opts.headers['Cookie'] = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    const res = await fetchRetry503(path, opts);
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
  return { req, H };
}

async function boot() {
  return unstable_dev('src/worker.js', {
    experimental: { disableExperimentalWarning: true },
    vars: VARS,
  });
}

async function main() {
  // ========================================================================
  console.log('== Unit: readJsonCapped — bounded JSON parsing ==');
  {
    const ok = await readJsonCapped(new Request('http://x/', {
      method: 'POST', body: JSON.stringify({ a: 1, name: 'n' }),
      headers: { 'content-type': 'application/json' },
    }));
    assert(ok.a === 1 && ok.name === 'n', 'valid JSON body parses');

    const empty = await readJsonCapped(new Request('http://x/', { method: 'POST' }));
    assert(typeof empty === 'object' && Object.keys(empty).length === 0, 'empty body yields an empty object');

    let bad = null;
    try { await readJsonCapped(new Request('http://x/', { method: 'POST', body: '{not json' })); }
    catch (e) { bad = e; }
    assert(bad && bad.code === 'bad_body' && bad.status === 400,
      'invalid JSON -> structured 400 bad_body', bad ? `${bad.code}/${bad.status}` : 'no throw');

    // Missing Content-Length (chunked TE style): 128 KiB stream vs the 64 KiB
    // default cap — the cap must bite on ACTUAL streamed bytes.
    let e1 = null;
    try {
      await readJsonCapped(new Request('http://x/', {
        method: 'POST', duplex: 'half',
        body: streamOf([new Uint8Array(65536), new Uint8Array(65536)]),
      }));
    } catch (e) { e1 = e; }
    assert(e1 && e1.code === 'body_too_large' && e1.status === 413,
      'missing Content-Length: 128 KiB streamed JSON body -> 413 body_too_large',
      e1 ? `${e1.code}/${e1.status}` : 'no throw');

    // Operator-style cap override: 2 KiB body against a 1 KiB cap.
    let e2 = null;
    try {
      await readJsonCapped(new Request('http://x/', {
        method: 'POST', body: JSON.stringify({ x: 'A'.repeat(2048) }),
      }), 1024);
    } catch (e) { e2 = e; }
    assert(e2 && e2.code === 'body_too_large' && e2.status === 413,
      'explicit 1 KiB cap rejects a 2 KiB JSON body', e2 ? `${e2.code}/${e2.status}` : 'no throw');

    // A small valid body is unaffected by a generous cap.
    const small = await readJsonCapped(new Request('http://x/', {
      method: 'POST', body: JSON.stringify({ x: 'A'.repeat(512) }),
    }), 1024);
    assert(small.x.length === 512, 'small JSON body under the cap parses normally');
  }

  // ========================================================================
  console.log('== Worker-level: fresh local D1 ==');
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local',
      { cwd: new URL('..', import.meta.url).pathname, stdio: 'pipe' });
  } catch (e) {
    console.log('  (migration apply output suppressed — likely already applied)');
  }

  // ---- Main instance: setup + R5-2 + legitimate small JSON --------------
  const worker = await boot();
  let bigName = null;
  try {
    const { req, H } = makeClient(worker);
    const login = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    assert(login.status === 200, 'setup: test-login works in development + GITHUB_MOCK=1');

    const uid = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
    const repoRes = await (await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: `round5-${uid}`, provider: 'github', fullName: `admin-tester/round5-${uid}` }) })).json();
    const repoId = repoRes.repo.id;
    const fo = await (await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: `r5-${uid}` }) })).json();
    const folderId = fo.folder.id;
    assert(!!repoId && !!folderId, 'setup: repo + folder created (small JSON bodies still work)');

    const start = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'base.bin', size: 16 }) })).json();
    await req(`/api/uploads/${start.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': H()['X-CSRF-Token'], 'Content-Type': 'application/octet-stream' }, body: '0123456789ABCDEF' });
    const comp = await (await req(`/api/uploads/${start.uploadId}/complete`, { method: 'POST', headers: H() })).json();
    const baseFileId = comp.file.id;
    assert(!!baseFileId, 'setup: 16-byte base file uploaded');

    console.log('  -- R5-2: recipient folder rows omit owner-internal path/parentId --');
    {
      const shRes = await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'folder', folderId, permission: 'downloader' }) })).json();
      const share = shRes.share;
      const list = await (await req(`/api/share/${share.token}/list`, {}, false)).json();
      assert(list.folder && list.folder.id === folderId && list.folder.name,
        'share list returns the shared folder id/name');
      assert(list.folder.path === undefined && list.folder.parentId === undefined,
        'share list does NOT expose the owner-internal folder path/parentId', JSON.stringify(list.folder));
      assert((list.folders || []).every(f => f.path === undefined && f.parentId === undefined),
        'share list subfolder rows omit path/parentId too');
      const meta = await (await req(`/api/share/${share.token}`, {}, false)).json();
      assert(meta.folder && meta.folder.path === undefined && meta.folder.parentId === undefined,
        'share meta does NOT expose the owner-internal folder path/parentId', JSON.stringify(meta.folder));

      // Owner folder endpoint still carries the full path (no regression).
      const ownerFolders = await (await req(`/api/repos/${repoId}/folders`)).json();
      const ownerRow = (ownerFolders.folders || []).find(f => f.id === folderId);
      assert(ownerRow && typeof ownerRow.path === 'string' && ownerRow.path.length > 0,
        'owner folder endpoint still returns the full path (serializeFolder unchanged)', JSON.stringify(ownerRow));
    }

    // Legit small upload/start still works under the cap (public editor share).
    const esh = (await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'folder', folderId, permission: 'editor' }) })).json()).share;
    const okStart = await req(`/api/share/${esh.token}/upload/start`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'legit-r5.bin', size: 16 }),
    }, false);
    assert(okStart.status === 200 && (await okStart.json()).uploadId,
      'legit small upload/start still succeeds under the cap', `got ${okStart.status}`);
  } catch (e) {
    fail++; failures.push(`main worker-level suite crashed: ${e && e.stack || e}`); console.log(`  ✗ main worker-level suite crashed: ${e && e.stack || e}`);
  } finally {
    await worker.stop();
  }

  // ---- Abort instance A: oversized owner JSON (413 is the LAST request) --
  console.log('  -- R5-1: JSON endpoints reject oversized bodies (413) --');
  const w2 = await boot();
  try {
    const { req, H } = makeClient(w2);
    await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    bigName = 'B'.repeat(200 * 1024);
    const big = await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: bigName }) });
    assert(big.status === 413 && (await big.json()).error === 'body_too_large',
      'owner JSON endpoint: 200 KiB body -> 413 body_too_large (never buffered)', `got ${big.status}`);
  } catch (e) {
    fail++; failures.push(`abort-instance A crashed: ${e && e.stack || e}`); console.log(`  ✗ abort-instance A crashed: ${e && e.stack || e}`);
  } finally {
    await w2.stop();
  }

  // ---- Verifier instance: the oversized request created no repo ---------
  const w3 = await boot();
  try {
    const { req } = makeClient(w3);
    await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    const list = await (await req('/api/repos')).json();
    assert(!(list.repos || []).some(r => r.name === bigName),
      'oversized JSON request created no repo (side-effect-free 413)');
  } catch (e) {
    fail++; failures.push(`verifier instance crashed: ${e && e.stack || e}`); console.log(`  ✗ verifier instance crashed: ${e && e.stack || e}`);
  } finally {
    await w3.stop();
  }

  // ---- Abort instance B: oversized public editor upload/start JSON ------
  const w4 = await boot();
  try {
    const { req, H } = makeClient(w4);
    await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    const uid2 = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
    const repo = await (await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: `round5-abort-${uid2}`, provider: 'github', fullName: `admin-tester/round5-abort-${uid2}` }) })).json();
    const fo = await (await req(`/api/repos/${repo.repo.id}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'abort-folder' }) })).json();
    const esh = (await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'folder', folderId: fo.folder.id, permission: 'editor' }) })).json()).share;
    const bigStart = await req(`/api/share/${esh.token}/upload/start`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'x.bin', size: 1, pad: 'C'.repeat(200 * 1024) }),
    }, false);
    assert(bigStart.status === 413 && (await bigStart.json()).error === 'body_too_large',
      'public share JSON endpoint: 200 KiB body -> 413 body_too_large', `got ${bigStart.status}`);
  } catch (e) {
    fail++; failures.push(`abort-instance B crashed: ${e && e.stack || e}`); console.log(`  ✗ abort-instance B crashed: ${e && e.stack || e}`);
  } finally {
    await w4.stop();
  }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) { console.log('Failures:'); for (const f of failures) console.log('  - ' + f); process.exit(1); }
}

main().catch(e => { console.error(e); process.exit(1); });

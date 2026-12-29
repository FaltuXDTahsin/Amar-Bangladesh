// GitCloud Round 006 security regression tests.
//
// Round 006 closes the last clearly actionable documented hardening gap from
// the Round 3 audit: the worker-generated share landing page carried an
// inline <script> (the editor upload widget), which prevented a
// Content-Security-Policy on that page (known-limitation #14/#15 in
// FINAL_KNOWN_LIMITATIONS.md).
//
// Fix:
//   * The upload widget now lives in the static asset public/js/share-upload.js
//     and is loaded with <script src="/js/share-upload.js" data-token="..."
//     defer></script>. The token comes from the data attribute (server-set,
//     HTML-escaped) with a /s/<token> path fallback. The script uses only
//     same-origin fetch and textContent (no innerHTML).
//   * Worker-generated responses now carry a CSP:
//       default-src 'none'; script-src 'self'; style-src 'unsafe-inline';
//       img-src 'self' data:; connect-src 'self'; base-uri 'none';
//       frame-ancestors 'none'; form-action 'self'
//     Static assets keep their own (stricter) CSP from public/_headers.
//
// This suite verifies: no inline script remains on the landing page, the
// external script is served, the CSP header is present on worker-generated
// HTML/JSON, the static asset still gets its _headers CSP, and the upload
// endpoints the widget calls still work end-to-end.

import { execSync } from 'node:child_process';
import { unstable_dev } from 'wrangler';

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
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

function makeClient(w) {
  const jar = new Map();
  let csrf = '';
  async function req(path, opts = {}, useJar = true) {
    opts.headers = opts.headers || {};
    if (useJar && jar.size) opts.headers['Cookie'] = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    const res = await w.fetch(path, opts);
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

async function main() {
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local',
      { cwd: new URL('..', import.meta.url).pathname, stdio: 'pipe' });
  } catch (e) {
    console.log('  (migration apply output suppressed — likely already applied)');
  }

  const worker = await unstable_dev('src/worker.js', {
    experimental: { disableExperimentalWarning: true },
    vars: VARS,
  });

  try {
    const { req, H } = makeClient(worker);
    const login = await req('/auth/test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ login: 'admin-tester' }) });
    assert(login.status === 200, 'setup: test-login works in development + GITHUB_MOCK=1');

    const uid = Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
    const repoRes = await (await req('/api/repos', { method: 'POST', headers: H(), body: JSON.stringify({ name: `round6-${uid}`, provider: 'github', fullName: `admin-tester/round6-${uid}` }) })).json();
    const repoId = repoRes.repo.id;
    const fo = await (await req(`/api/repos/${repoId}/folders`, { method: 'POST', headers: H(), body: JSON.stringify({ name: `r6-${uid}` }) })).json();
    const folderId = fo.folder.id;
    assert(!!repoId && !!folderId, 'setup: repo + folder created');

    const esh = (await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'folder', folderId, permission: 'editor' }) })).json()).share;

    console.log('  -- R6-1: landing page has no inline script; widget is a static asset --');
    {
      const landing = await req(`/s/${esh.token}`, {}, false);
      const body = await landing.text();
      assert(landing.status === 200, 'editor share landing returns 200');
      assert(/<script\s+src="\/js\/share-upload\.js"/.test(body),
        'landing references the external /js/share-upload.js script');
      assert(body.includes(`data-token="${esh.token}"`),
        'landing passes the share token via the data-token attribute');
      assert(!/<script>/.test(body),
        'landing page contains NO bare inline <script> tag (external src only)');
      assert(/id="uf-file"/.test(body) && /id="uf-go"/.test(body) && /id="uf-status"/.test(body),
        'landing still renders the upload controls');
      const csp = landing.headers.get('content-security-policy') || '';
      assert(/script-src 'self'/.test(csp) && /default-src 'none'/.test(csp),
        'worker-generated landing page carries the CSP header', csp || 'MISSING');
      assert(!/\bscript-src\s+'unsafe-inline'/.test(csp),
        'CSP does not allow inline scripts');
    }

    console.log('  -- R6-2: external widget script is served and sane --');
    {
      const js = await req('/js/share-upload.js', {}, false);
      const src = await js.text();
      assert(js.status === 200, 'GET /js/share-upload.js returns 200', `got ${js.status}`);
      assert(/javascript/.test(js.headers.get('content-type') || ''),
        'share-upload.js is served with a JavaScript content type', js.headers.get('content-type') || 'MISSING');
      assert(/dataset\.token/.test(src) && /uf-file/.test(src) && /fetch\(/.test(src),
        'share-upload.js reads data-token and drives the upload via fetch');
      assert(!/\.innerHTML\s*=/.test(src), 'share-upload.js never assigns innerHTML');
    }

    console.log('  -- R6-3: CSP on worker-generated JSON + static asset CSP --');
    {
      const health = await req('/api/health', {}, false);
      const csp = health.headers.get('content-security-policy') || '';
      assert(health.status === 200 && /default-src 'none'/.test(csp) && /script-src 'self'/.test(csp),
        'worker-generated JSON response carries the CSP header', csp || 'MISSING');

      const index = await req('/', {}, false);
      const indexCsp = index.headers.get('content-security-policy') || '';
      assert(index.status === 200 && /script-src 'self'/.test(indexCsp),
        'static asset (SPA index) keeps its _headers CSP', indexCsp || 'MISSING');
    }

    console.log('  -- R6-4: password page + exhausted page carry the CSP --');
    {
      const start = await (await req(`/api/repos/${repoId}/files/start`, { method: 'POST', headers: H(), body: JSON.stringify({ name: 'r6.bin', size: 16 }) })).json();
      await req(`/api/uploads/${start.uploadId}/chunks/0`, { method: 'POST', headers: { 'X-CSRF-Token': H()['X-CSRF-Token'], 'Content-Type': 'application/octet-stream' }, body: '0123456789ABCDEF' });
      const comp = await (await req(`/api/uploads/${start.uploadId}/complete`, { method: 'POST', headers: H() })).json();
      const pshare = (await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: comp.file.id, permission: 'downloader', password: 'r6-pw' }) })).json()).share;
      const pw = await req(`/s/${pshare.token}`, {}, false);
      const pwCsp = pw.headers.get('content-security-policy') || '';
      assert(pw.status === 200 && /form-action 'self'/.test(pwCsp),
        'password page carries the CSP (form-action self)', pwCsp || 'MISSING');

      const ex = (await (await req('/api/shares', { method: 'POST', headers: H(), body: JSON.stringify({ kind: 'file', fileId: comp.file.id, permission: 'downloader', maxUses: 1 }) })).json()).share;
      const first = await req(`/api/share/${ex.token}/download/${comp.file.id}`, {}, false);
      assert(first.status === 200, 'setup: max_uses=1 share consumed once');
      const exPage = await req(`/s/${ex.token}`, {}, false);
      const exCsp = exPage.headers.get('content-security-policy') || '';
      assert(exPage.status === 410 && /default-src 'none'/.test(exCsp),
        'exhausted page carries the CSP header', exCsp || 'MISSING');
    }

    console.log('  -- R6-5: widget upload endpoints still work end-to-end --');
    {
      const st = await (await req(`/api/share/${esh.token}/upload/start`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'widget-r6.bin', size: 16 }),
      }, false)).json();
      assert(st.uploadId, 'upload/start works (as called by the widget)');
      const chunk = await req(`/api/share/${esh.token}/upload/${st.uploadId}/chunks/0`, {
        method: 'POST', headers: { 'Content-Type': 'application/octet-stream' },
        body: new Uint8Array(16).fill(70),
      }, false);
      assert(chunk.status === 200, 'upload chunk works (as called by the widget)');
      const done = await req(`/api/share/${esh.token}/upload/${st.uploadId}/complete`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }, false);
      assert(done.status === 200, 'upload complete works (as called by the widget)', `got ${done.status}`);
    }
  } catch (e) {
    fail++; failures.push(`suite crashed: ${e && e.stack || e}`); console.log(`  ✗ suite crashed: ${e && e.stack || e}`);
  } finally {
    await worker.stop();
  }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) { console.log('Failures:'); for (const f of failures) console.log('  - ' + f); process.exit(1); }
}

main().catch(e => { console.error(e); process.exit(1); });

// GitCloud Final Project v1 — regression tests for final QA & Node.js runtime adapter.
// Verifies every defect fixed during the final QA pass without modifying existing suites.

import { unstable_dev } from 'wrangler';
import { execSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import { verifyPassword } from '../src/lib/security.js';
import { matchPath } from '../src/lib/router.js';
import { withCookies } from '../src/lib/response.js';
import { expectedCallbackUrl, resolveCallbackUrl, useCrossSiteCookies } from '../src/lib/oauthConfig.js';
import { sameSitePolicy, secureCookieEnabled } from '../src/lib/sessions.js';
import * as csrfMod from '../src/lib/csrf.js';

const VARS = {
  GITHUB_MOCK: '1',
  SHARE_TOKEN_SECRET: 'final-qa-share-secret',
  SESSION_SECRET: 'final-qa-session-secret',
  ADMIN_GITHUB_LOGINS: 'qa-admin',
  DEFAULT_QUOTA_BYTES: '2147483648',
  MAX_CHUNK_SIZE: '262144', // 256 KiB to verify server-clamped chunking
  NODE_ENV: 'development',
  GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
};

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

class Client {
  constructor(worker) { this.worker = worker; this.cookies = new Map(); this.csrf = null; }
  cookieHeader() { return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '); }
  saveCookies(res) {
    const sc = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const c of sc) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      if (i > 0) this.cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
    if (this.cookies.has('_csrf')) this.csrf = decodeURIComponent(this.cookies.get('_csrf'));
  }
  async req(path, opts = {}) {
    opts.headers = opts.headers || {};
    const method = (opts.method || 'GET').toUpperCase();
    const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
    const exempt = ['/auth/github', '/auth/test-login', '/s/', '/api/share/'].some(p => path.startsWith(p));
    if (mutating && !exempt && this.csrf) opts.headers['X-CSRF-Token'] = this.csrf;
    if (this.cookies.size) opts.headers['Cookie'] = this.cookieHeader();
    let body = opts.body;
    if (body && typeof body === 'object' && !(body instanceof ArrayBuffer) && !(body instanceof Uint8Array)) {
      opts.headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }
    opts.body = body;
    const res = await this.worker.fetch(path, opts);
    this.saveCookies(res);
    const ct = res.headers.get('content-type') || '';
    let data = null;
    if (ct.includes('application/json')) data = await res.json();
    else if (ct.includes('text/')) data = await res.text();
    return { status: res.status, ok: res.ok, data, headers: res.headers };
  }
}

async function runUnitChecks() {
  console.log('[1] unit checks');
  assert(matchPath('/api/repos/:id', '/api/repos/%E0%A4%A') === null, 'router: malformed % encoding returns null (no URIError)');
  assert(matchPath('/api/repos/:id', '/api/repos/%') === null, 'router: bare % returns null');
  assert(matchPath('/api/repos/:id', '/api/repos/abc%201')?.id === 'abc 1', 'router: valid % encoding still decodes');

  assert((await verifyPassword({}, 'pw', 'pbkdf2$1000$!!!bad!!!$!!!bad!!!')) === false, 'verifyPassword: malformed base64url fails closed');
  assert((await verifyPassword({}, 'pw', 'pbkdf2$0$AAAA$AAAA')) === false, 'verifyPassword: zero iterations fails closed');
  assert((await verifyPassword({}, 'pw', 'pbkdf2$NaN$AAAA$AAAA')) === false, 'verifyPassword: NaN iterations fails closed');

  const r = withCookies(new Response('ok'), [
    '_csrf=old; Path=/',
    'sid=session123; Path=/; HttpOnly',
    '_csrf=new; Path=/',
  ]);
  const sc = r.headers.getSetCookie();
  assert(sc.length === 2, 'withCookies: deduplicates Set-Cookie by name', `got ${sc.length}`);
  assert(sc.some(c => c.startsWith('_csrf=new;')), 'withCookies: keeps latest cookie value');
  assert(sc.some(c => c.startsWith('sid=session123;')), 'withCookies: preserves distinct cookies');
}

async function runStaticAssetChecks() {
  console.log('[2] static frontend regression checks');
  const appJs = fs.readFileSync('public/js/app.js', 'utf8');
  const shareUploadJs = fs.readFileSync('public/js/share-upload.js', 'utf8');
  assert(!appJs.includes("const el = (html)"), 'app.js: dead el() innerHTML helper removed');
  assert(!appJs.includes("else if (k === 'html')"), 'app.js: dead html: innerHTML branch removed');
  assert(appJs.includes("value: '604800000' }, 'Default (7 days)'"), 'app.js: share default TTL actually sends 7 days');
  assert(appJs.includes('searchTimer = setTimeout(() => loadFolder(panel)'), 'app.js: search input triggers debounced loadFolder');
  assert(appJs.includes('rel: \'noopener noreferrer\''), 'app.js: target=_blank share links carry rel=noopener noreferrer');
  assert(shareUploadJs.includes('var cs = s.chunkSize || CHUNK'), 'share-upload.js: uses server-clamped s.chunkSize');
  assert(!shareUploadJs.includes('file.slice(idx * CHUNK'), 'share-upload.js: no longer slices with hardcoded CHUNK');

  const appCss = fs.readFileSync('public/css/app.css', 'utf8');
  const cbJs = fs.readFileSync('public/js/oauth-callback.js', 'utf8');
  assert(appCss.includes('.alert.err{'), 'app.css: defines .alert.err styling');
  assert(appJs.includes('API.githubAuthUrl('), 'app.js: uses popup OAuth URL endpoint inside iframe');
  assert(appJs.includes('event.origin !== window.location.origin'), 'app.js: validates exact same origin on OAuth postMessage');
  assert(cbJs.includes('window.opener.postMessage(msg, window.location.origin)'), 'oauth-callback.js: posts strictly to window.location.origin');
  assert(cbJs.includes('window.close()'), 'oauth-callback.js: closes popup after posting result');

  // APP_URL cross-site cookie & callback helpers
  const iframeEnv = { NODE_ENV: 'development', APP_URL: 'https://preview.example.run.app/' };
  const localReq = new Request('http://localhost:3000/api/auth/github/url');
  assert(useCrossSiteCookies(iframeEnv) === true, 'oauthConfig: HTTPS APP_URL enables cross-site cookie mode');
  assert(expectedCallbackUrl(localReq, iframeEnv) === 'https://preview.example.run.app/auth/github/callback', 'oauthConfig: derives callback URL from APP_URL over localhost Host');
  assert(resolveCallbackUrl(iframeEnv, localReq).expected === 'https://preview.example.run.app/auth/github/callback', 'oauthConfig: resolveCallbackUrl uses APP_URL origin');
  assert(sameSitePolicy(iframeEnv) === 'SameSite=None' && secureCookieEnabled(iframeEnv) === true, 'sessions: emits SameSite=None; Secure under HTTPS APP_URL even in dev');
  assert(sameSitePolicy({ NODE_ENV: 'development' }) === 'SameSite=Lax', 'sessions: keeps SameSite=Lax when APP_URL is unset');

  // Origin check enforced under SameSite=None mode
  const mkState = (origin, tok) => ({
    env: iframeEnv,
    url: new URL('http://localhost:3000/api/repos'),
    csrf: 'tok123',
    request: new Request('http://localhost:3000/api/repos', {
      method: 'POST',
      headers: { ...(origin ? { origin } : {}), 'x-csrf-token': tok },
    }),
  });
  assert(csrfMod.passes(mkState('https://preview.example.run.app', 'tok123')) === true, 'csrf: allows exact APP_URL Origin + CSRF token');
  assert(csrfMod.passes(mkState('https://evil.example.com', 'tok123')) === false, 'csrf: rejects mismatched Origin under SameSite=None');
  assert(csrfMod.passes(mkState('', 'tok123')) === false, 'csrf: rejects missing Origin under SameSite=None');
}

async function runWorkerChecks() {
  console.log('[3] worker integration checks (unstable_dev / Miniflare + D1)');
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local', { stdio: 'pipe' });
  } catch (e) { /* already applied */ }

  const worker = await unstable_dev('src/worker.js', {
    vars: VARS,
    experimental: { disableExperimentalWarning: true },
    logLevel: 'error',
  });
  try {
    const c = new Client(worker);

    // Malformed URI returns 404 JSON, never 500
    const badUri = await c.req('/api/repos/%E0%A4%A');
    assert(badUri.status === 404, 'malformed % URI returns 404 (not 500)', `status=${badUri.status}`);

    // CSRF rejection carries baseline security headers
    const csrfFail = await worker.fetch('/api/repos', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'x' }),
    });
    assert(csrfFail.status === 403, 'missing CSRF returns 403');
    assert(csrfFail.headers.get('x-content-type-options') === 'nosniff', '403 CSRF has nosniff header');
    assert(csrfFail.headers.get('cache-control') === 'no-store', '403 CSRF has cache-control: no-store');
    assert(!!csrfFail.headers.get('content-security-policy'), '403 CSRF has CSP header');

    // Login sets a single _csrf cookie (deduplicated)
    const loginRes = await worker.fetch('/auth/test-login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ login: 'qa-admin' }),
    });
    const loginCookies = loginRes.headers.getSetCookie ? loginRes.headers.getSetCookie() : [];
    const csrfCount = loginCookies.filter(x => x.startsWith('_csrf=')).length;
    assert(loginRes.status === 200 && csrfCount === 1, 'login emits exactly one _csrf cookie', `count=${csrfCount}`);
    c.saveCookies(loginRes);

    // Repos: create two repos, test duplicate rename 409, null description, storageRoot camelCase
    const r1 = await c.req('/api/repos', { method: 'POST', body: { name: 'qa-one', fullName: 'qa/one', description: 'hi' } });
    const r2 = await c.req('/api/repos', { method: 'POST', body: { name: 'qa-two', fullName: 'qa/two' } });
    assert(r1.status === 200 && r2.status === 200, 'created two repos');
    const dupRepo = await c.req('/api/repos/' + r2.data.repo.id, { method: 'PATCH', body: { name: 'qa-one' } });
    assert(dupRepo.status === 409 && dupRepo.data?.error === 'repo_name_taken', 'duplicate repo rename returns 409 repo_name_taken', JSON.stringify(dupRepo.data));
    const nullDesc = await c.req('/api/repos/' + r1.data.repo.id, { method: 'PATCH', body: { description: null, storageRoot: 'data' } });
    assert(nullDesc.status === 200 && nullDesc.data.repo.description === null, 'repo update preserves null description (not "null")');
    assert(nullDesc.data.repo.storageRoot === 'data', 'repo update accepts storageRoot camelCase');

    // Folders: string parentId self-cycle blocked, duplicate sibling rename 409
    const fa = await c.req('/api/repos/' + r1.data.repo.id + '/folders', { method: 'POST', body: { name: 'alpha' } });
    const fb = await c.req('/api/repos/' + r1.data.repo.id + '/folders', { method: 'POST', body: { name: 'beta' } });
    assert(fa.status === 200 && fb.status === 200, 'created two folders');
    const selfCycle = await c.req('/api/folders/' + fa.data.folder.id, { method: 'PATCH', body: { parentId: String(fa.data.folder.id) } });
    assert(selfCycle.status === 400 && selfCycle.data?.error === 'cannot_move_into_self', 'string parentId self-cycle rejected (400)', JSON.stringify(selfCycle.data));
    const dupCreate = await c.req('/api/repos/' + r1.data.repo.id + '/folders', { method: 'POST', body: { name: 'alpha' } });
    assert(dupCreate.status === 409 && dupCreate.data?.error === 'folder_exists', 'duplicate root folder create returns 409 folder_exists', JSON.stringify(dupCreate.data));
    const dupFolder = await c.req('/api/folders/' + fb.data.folder.id, { method: 'PATCH', body: { name: 'alpha' } });
    assert(dupFolder.status === 409 && dupFolder.data?.error === 'folder_exists', 'duplicate folder rename returns 409 folder_exists', JSON.stringify(dupFolder.data));
    const badParent = await c.req('/api/folders/' + fa.data.folder.id, { method: 'PATCH', body: { parentId: 'not-a-number' } });
    assert(badParent.status === 404, 'non-numeric parentId rejected cleanly (404)');

    // Size overflow rejected
    const huge = await c.req('/api/repos/' + r1.data.repo.id + '/files/start', { method: 'POST', body: { name: 'huge.bin', size: 1e20 } });
    assert(huge.status === 400 && huge.data?.error === 'invalid_size', 'unsafe integer file size rejected (400)');

    // Cleanup repos
    await c.req('/api/repos/' + r1.data.repo.id, { method: 'DELETE' });
    await c.req('/api/repos/' + r2.data.repo.id, { method: 'DELETE' });
  } finally {
    await worker.stop();
  }
}

async function runNodeServerSmoke() {
  console.log('[4] Node.js 22 server.js + node:sqlite D1 adapter smoke test');
  const proc = spawn(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      PORT: '3299',
      HOST: '127.0.0.1',
      SQLITE_DB_PATH: ':memory:',
      NODE_ENV: 'development',
      APP_URL: '',
      GITHUB_MOCK: '1',
      SHARE_TOKEN_SECRET: 'node-smoke-share-secret',
      SESSION_SECRET: 'node-smoke-session-secret',
      ADMIN_GITHUB_LOGINS: 'node-admin',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  proc.stdout.on('data', d => { out += d; });
  proc.stderr.on('data', d => { out += d; });
  try {
    await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('server start timeout: ' + out)), 5000);
      const iv = setInterval(() => {
        if (out.includes('listening on')) { clearTimeout(t); clearInterval(iv); res(); }
      }, 40);
    });
    const base = 'http://127.0.0.1:3299';
    const indexRes = await fetch(base + '/');
    assert(indexRes.status === 200 && (indexRes.headers.get('content-type') || '').includes('text/html'), 'node server: serves SPA index.html');
    const healthRes = await fetch(base + '/api/health');
    const health = await healthRes.json();
    assert(health.ok && health.dbBinding && health.assetsBinding && health.mock, 'node server: /api/health reports DB + ASSETS + mock active');

    // End-to-end login -> repo -> folder batch rename -> upload -> download
    const loginRes = await fetch(base + '/auth/test-login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ login: 'node-admin' }),
    });
    const setCookies = loginRes.headers.getSetCookie();
    const csrfCookie = setCookies.find(c => c.startsWith('_csrf='));
    const cookieHeader = setCookies.map(c => c.split(';')[0]).join('; ');
    const csrf = decodeURIComponent(csrfCookie.split(';')[0].split('=')[1]);
    assert(loginRes.status === 200 && setCookies.filter(c => c.startsWith('_csrf=')).length === 1, 'node server: mock login + single _csrf cookie');

    const repo = (await (await fetch(base + '/api/repos', {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: cookieHeader, 'x-csrf-token': csrf },
      body: JSON.stringify({ name: 'node-drive', fullName: 'node-admin/node-drive' }),
    })).json()).repo;
    assert(!!repo?.id, 'node server: creates repo via node:sqlite D1 adapter');

    const f1 = (await (await fetch(base + '/api/repos/' + repo.id + '/folders', {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: cookieHeader, 'x-csrf-token': csrf },
      body: JSON.stringify({ name: 'parent' }),
    })).json()).folder;
    await fetch(base + '/api/repos/' + repo.id + '/folders', {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: cookieHeader, 'x-csrf-token': csrf },
      body: JSON.stringify({ name: 'child', parentId: f1.id }),
    });
    const renamed = (await (await fetch(base + '/api/folders/' + f1.id, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json', cookie: cookieHeader, 'x-csrf-token': csrf },
      body: JSON.stringify({ name: 'parent-renamed' }),
    })).json()).folder;
    const kids = (await (await fetch(base + '/api/repos/' + repo.id + '/folders?parent=' + f1.id, {
      headers: { cookie: cookieHeader },
    })).json()).folders;
    assert(renamed.path === '/parent-renamed' && kids[0]?.path === '/parent-renamed/child', 'node server: D1 batch() rewrites descendant folder paths');

    const payload = Buffer.from('GitCloud Final Project v1 works on Node.js 22!');
    const start = await (await fetch(base + '/api/repos/' + repo.id + '/files/start', {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: cookieHeader, 'x-csrf-token': csrf },
      body: JSON.stringify({ name: 'hello.txt', size: payload.length, mimeType: 'text/plain', folderId: f1.id }),
    })).json();
    const put = await fetch(base + '/api/uploads/' + start.uploadId + '/chunks/0', {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', cookie: cookieHeader, 'x-csrf-token': csrf },
      body: payload,
    });
    const done = await (await fetch(base + '/api/uploads/' + start.uploadId + '/complete', {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: cookieHeader, 'x-csrf-token': csrf },
      body: JSON.stringify({}),
    })).json();
    const dl = await (await fetch(base + '/api/files/' + done.file.id + '/download', {
      headers: { cookie: cookieHeader },
    })).text();
    assert(put.status === 200 && dl === payload.toString(), 'node server: chunked upload + download round-trip matches byte-for-byte');

    // Popup OAuth URL endpoint + trailing-slash callback + COOP header
    const indexCoop = indexRes.headers.get('cross-origin-opener-policy');
    assert(indexCoop === 'same-origin-allow-popups', 'node server: COOP allows OAuth popups to keep opener', String(indexCoop));
    const urlMissingRes = await fetch(base + '/api/auth/github/url?next=/dashboard');
    const urlMissingBody = await urlMissingRes.json();
    assert(urlMissingRes.status === 500 && urlMissingBody.error === 'oauth_client_id_missing', 'node server: /api/auth/github/url fails fast as JSON when unconfigured');
    const htmlRedirectRes = await fetch(base + '/auth/github?next=/dashboard', {
      redirect: 'manual',
      headers: { accept: 'text/html,application/xhtml+xml' },
    });
    assert(htmlRedirectRes.status === 302 && (htmlRedirectRes.headers.get('location') || '').startsWith('/#/login?error=oauth_client_id_missing'), 'node server: browser /auth/github redirects to login alert instead of raw JSON');
    const apiErrRes = await fetch(base + '/auth/github?next=/dashboard', { redirect: 'manual' });
    assert(apiErrRes.status === 500 && (await apiErrRes.json()).error === 'oauth_client_id_missing', 'node server: non-HTML /auth/github preserves 500 JSON contract');
  } finally {
    proc.kill('SIGTERM');
    await new Promise(r => proc.once('exit', r));
  }
}

async function runNodeOAuthPopupSmoke() {
  console.log('[5] Node.js 22 popup OAuth URL + callback HTML smoke test');
  const proc = spawn(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      PORT: '3300',
      HOST: '127.0.0.1',
      SQLITE_DB_PATH: ':memory:',
      NODE_ENV: 'development',
      APP_URL: 'https://preview.example.run.app',
      GITHUB_CLIENT_ID: 'test-client-id',
      GITHUB_CLIENT_SECRET: 'test-client-secret',
      SHARE_TOKEN_SECRET: 'popup-share-secret',
      SESSION_SECRET: 'popup-session-secret',
      ADMIN_GITHUB_LOGINS: 'popup-admin',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  proc.stdout.on('data', d => { out += d; });
  proc.stderr.on('data', d => { out += d; });
  try {
    await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('oauth server start timeout: ' + out)), 5000);
      const iv = setInterval(() => {
        if (out.includes('listening on')) { clearTimeout(t); clearInterval(iv); res(); }
      }, 40);
    });
    const base = 'http://127.0.0.1:3300';
    const r = await fetch(base + '/api/auth/github/url?next=/dashboard');
    const data = await r.json();
    const cookies = r.headers.getSetCookie();
    const oauthCookie = cookies.find(c => c.startsWith('oauthctx='));
    assert(r.status === 200 && data.url && data.url.startsWith('https://github.com/login/oauth/authorize?'), 'popup server: returns GitHub authorize URL JSON');
    const authUrl = new URL(data.url);
    assert(authUrl.searchParams.get('redirect_uri') === 'https://preview.example.run.app/auth/github/callback', 'popup server: uses APP_URL redirect_uri');
    assert(!!oauthCookie && /SameSite=None/i.test(oauthCookie) && /Secure/i.test(oauthCookie) && !/Partitioned/i.test(oauthCookie), 'popup server: sets unpartitioned SameSite=None; Secure oauthctx cookie', oauthCookie);

    const cbRes = await fetch(base + '/auth/github/callback/');
    const cbHtml = await cbRes.text();
    assert(cbRes.status === 400 && cbHtml.includes('/js/oauth-callback.js') && !cbHtml.includes('<script>'), 'popup server: trailing-slash callback returns CSP-compliant HTML without inline script');
    const cbJsRes = await fetch(base + '/js/oauth-callback.js');
    assert(cbJsRes.status === 200, 'popup server: serves /js/oauth-callback.js');
  } finally {
    proc.kill('SIGTERM');
    await new Promise(r => proc.once('exit', r));
  }
}

async function main() {
  await runUnitChecks();
  await runStaticAssetChecks();
  await runWorkerChecks();
  await runNodeServerSmoke();
  await runNodeOAuthPopupSmoke();
  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (fail) {
    console.error('Failures:\n  - ' + failures.join('\n  - '));
    process.exit(1);
  }
}

main().catch(e => { console.error(e); process.exit(1); });

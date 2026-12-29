// GitCloud — OAuth login-flow failure-mode + success-path test suite.
//
// Boots the REAL Worker (unstable_dev / Miniflare + local D1) in several
// configuration variants and drives /auth/github → /auth/github/callback
// against a local GitHub OAuth protocol emulator (a Node HTTP server below),
// exactly mirroring github.com's wire behavior (same error names and messages:
// "The client_id and/or client_secret passed are incorrect.", etc.).
//
// Covers the required scenarios:
//   1. Missing GITHUB_CLIENT_ID          → fail-fast oauth_client_id_missing
//   2. Missing GITHUB_CLIENT_SECRET      → fail-fast oauth_client_secret_missing
//   3. Incorrect callback URL            → oauth_callback_mismatch / _invalid
//   4. Successful token exchange (mock GitHub server), incl. wire-level checks:
//      POST + form-encoded body + Accept: application/json, and the token
//      exchange's redirect_uri is byte-identical to the authorize redirect_uri
//   5. Invalid client credentials        → oauth_client_credentials_invalid
//   6. Invalid / already-used auth code  → oauth_code_invalid
//   7. Missing OAuth state cookie        → oauth_state_missing
//   8. Incorrect OAuth state             → oauth_state_mismatch
//   9. Successful login + session        → sid cookie + /api/me admin user
//
// Plus: /api/health reports the OAuth configuration (booleans only — the test
// also asserts NO secret value ever appears in any response), and failure
// redirects carry no credentials.

import { unstable_dev } from 'wrangler';
import http from 'node:http';
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';

const CLIENT_ID = 'Iv1.oauthflowclientid';
const CLIENT_SECRET = 'oauthflow-correct-client-secret';
const WRONG_SECRET = 'oauthflow-WRONG-client-secret';
const TOKEN = 'gho_oauthflow_' + crypto.randomBytes(10).toString('hex');
const PROFILE = { id: 31337, login: 'oauthflow-admin', name: 'OAuth Flow', email: 'flow@emulator.example', avatar_url: 'https://emulator.test/a.png' };

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}
function section(t) { console.log(`\n${t}`); }

// ---- Local GitHub OAuth emulator (github.com wire-compatible) --------------
// `acceptSecrets`: the client secrets the token endpoint will accept; any
// other value gets GitHub's exact incorrect_client_credentials response.
function createGithubEmulator({ acceptSecrets }) {
  const issuedCode = 'oauthflow-code-' + crypto.randomBytes(8).toString('hex');
  let codeUsed = false;
  const oauthCalls = []; // { method, contentType, accept, body:{client_id, client_secret, code, redirect_uri} }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }
  const sendJson = (res, status, obj) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(obj));
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://emulator.test');
    if (url.pathname === '/login/oauth/authorize') {
      const redirectUri = url.searchParams.get('redirect_uri');
      res.writeHead(302, { location: `${redirectUri}?code=${issuedCode}&state=${url.searchParams.get('state')}` });
      return res.end();
    }
    if (url.pathname === '/login/oauth/access_token' && req.method === 'POST') {
      const body = await readBody(req);
      const form = new URLSearchParams(body.toString('utf8'));
      oauthCalls.push({
        method: req.method,
        contentType: req.headers['content-type'] || '',
        accept: req.headers['accept'] || '',
        body: Object.fromEntries(form.entries()),
      });
      if (!acceptSecrets.includes(form.get('client_secret')) || form.get('client_id') !== CLIENT_ID) {
        // GitHub's exact error for a wrong id/secret pair.
        return sendJson(res, 200, { error: 'incorrect_client_credentials', error_description: 'The client_id and/or client_secret passed are incorrect.' });
      }
      if (codeUsed || form.get('code') !== issuedCode) {
        return sendJson(res, 200, { error: 'bad_verification_code', error_description: 'The code passed is incorrect or expired.' });
      }
      codeUsed = true;
      return sendJson(res, 200, { access_token: TOKEN, token_type: 'bearer', scope: 'repo,user:email' });
    }
    if (url.pathname === '/user' && req.method === 'GET') {
      const auth = req.headers['authorization'] || '';
      if (!auth.startsWith('Bearer ') || auth.slice(7) !== TOKEN) return sendJson(res, 401, { message: 'Bad credentials' });
      return sendJson(res, 200, PROFILE);
    }
    return sendJson(res, 404, { message: 'Not Found' });
  });

  return {
    server, issuedCode, oauthCalls,
    listen() {
      return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`));
      });
    },
    close() { return new Promise((resolve) => server.close(resolve)); },
  };
}

// Cookie jar + fetch wrapper (same shape as the other suites).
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
    if (opts.redirect === undefined) opts.redirect = 'manual';
    // Round 003: mutating requests carry the CSRF header exactly like the SPA
    // client (public/js/api.js) — /auth/logout is no longer server-exempt.
    const method = (opts.method || 'GET').toUpperCase();
    const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
    const csrfExempt = ['/auth/github', '/auth/test-login', '/s/', '/api/share/'].some(p => path.startsWith(p));
    if (mutating && !csrfExempt && this.csrf) opts.headers['X-CSRF-Token'] = this.csrf;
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
    else data = new Uint8Array(await res.arrayBuffer());
    return { status: res.status, ok: res.ok, data, headers: res.headers };
  }
}

function locOf(res) { return res.headers.get('location') || ''; }
function errQuery(loc) {
  const h = loc.split('#')[1] || loc.split('?')[1] || '';
  return Object.fromEntries(new URLSearchParams(h.split('?')[1] || h));
}

// No credential value may ever appear in a response body, a redirect target,
// or a Set-Cookie header.
function assertNoSecrets(res, label, secrets) {
  const loc = locOf(res);
  const sc = res.headers.getSetCookie ? res.headers.getSetCookie().join(' | ') : '';
  const bodyText = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || {});
  for (const s of secrets) {
    assert(!bodyText.includes(s) && !loc.includes(s) && !sc.includes(s),
      `${label}: no credential in response (${s.slice(0, 12)}…)`);
  }
}

async function boot(vars) {
  return unstable_dev('src/worker.js', { config: 'wrangler.jsonc', vars });
}

const BASE_VARS = {
  GITHUB_MOCK: '0',
  SHARE_TOKEN_SECRET: 'oauthflow-share-secret',
  SESSION_SECRET: 'oauthflow-session-secret',
  ADMIN_GITHUB_LOGINS: PROFILE.login,
  DEFAULT_QUOTA_BYTES: '2147483648',
  MAX_CHUNK_SIZE: '8388608',
};

async function main() {
  // Local D1 starts EMPTY on a fresh checkout (unstable_dev does not auto-run
  // migrations). Apply them once — idempotent, tracked in d1_migrations.
  const projectDir = new URL('..', import.meta.url).pathname;
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local', { cwd: projectDir, stdio: 'pipe' });
  } catch (e) {
    console.log('  ! local migration apply failed (continuing — DB may already be migrated):', e.message);
  }

  // ================= 1. Missing GITHUB_CLIENT_ID =========================
  section('[1] production, GITHUB_CLIENT_ID missing');
  {
    const w = await boot({ ...BASE_VARS, NODE_ENV: 'production', GITHUB_CLIENT_ID: '', GITHUB_CLIENT_SECRET: '' });
    try {
      const c = new Client(w);
      const h = await c.req('/api/health');
      assert(h.ok && h.data.ok, 'health ok');
      assert(h.data.clientIdConfigured === false && h.data.clientSecretConfigured === false && h.data.oauthConfigured === false,
        'health: clientIdConfigured=false, clientSecretConfigured=false, oauthConfigured=false', JSON.stringify(h.data));
      // Round 003: the anonymous health payload keeps every diagnostic
      // BOOLEAN but no longer discloses the string values (env / oauthBase /
      // expectedCallbackUrl) — those were a deployment fingerprint.
      assert(h.data.mock === false && h.data.env === undefined, 'health: mock=false; env string no longer disclosed anonymously');
      assert(h.data.callbackUrlConfigured === false && h.data.callbackMatchesExpected === true, 'health: callback derived from origin');
      assert(h.data.oauthBase === undefined && h.data.expectedCallbackUrl === undefined, 'health: oauth base / callback URL strings withheld anonymously');
      const s = await c.req('/auth/github');
      assert(s.status === 500 && s.data && s.data.error === 'oauth_client_id_missing',
        '/auth/github fails fast with oauth_client_id_missing', JSON.stringify(s.data));
      assert(!locOf(s), 'no redirect to GitHub when unconfigured');
      assert((s.data.detail || '').includes('GITHUB_CLIENT_ID'), 'error detail names the missing variable (no values)');
      assertNoSecrets(s, 'start', [CLIENT_SECRET, WRONG_SECRET]);
    } finally { await w.stop(); }
  }

  // ================= 2. Missing GITHUB_CLIENT_SECRET =====================
  section('[2] production, GITHUB_CLIENT_SECRET missing');
  {
    const w = await boot({ ...BASE_VARS, NODE_ENV: 'production', GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: '' });
    try {
      const c = new Client(w);
      const h = await c.req('/api/health');
      assert(h.data.clientIdConfigured === true && h.data.clientSecretConfigured === false && h.data.oauthConfigured === false,
        'health: client ID seen, client SECRET missing — the blind spot that hid this outage', JSON.stringify(h.data));
      const s = await c.req('/auth/github');
      assert(s.status === 500 && s.data && s.data.error === 'oauth_client_secret_missing',
        '/auth/github fails fast with oauth_client_secret_missing (never sends "undefined" to GitHub)', JSON.stringify(s.data));
      assert((s.data.detail || '').includes('wrangler secret put GITHUB_CLIENT_SECRET'), 'error detail gives the exact remedy');
      assertNoSecrets(s, 'start', [CLIENT_SECRET]);
    } finally { await w.stop(); }
  }

  // ================= 3. Incorrect callback URL ===========================
  section('[3] production, GITHUB_CALLBACK_URL on another host / malformed');
  {
    const w = await boot({
      ...BASE_VARS, NODE_ENV: 'production',
      GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: CLIENT_SECRET,
      GITHUB_CALLBACK_URL: 'https://attacker.example.com/auth/github/callback',
    });
    let w2;
    try {
      const c = new Client(w);
      const h = await c.req('/api/health');
      assert(h.data.callbackUrlConfigured === true && h.data.callbackMatchesExpected === false && h.data.callbackUrlValid === true,
        'health: callback configured but does NOT match expected production URL', JSON.stringify(h.data));
      // Round 003: the exact callback URL string is no longer disclosed to
      // anonymous callers — the mismatch BOOLEAN (above) carries the same
      // diagnostic without handing out the deployment's callback path.
      assert(h.data.expectedCallbackUrl === undefined, 'health: expected callback URL string withheld anonymously', h.data.expectedCallbackUrl);
      const s = await c.req('/auth/github');
      assert(s.status === 500 && s.data && s.data.error === 'oauth_callback_mismatch',
        '/auth/github refuses a cross-host callback (cookie could never survive)', JSON.stringify(s.data));
      assertNoSecrets(s, 'start', [CLIENT_SECRET]);

      w2 = await boot({
        ...BASE_VARS, NODE_ENV: 'development',
        GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: CLIENT_SECRET,
        GITHUB_CALLBACK_URL: 'not-a-url-at-all',
      });
      const c2 = new Client(w2);
      const s2 = await c2.req('/auth/github');
      assert(s2.status === 500 && s2.data && s2.data.error === 'oauth_callback_invalid',
        'malformed GITHUB_CALLBACK_URL rejected with oauth_callback_invalid', JSON.stringify(s2.data));
    } finally {
      await w.stop();
      if (w2) await w2.stop();
    }
  }

  // ================= 4-9. Full flow vs mock GitHub server ================
  section('[4-9] real OAuth flow against the local GitHub emulator (development mode)');
  const gh = createGithubEmulator({ acceptSecrets: [CLIENT_SECRET] });
  const base = await gh.listen();
  const w = await boot({
    ...BASE_VARS, NODE_ENV: 'development',
    GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: CLIENT_SECRET,
    GITHUB_API_BASE: base, GITHUB_OAUTH_BASE: base,
  });
  try {
    const c = new Client(w);
    const h = await c.req('/api/health');
    assert(h.data.oauthConfigured === true && h.data.clientIdConfigured === true && h.data.clientSecretConfigured === true,
      'health: both credentials configured', JSON.stringify(h.data));
    assert(h.data.callbackUrlConfigured === false && h.data.callbackMatchesExpected === true, 'health: derived callback matches origin');

    // --- start ---
    const start = await c.req('/auth/github?next=/dashboard');
    assert(start.status === 302, '/auth/github → 302 to GitHub authorize');
    const loc = locOf(start);
    const locUrl = new URL(loc, 'http://x');
    assert(locUrl.origin + locUrl.pathname === `${base}/login/oauth/authorize`, 'authorize URL points at the (mock) GitHub base', loc);
    assert(locUrl.searchParams.get('client_id') === CLIENT_ID, 'authorize carries client_id');
    assert((locUrl.searchParams.get('scope') || '').includes('repo'), 'authorize carries repo scope');
    const authorizeRedirectUri = locUrl.searchParams.get('redirect_uri');
    assert(!!authorizeRedirectUri, 'authorize carries redirect_uri');
    const st = locUrl.searchParams.get('state');
    assert(!!st && st.length >= 16, 'authorize carries a fresh state');
    assert(c.cookies.has('oauthctx'), 'oauthctx context cookie issued');
    const ctxVal = c.cookies.get('oauthctx');

    // --- 7. missing OAuth state cookie (fresh client: never started a flow,
    //        so it holds no oauthctx cookie at all) ---
    const fresh = new Client(w);
    const noCookie = await fresh.req(`/auth/github/callback?code=${gh.issuedCode}&state=${encodeURIComponent(st)}`);
    const nc = errQuery(locOf(noCookie));
    assert(noCookie.status === 302 && nc.error === 'oauth_state_missing',
      '[7] callback without oauthctx cookie → oauth_state_missing', `status ${noCookie.status} loc ${locOf(noCookie)}`);
    assert(gh.oauthCalls.length === 0, '[7] no token exchange attempted without a valid context');

    // --- missing code ---
    const noCode = await c.req(`/auth/github/callback?state=${encodeURIComponent(st)}`);
    assert(noCode.status === 302 && errQuery(locOf(noCode)).error === 'oauth_code_missing',
      'callback without ?code → oauth_code_missing', locOf(noCode));
    c.cookies.set('oauthctx', ctxVal);

    // --- 8. incorrect OAuth state ---
    const badState = await c.req(`/auth/github/callback?code=${gh.issuedCode}&state=tampered-state`);
    assert(badState.status === 302 && errQuery(locOf(badState)).error === 'oauth_state_mismatch',
      '[8] tampered state → oauth_state_mismatch', locOf(badState));
    assertNoSecrets(badState, 'state failure redirect', [CLIENT_SECRET, gh.issuedCode, TOKEN, ctxVal]);
    c.cookies.set('oauthctx', ctxVal);

    // --- 4/9. successful exchange + login + session ---
    const cb = await c.req(`/auth/github/callback?code=${gh.issuedCode}&state=${encodeURIComponent(st)}`);
    assert(cb.status === 302 && locOf(cb) === '/dashboard', '[9] valid callback redirects to ctx.next', locOf(cb));
    assert(gh.oauthCalls.length === 1, 'exactly one token-exchange call');
    const ex = gh.oauthCalls[0];
    assert(ex.method === 'POST' && /application\/x-www-form-urlencoded/.test(ex.contentType),
      '[4] token exchange is POST with form-encoded body', `${ex.method} ${ex.contentType}`);
    assert(ex.accept === 'application/json', '[4] token exchange sends Accept: application/json', ex.accept);
    assert(ex.body.client_id === CLIENT_ID && ex.body.client_secret === CLIENT_SECRET, '[4] exchange carries the correct client credentials');
    assert(ex.body.code === gh.issuedCode, '[4] exchange carries the issued code');
    assert(ex.body.redirect_uri === authorizeRedirectUri,
      '[4] exchange redirect_uri is byte-identical to the authorize redirect_uri', `${ex.body.redirect_uri} vs ${authorizeRedirectUri}`);
    assert(c.cookies.has('sid'), '[9] session cookie issued');
    const me = await c.req('/api/me');
    const meUser = me.data && me.data.user;
    assert(!!meUser && meUser.username === PROFILE.login, '[9] session established with the GitHub profile', JSON.stringify(me.data.user));
    assert(!!meUser && meUser.is_admin === true, '[9] admin gate auto-approved via ADMIN_GITHUB_LOGINS');
    assert(!!(me.data && me.data.csrf), '[9] csrf token issued for the session');

    // --- 6. invalid / already-used authorization code ---
    const start2 = await c.req('/auth/github?next=/dashboard');
    const st2 = new URL(locOf(start2), 'http://x').searchParams.get('state');
    const reuse = await c.req(`/auth/github/callback?code=${gh.issuedCode}&state=${encodeURIComponent(st2)}`);
    assert(reuse.status === 302 && errQuery(locOf(reuse)).error === 'oauth_code_invalid',
      '[6] reused authorization code → oauth_code_invalid', locOf(reuse));
    assert((errQuery(locOf(reuse)).reason || '').includes('bad_verification_code'),
      '[6] GitHub error code surfaced safely in reason', errQuery(locOf(reuse)).reason);
    assertNoSecrets(reuse, 'code failure redirect', [CLIENT_SECRET, TOKEN]);
    assert(gh.oauthCalls.length === 2, 'second exchange attempted exactly once');

    // --- logout cleans up ---
    const out = await c.req('/auth/logout', { method: 'POST' });
    assert(out.ok, 'logout ok');
  } finally {
    await w.stop();
    await gh.close();
  }

  // ================= 5. Invalid client credentials =======================
  section('[5] invalid client credentials at the token endpoint');
  {
    const gh2 = createGithubEmulator({ acceptSecrets: [CLIENT_SECRET] }); // only the CORRECT secret is accepted
    const base2 = await gh2.listen();
    const w = await boot({
      ...BASE_VARS, NODE_ENV: 'development',
      GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: WRONG_SECRET, // deployed worker holds the wrong secret
      GITHUB_API_BASE: base2, GITHUB_OAUTH_BASE: base2,
    });
    try {
      const c = new Client(w);
      const start = await c.req('/auth/github');
      assert(start.status === 302, 'start succeeds (config complete — the mismatch only shows at exchange time)');
      const st = new URL(locOf(start), 'http://x').searchParams.get('state');
      const cb = await c.req(`/auth/github/callback?code=${gh2.issuedCode}&state=${encodeURIComponent(st)}`);
      const q = errQuery(locOf(cb));
      assert(cb.status === 302 && q.error === 'oauth_client_credentials_invalid',
        '[5] wrong secret → oauth_client_credentials_invalid', locOf(cb));
      assert((q.reason || '').includes('incorrect_client_credentials'),
        '[5] GitHub error code captured safely', q.reason);
      assertNoSecrets(cb, 'credential failure redirect', [WRONG_SECRET, gh2.issuedCode, TOKEN]);
      assert(!c.cookies.has('sid'), '[5] no session created on failure');
    } finally {
      await w.stop();
      await gh2.close();
    }
  }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) console.log('Failures:\n  - ' + failures.join('\n  - '));
  process.exit(fail > 0 ? 1 : 0);
}

main().catch(e => { console.error('fatal:', e && e.stack || e); process.exit(2); });

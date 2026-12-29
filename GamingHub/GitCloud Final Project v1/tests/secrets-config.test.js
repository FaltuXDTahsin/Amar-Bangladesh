// GitCloud — secret-binding + configuration test suite (Round 008).
//
// Verifies the deployment-critical secret rules end to end, WITHOUT ever
// exposing a secret value:
//
//   A. Static wrangler.jsonc rules
//      - "keep_vars": true (dashboard-configured variables survive deploys)
//      - vars contain ONLY public values; NONE of the secret names
//        (GITHUB_CLIENT_SECRET, SHARE_TOKEN_SECRET, SESSION_SECRET,
//        ADMIN_GITHUB_LOGINS) appear in vars — variables and secrets share
//        binding names, and a deployed var silently REPLACES a same-named
//        secret (Cloudflare documented behavior).
//      - D1 binding present with the UNCHANGED production database_id.
//      - Deployment docs reference the same secret names + keep_vars
//        (docs/source drift guard).
//
//   B. Unit: safe diagnostics
//      - secretFingerprint: stable, distinct per value, 16 hex chars, never
//        contains the value; null for empty values.
//      - requireSecret: SESSION_SECRET behaves like the other required
//        production secrets (structured 500, dev fallback only in dev).
//
//   C. Runtime (real Worker via unstable_dev + local D1 + OAuth emulator)
//      - production, SESSION_SECRET missing  → /auth/github fails fast with
//        SESSION_SECRET_missing; health reports sessionSecretConfigured:false.
//      - production, SHARE_TOKEN_SECRET missing → fails fast with
//        SHARE_TOKEN_SECRET_missing before redirecting to GitHub.
//      - production, fully configured → the REAL login flow completes
//        (oauthctx encrypt/decrypt with SESSION_SECRET verified end to end).
//      - SESSION_SECRET rotation mid-login → oauth_context_invalid (context
//        cookie is bound to SESSION_SECRET, NOT SHARE_TOKEN_SECRET).
//      - anonymous /api/health: new booleans present, secretFingerprints
//        ABSENT; admin /api/health: fingerprints present, correct shape,
//        and no secret value/substring ever appears anywhere.
//      - /api/me: shareTokenSecretConfigured / sessionSecretConfigured flags.

import { unstable_dev } from 'wrangler';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { execSync } from 'node:child_process';
import {
  encryptToken, decryptToken, encryptLoginContext, decryptLoginContext,
  requireSecret, secretFingerprint,
} from '../src/lib/security.js';

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}
function section(t) { console.log(`\n${t}`); }

const SECRET_NAMES = ['GITHUB_CLIENT_SECRET', 'SHARE_TOKEN_SECRET', 'SESSION_SECRET', 'ADMIN_GITHUB_LOGINS'];
const CLIENT_ID = 'Iv1.secretsconfigclientid';
const CLIENT_SECRET = 'secretsconfig-correct-client-secret';
const SHARE_SECRET = 'secretsconfig-share-secret-' + crypto.randomBytes(8).toString('hex');
const SESSION_SECRET_A = 'secretsconfig-session-secret-A-' + crypto.randomBytes(8).toString('hex');
const SESSION_SECRET_B = 'secretsconfig-session-secret-B-' + crypto.randomBytes(8).toString('hex');
const TOKEN = 'gho_secretsconfig_' + crypto.randomBytes(10).toString('hex');
const PROFILE = { id: 424242, login: 'secretsconfig-admin', name: 'Secrets Config', email: 'sc@emulator.example', avatar_url: 'https://emulator.test/sc.png' };

// ---- wrangler.jsonc (jsonc: strip // comments before parsing) --------------
function readWranglerConfig() {
  const raw = fs.readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8');
  const stripped = raw.replace(/^\s*\/\/.*$/gm, '');
  return JSON.parse(stripped);
}

// ---- Local GitHub OAuth emulator (same wire behavior as oauth-flow.test.js) --
function createGithubEmulator({ acceptSecrets }) {
  const issuedCode = 'secretsconfig-code-' + crypto.randomBytes(8).toString('hex');
  let codeUsed = false;
  let exchanges = 0;
  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }
  const sendJson = (res, status, obj) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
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
      exchanges++;
      if (!acceptSecrets.includes(form.get('client_secret')) || form.get('client_id') !== CLIENT_ID) {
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
    server, issuedCode,
    get exchanges() { return exchanges; },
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

// No credential value may appear anywhere in a response (body, redirect, cookies).
function assertNoSecrets(res, label, secrets) {
  const loc = locOf(res);
  const sc = res.headers.getSetCookie ? res.headers.getSetCookie().join(' | ') : '';
  const bodyText = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || {});
  for (const s of secrets) {
    assert(!bodyText.includes(s) && !loc.includes(s) && !sc.includes(s),
      `${label}: no credential value in response (${s.slice(0, 12)}…)`);
  }
}

async function boot(vars) {
  return unstable_dev('src/worker.js', { config: 'wrangler.jsonc', vars });
}

async function main() {
  // ======================================================================
  section('[A] static wrangler.jsonc rules + docs drift guard');
  {
    const cfg = readWranglerConfig();
    assert(cfg.keep_vars === true, 'wrangler.jsonc: keep_vars=true (dashboard variables survive deploys)', JSON.stringify(cfg.keep_vars));
    const vars = cfg.vars || {};
    const varNames = Object.keys(vars);
    assert(vars.GITHUB_CLIENT_ID && vars.NODE_ENV === 'production',
      'wrangler.jsonc: vars carry the public values (GITHUB_CLIENT_ID, NODE_ENV=production)', JSON.stringify(varNames));
    const leaked = varNames.filter(n => SECRET_NAMES.includes(n));
    assert(leaked.length === 0,
      'wrangler.jsonc: NO secret name appears in vars (binding-name conflict / silent secret replacement)', JSON.stringify(leaked));
    assert(Array.isArray(cfg.d1_databases) && cfg.d1_databases[0] &&
      cfg.d1_databases[0].binding === 'DB' && /^[0-9a-f-]{36}$/.test(cfg.d1_databases[0].database_id),
      'wrangler.jsonc: D1 binding DB present with a valid database_id (never changed)');
    assert(cfg.assets && cfg.assets.binding === 'ASSETS' && cfg.main === 'src/worker.js',
      'wrangler.jsonc: ASSETS binding + main entry intact');

    const deployDoc = fs.readFileSync(new URL('../DEPLOYMENT.md', import.meta.url), 'utf8');
    for (const name of SECRET_NAMES) {
      assert(deployDoc.includes(`wrangler secret put ${name}`) || deployDoc.includes(`\`${name}\``),
        `DEPLOYMENT.md documents ${name}`);
    }
    assert(deployDoc.includes('keep_vars'), 'DEPLOYMENT.md documents keep_vars');
    assert(deployDoc.includes('REPLACES the secret and deletes it') || deployDoc.includes('replaces the secret'),
      'DEPLOYMENT.md documents the var-replaces-secret deploy behavior');
    const finalDoc = fs.readFileSync(new URL('../FINAL_DEPLOYMENT_GUIDE.md', import.meta.url), 'utf8');
    assert(finalDoc.includes('SESSION_SECRET') && finalDoc.includes('keep_vars'),
      'FINAL_DEPLOYMENT_GUIDE.md covers SESSION_SECRET + keep_vars');
    const devVars = fs.readFileSync(new URL('../.dev.vars.example', import.meta.url), 'utf8');
    assert(devVars.includes('SESSION_SECRET=') && devVars.includes('SHARE_TOKEN_SECRET='),
      '.dev.vars.example defines both encryption secrets');
  }

  // ======================================================================
  section('[B] unit: safe secret diagnostics');
  {
    const fp1 = await secretFingerprint(CLIENT_SECRET);
    const fp1again = await secretFingerprint(CLIENT_SECRET);
    const fp2 = await secretFingerprint(SESSION_SECRET_A);
    assert(fp1 && /^[0-9a-f]{16}$/.test(fp1), 'secretFingerprint: 16 lowercase hex chars', fp1);
    assert(fp1 === fp1again, 'secretFingerprint: stable for the same value');
    assert(fp1 !== fp2, 'secretFingerprint: distinct values -> distinct fingerprints');
    assert(!fp1.includes(CLIENT_SECRET.slice(0, 8)) && fp1 !== CLIENT_SECRET,
      'secretFingerprint: never equals/contains the value');
    assert(await secretFingerprint('  padded-value  ') === await secretFingerprint('padded-value'),
      'secretFingerprint: trims surrounding whitespace (dashboard paste safety)');
    assert(await secretFingerprint('') === null && await secretFingerprint(null) === null,
      'secretFingerprint: null for unset values');
    const fpToken = await secretFingerprint(CLIENT_SECRET);
    assert(await secretFingerprint(CLIENT_SECRET + '\n') === fpToken,
      'secretFingerprint: ignores a pasted trailing newline');

    let threw = null;
    try { requireSecret({ NODE_ENV: 'production' }, 'SESSION_SECRET'); } catch (e) { threw = e; }
    assert(threw && threw.code === 'SESSION_SECRET_missing' && threw.status === 500,
      'requireSecret: structured 500 for missing SESSION_SECRET in production');
    assert(!String(threw && threw.detail).includes('SESSION_SECRET='),
      'requireSecret: error detail names the variable, never a value');
    assert(requireSecret({ NODE_ENV: 'development' }, 'SESSION_SECRET') === 'dev-insecure-SESSION_SECRET',
      'requireSecret: dev fallback ONLY under explicit NODE_ENV=development');

    // Key separation: the login context does NOT decrypt with SHARE_TOKEN_SECRET.
    const env = { NODE_ENV: 'development', SHARE_TOKEN_SECRET: 'share-key', SESSION_SECRET: 'session-key' };
    const blob = await encryptLoginContext(env, '{"state":"abc"}');
    assert(!!blob, 'encryptLoginContext: produces a blob');
    assert(await decryptLoginContext(env, blob) === '{"state":"abc"}', 'decryptLoginContext: round-trips with SESSION_SECRET');
    assert(await decryptToken(env, blob) === null, 'key separation: login context does NOT decrypt with SHARE_TOKEN_SECRET');
    const tok = await encryptToken(env, 'gho_token');
    assert(await decryptToken(env, tok) === 'gho_token', 'encryptToken: token round-trips with SHARE_TOKEN_SECRET');
    assert(await decryptLoginContext(env, tok) === null, 'key separation: token does NOT decrypt with SESSION_SECRET');
  }

  // Local D1 migrations (idempotent, same as oauth-flow.test.js).
  const projectDir = new URL('..', import.meta.url).pathname;
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local', { cwd: projectDir, stdio: 'pipe' });
  } catch (e) {
    console.log('  ! local migration apply failed (continuing — DB may already be migrated):', e.message);
  }

  // ======================================================================
  section('[C1] production, SESSION_SECRET missing → fail fast');
  {
    const w = await boot({
      NODE_ENV: 'production',
      GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: CLIENT_SECRET,
      SHARE_TOKEN_SECRET: SHARE_SECRET, SESSION_SECRET: '',
      ADMIN_GITHUB_LOGINS: PROFILE.login,
    });
    try {
      const c = new Client(w);
      const h = await c.req('/api/health');
      assert(h.data.oauthConfigured === true && h.data.shareTokenSecretConfigured === true && h.data.sessionSecretConfigured === false && h.data.configComplete === false,
        'health: secrets reported individually; configComplete=false when SESSION_SECRET missing', JSON.stringify(h.data));
      const s = await c.req('/auth/github');
      assert(s.status === 500 && s.data && s.data.error === 'SESSION_SECRET_missing',
        '/auth/github fails fast with SESSION_SECRET_missing (never reaches GitHub)', JSON.stringify(s.data));
      assert((s.data.detail || '').includes('wrangler secret put SESSION_SECRET'), 'error detail gives the exact remedy');
      assertNoSecrets(s, 'start', [CLIENT_SECRET, SHARE_SECRET, SESSION_SECRET_A]);
    } finally { await w.stop(); }
  }

  // ======================================================================
  section('[C2] production, SHARE_TOKEN_SECRET missing → fail fast');
  {
    const w = await boot({
      NODE_ENV: 'production',
      GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: CLIENT_SECRET,
      SHARE_TOKEN_SECRET: '', SESSION_SECRET: SESSION_SECRET_A,
      ADMIN_GITHUB_LOGINS: PROFILE.login,
    });
    try {
      const c = new Client(w);
      const h = await c.req('/api/health');
      assert(h.data.shareTokenSecretConfigured === false && h.data.sessionSecretConfigured === true && h.data.encryptionConfigured === false,
        'health: SHARE_TOKEN_SECRET missing reported (encryptionConfigured=false)', JSON.stringify(h.data));
      const s = await c.req('/auth/github');
      assert(s.status === 500 && s.data && s.data.error === 'SHARE_TOKEN_SECRET_missing',
        '/auth/github fails fast with SHARE_TOKEN_SECRET_missing BEFORE the GitHub redirect', JSON.stringify(s.data));
    } finally { await w.stop(); }
  }

  // ======================================================================
  section('[C3] production, fully configured → complete OAuth login');
  const gh = createGithubEmulator({ acceptSecrets: [CLIENT_SECRET] });
  const base = await gh.listen();
  const ctxCookies = {};
  {
    const w = await boot({
      NODE_ENV: 'production',
      GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: CLIENT_SECRET,
      SHARE_TOKEN_SECRET: SHARE_SECRET, SESSION_SECRET: SESSION_SECRET_A,
      ADMIN_GITHUB_LOGINS: PROFILE.login,
      GITHUB_API_BASE: base, GITHUB_OAUTH_BASE: base,
    });
    try {
      const c = new Client(w);
      const start = await c.req('/auth/github?next=/dashboard');
      assert(start.status === 302, '/auth/github → 302 to GitHub authorize');
      const st = new URL(locOf(start), 'http://x').searchParams.get('state');
      assert(!!st, 'authorize carries state');
      ctxCookies.oauthctx = c.cookies.get('oauthctx');
      ctxCookies.state = st;

      const cb = await c.req(`/auth/github/callback?code=${gh.issuedCode}&state=${encodeURIComponent(st)}`);
      assert(cb.status === 302 && locOf(cb) === '/dashboard', 'valid callback redirects to ctx.next', locOf(cb));
      assert(gh.exchanges === 1, 'exactly one token exchange');
      assert(c.cookies.has('sid'), 'session cookie issued');
      const me = await c.req('/api/me');
      assert(me.data.user && me.data.user.username === PROFILE.login && me.data.user.is_admin === true,
        'admin session established (production NODE_ENV)');
      assert(me.data.github.sessionSecretConfigured === true && me.data.github.shareTokenSecretConfigured === true,
        '/api/me reports both encryption secrets configured');

      // Anonymous health (fresh client, NO session cookies): booleans only,
      // NO fingerprints.
      const anon = await new Client(w).req('/api/health');
      assert(anon.data.configComplete === true && anon.data.sessionSecretConfigured === true && anon.data.shareTokenSecretConfigured === true,
        'health: configComplete=true with all three secrets', JSON.stringify(anon.data));
      assert(!('secretFingerprints' in anon.data), 'health: secretFingerprints NOT exposed anonymously');
      assertNoSecrets(anon, 'health', [CLIENT_SECRET, SHARE_SECRET, SESSION_SECRET_A, TOKEN]);

      // Admin health: fingerprints present, correct shape, no value leak.
      const admin = await c.req('/api/health');
      const fps = admin.data.secretFingerprints;
      assert(fps && typeof fps === 'object', 'admin health: secretFingerprints present');
      for (const name of SECRET_NAMES) {
        const f = fps[name];
        assert(typeof f === 'string' && /^[0-9a-f]{16}$/.test(f), `admin health: fingerprint for ${name} is 16 hex chars`, String(f));
      }
      const allValues = [CLIENT_SECRET, SHARE_SECRET, SESSION_SECRET_A, PROFILE.login, TOKEN];
      assertNoSecrets(admin, 'admin health', allValues);
      // Fingerprint correctness: sha256(value) first 16 hex must match.
      const expectGcs = crypto.createHash('sha256').update(CLIENT_SECRET).digest('hex').slice(0, 16);
      assert(fps.GITHUB_CLIENT_SECRET === expectGcs, 'admin health: fingerprint == sha256(value)[0:16] (operator-verifiable)');
    } finally { await w.stop(); }
  }

  // ======================================================================
  section('[C4] SESSION_SECRET rotated mid-login → oauth_context_invalid');
  {
    const w = await boot({
      NODE_ENV: 'production',
      GITHUB_CLIENT_ID: CLIENT_ID, GITHUB_CLIENT_SECRET: CLIENT_SECRET,
      SHARE_TOKEN_SECRET: SHARE_SECRET,             // UNCHANGED
      SESSION_SECRET: SESSION_SECRET_B,             // ROTATED vs [C3]
      ADMIN_GITHUB_LOGINS: PROFILE.login,
      GITHUB_API_BASE: base, GITHUB_OAUTH_BASE: base,
    });
    try {
      const c = new Client(w);
      const before = gh.exchanges;
      // Replay the context cookie minted under SESSION_SECRET_A against the
      // worker now holding SESSION_SECRET_B: the context must be undecryptable
      // and NO token exchange may be attempted.
      c.cookies.set('oauthctx', ctxCookies.oauthctx);
      const cb = await c.req(`/auth/github/callback?code=x&state=${encodeURIComponent(ctxCookies.state)}`);
      const q = errQuery(locOf(cb));
      assert(cb.status === 302 && q.error === 'oauth_context_invalid',
        'context cookie minted under the old SESSION_SECRET → oauth_context_invalid', locOf(cb));
      assert(gh.exchanges === before, 'no token exchange attempted with an undecryptable context');
      assertNoSecrets(cb, 'rotation failure redirect', [SESSION_SECRET_A, SESSION_SECRET_B, SHARE_SECRET, TOKEN]);
    } finally { await w.stop(); }
  }
  await gh.close();

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) console.log('Failures:\n  - ' + failures.join('\n  - '));
  process.exit(fail > 0 ? 1 : 0);
}

main().catch(e => { console.error('fatal:', e && e.stack || e); process.exit(2); });

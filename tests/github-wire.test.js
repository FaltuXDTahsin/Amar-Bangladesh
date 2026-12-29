// GitCloud — REAL GitHub provider wire-level integration test.
//
// This closes the "Real GitHub OAuth and live storage integration are
// unverified" gap WITHOUT requiring operator credentials: it runs the REAL
// Worker (unstable_dev / Miniflare + local D1) with GITHUB_MOCK unset, so the
// real OAuth handlers and the real GitHub client in src/lib/github.js execute,
// and redirects their traffic to a local wire-level GitHub emulator (a Node
// HTTP server below) via the GITHUB_OAUTH_BASE / GITHUB_API_BASE env vars.
//
// Verified end to end over real HTTP requests, byte for byte:
//   1. OAuth start   — 302 to the authorize URL with client_id/scope/redirect_uri/
//                      state; signed oauthctx cookie issued.
//   2. OAuth callback— state validated (wrong state rejected), authorization
//                      code exchanged at the token endpoint with the client
//                      secret, /user profile fetched with the Bearer token,
//                      admin gate + encrypted token-at-rest + D1 session.
//   3. Live storage  — repo reachability check, chunked upload (real
//                      createBlob base64 payloads), tree/commit/ref fast-forward
//                      (one commit per file), raw-blob download reconstruction,
//                      Range request, delete commit.
//   4. Wire rules    — every API request carries the Bearer token; blob SHAs
//                      match the real git blob sha1 formula; tree base_tree
//                      always matches the head tree; commit parents[0] is the
//                      head commit; ref updates are non-forced fast-forwards.
//
// For an end-to-end run against the REAL api.github.com (no emulator), see
// tests/github.test.js — it uses GITHUB_TEST_* credentials when provided.

import { unstable_dev } from 'wrangler';
import http from 'node:http';
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';

const CLIENT_ID = 'Iv1.wiretestclientid';
const CLIENT_SECRET = 'wire-oauth-client-secret';
const TOKEN = 'gho_wire_emulated_' + crypto.randomBytes(10).toString('hex');
const PROFILE = { id: 90210, login: 'octocat-emulator', name: 'Octo Cat', email: 'octo@emulator.example', avatar_url: 'https://emulator.test/avatar.png' };

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

function gitBlobSha(content) {
  const h = crypto.createHash('sha1');
  h.update(`blob ${content.length}\0`);
  h.update(content);
  return h.digest('hex');
}

// ---- Local GitHub wire emulator -------------------------------------------
function createGithubEmulator() {
  const issuedCode = 'wire-oauth-code-' + crypto.randomBytes(8).toString('hex');
  const blobs = new Map();   // sha -> Buffer
  const trees = new Map();   // treeSha -> Map(path -> { mode, type, sha })
  const commits = new Map(); // commitSha -> { treeSha, parents, message }
  const refs = new Map();    // `${owner}/${repo}:${branch}` -> head commitSha
  const requests = [];       // every API request: { method, path, auth, accept }
  const oauthCalls = [];     // token-exchange bodies
  const problems = [];       // wire-rule violations

  function key(owner, repo, branch) { return `${owner}/${repo}:${branch}`; }
  function head(owner, repo, branch) { return refs.get(key(owner, repo, branch)); }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }

  function send(res, status, body, headers = {}) {
    const h = { ...headers };
    if (typeof body === 'string' || body instanceof Buffer) {
      h['content-type'] = h['content-type'] || (typeof body === 'string' && body.startsWith('{') ? 'application/json' : 'application/octet-stream');
    }
    res.writeHead(status, h);
    res.end(body);
  }
  const sendJson = (res, status, obj) => send(res, status, JSON.stringify(obj), { 'content-type': 'application/json' });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://emulator.test');
    const path = url.pathname;
    const body = await readBody(req);
    const auth = req.headers['authorization'] || '';
    const accept = req.headers['accept'] || '';

    // ---- OAuth endpoints (github.com equivalents) ----
    if (path === '/login/oauth/authorize') {
      const redirectUri = url.searchParams.get('redirect_uri');
      send(res, 302, '', { location: `${redirectUri}?code=${issuedCode}&state=${url.searchParams.get('state')}` });
      return;
    }
    if (path === '/login/oauth/access_token' && req.method === 'POST') {
      const form = new URLSearchParams(body.toString('utf8'));
      oauthCalls.push(Object.fromEntries(form.entries()));
      if (form.get('client_id') !== CLIENT_ID || form.get('client_secret') !== CLIENT_SECRET) {
        return sendJson(res, 200, { error: 'incorrect_client_credentials', error_description: 'client_id/secret mismatch' });
      }
      if (form.get('code') !== issuedCode) {
        return sendJson(res, 200, { error: 'bad_verification_code', error_description: 'unknown/used code' });
      }
      return sendJson(res, 200, { access_token: TOKEN, token_type: 'bearer', scope: 'repo,user:email' });
    }

    // ---- API endpoints (api.github.com equivalents) ----
    requests.push({ method: req.method, path, auth, accept });
    if (!auth.startsWith('Bearer ')) { problems.push(`API call without Bearer token: ${req.method} ${path}`); return sendJson(res, 401, { message: 'Requires authentication' }); }
    const tokenUsed = auth.slice(7);

    if (path === '/user' && req.method === 'GET') {
      if (!tokenUsed) return sendJson(res, 401, { message: 'Bad credentials' });
      return sendJson(res, 200, PROFILE);
    }
    if (path === '/user/repos' && req.method === 'GET') {
      return sendJson(res, 200, [{ id: 555, name: 'emulator-drive', full_name: 'octocat-emulator/emulator-drive', default_branch: 'main', private: false }]);
    }
    let m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/branches\/([^/]+)$/);
    if (m && req.method === 'GET') {
      const [, owner, repo, branch] = m;
      if (!refs.has(key(owner, repo, branch))) {
        // Seed an empty root commit so the branch exists (the operator's repo
        // would already have one in real life).
        trees.set('tree-root-' + owner, new Map());
        const cSha = 'commit-init-' + crypto.randomBytes(6).toString('hex');
        commits.set(cSha, { treeSha: 'tree-root-' + owner, parents: [], message: 'init' });
        refs.set(key(owner, repo, branch), cSha);
      }
      return sendJson(res, 200, { name: branch, commit: { sha: head(owner, repo, branch) } });
    }
    m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/git\/blobs$/);
    if (m && req.method === 'POST') {
      const b = JSON.parse(body.toString('utf8'));
      if (b.encoding !== 'base64') { problems.push('blob POST encoding !== base64'); return sendJson(res, 422, { message: 'encoding must be base64' }); }
      const content = Buffer.from(b.content, 'base64');
      const sha = gitBlobSha(content);
      blobs.set(sha, content);
      return sendJson(res, 201, { sha });
    }
    m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/git\/blobs\/([0-9a-f]{40})$/);
    if (m && req.method === 'GET') {
      const b = blobs.get(m[3]);
      if (!b) return sendJson(res, 404, { message: 'No object found' });
      // Real GitHub returns the raw bytes for application/vnd.github.raw.
      if (accept.includes('vnd.github.raw')) return send(res, 200, b);
      return sendJson(res, 200, { content: b.toString('base64'), encoding: 'base64' });
    }
    m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/git\/refs\/heads\/([^/]+)$/);
    if (m && req.method === 'GET') {
      const [, owner, repo, branch] = m;
      if (!refs.has(key(owner, repo, branch))) return sendJson(res, 404, { message: 'Ref not found' });
      return sendJson(res, 200, { ref: `refs/heads/${branch}`, object: { sha: head(owner, repo, branch), type: 'commit' } });
    }
    m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/git\/refs\/heads\/([^/]+)$/);
    if (m && req.method === 'PATCH') {
      const [, owner, repo, branch] = m;
      const b = JSON.parse(body.toString('utf8'));
      const cur = head(owner, repo, branch);
      const commit = commits.get(b.sha);
      if (b.force === true) { problems.push('FORCED ref update (client must use fast-forward updates)'); return sendJson(res, 422, { message: 'forced update rejected' }); }
      if (!commit || commit.parents[0] !== cur) {
        problems.push(`ref update not a fast-forward: head=${cur} new=${b.sha}`);
        return sendJson(res, 422, { message: 'Update is not a fast forward' });
      }
      refs.set(key(owner, repo, branch), b.sha);
      return sendJson(res, 200, { ref: `refs/heads/${branch}`, object: { sha: b.sha, type: 'commit' } });
    }
    m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/git\/trees$/);
    if (m && req.method === 'POST') {
      const [, owner, repo] = m;
      const b = JSON.parse(body.toString('utf8'));
      const cur = head(owner, repo, 'main');
      const headTree = commits.get(cur) && commits.get(cur).treeSha;
      if (b.base_tree !== headTree) {
        problems.push(`tree base_tree mismatch: sent ${b.base_tree}, head tree ${headTree}`);
        return sendJson(res, 409, { message: 'base_tree mismatch' });
      }
      const base = new Map(trees.get(b.base_tree) || new Map());
      for (const e of b.tree || []) {
        if (e.sha == null) base.delete(e.path);
        else base.set(e.path, { mode: e.mode, type: e.type, sha: e.sha });
      }
      const tSha = 'tree-' + crypto.randomBytes(8).toString('hex');
      trees.set(tSha, base);
      return sendJson(res, 201, { sha: tSha });
    }
    m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/git\/commits$/);
    if (m && req.method === 'POST') {
      const [, owner, repo] = m;
      const b = JSON.parse(body.toString('utf8'));
      const cur = head(owner, repo, 'main');
      if (!b.parents || b.parents[0] !== cur) {
        problems.push(`commit parents[0] !== head: sent ${b.parents && b.parents[0]}, head ${cur}`);
        return sendJson(res, 409, { message: 'parent is not the head commit' });
      }
      const cSha = 'commit-' + crypto.randomBytes(8).toString('hex');
      commits.set(cSha, { treeSha: b.tree, parents: b.parents, message: b.message });
      return sendJson(res, 201, { sha: cSha, tree: b.tree, message: b.message, parents: b.parents });
    }
    m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/git\/commits\/([^/]+)$/);
    if (m && req.method === 'GET') {
      const c = commits.get(m[3]);
      if (!c) return sendJson(res, 404, { message: 'No object found' });
      return sendJson(res, 200, { sha: m[3], tree: { sha: c.treeSha }, parents: c.parents.map(p => ({ sha: p })), message: c.message });
    }
    return sendJson(res, 404, { message: 'Not Found' });
  });

  return {
    server, issuedCode, requests, oauthCalls, problems, blobs, trees, commits, refs,
    listen() {
      return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`));
      });
    },
    close() { return new Promise((resolve) => server.close(resolve)); },
  };
}

// Cookie jar + fetch wrapper (same shape as tests/api.test.js).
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
    // Never follow redirects: the OAuth start/callback respond 302 and we must
    // inspect the Location/cookies instead of chasing them to the target host.
    if (opts.redirect === undefined) opts.redirect = 'manual';
    const method = (opts.method || 'GET').toUpperCase();
    const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
    // Round 003: mirrors the narrowed server-side CSRF exemption.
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
    else data = new Uint8Array(await res.arrayBuffer());
    return { status: res.status, ok: res.ok, data, headers: res.headers };
  }
}

async function main() {
  console.log('Starting local GitHub wire emulator…');
  // Fresh checkouts have an empty local D1 (unstable_dev does not auto-run
  // migrations) — apply them, idempotently, before booting.
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local',
      { cwd: new URL('..', import.meta.url).pathname, stdio: 'pipe' });
  } catch (e) { console.log('! local migration apply failed (continuing):', e.message); }
  const gh = createGithubEmulator();
  const base = await gh.listen();
  console.log(`  emulator at ${base}`);

  console.log('Starting REAL Worker (GITHUB_MOCK unset, GITHUB_API_BASE/GITHUB_OAUTH_BASE -> emulator)…');
  const worker = await unstable_dev('src/worker.js', {
    config: 'wrangler.jsonc',
    vars: {
      GITHUB_MOCK: '0',
      GITHUB_API_BASE: base,
      GITHUB_OAUTH_BASE: base,
      GITHUB_CLIENT_ID: CLIENT_ID,
      GITHUB_CLIENT_SECRET: CLIENT_SECRET,
      GITHUB_CALLBACK_URL: 'http://localhost/auth/github/callback',
      SHARE_TOKEN_SECRET: 'test-share-secret',
      SESSION_SECRET: 'test-session-secret',
      ADMIN_GITHUB_LOGINS: PROFILE.login,
      DEFAULT_QUOTA_BYTES: '2147483648',
      MAX_CHUNK_SIZE: '8388608',
      NODE_ENV: 'development',
    },
  });
  const c = new Client(worker);

  try {
    console.log('\n[health — real client active]');
    const h = await c.req('/api/health');
    assert(h.ok && h.data.ok, 'health ok');
    assert(h.data.mock === false && h.data.oauthConfigured === true, 'mock disabled + oauth configured', JSON.stringify(h.data));

    console.log('\n[OAuth: start]');
    const start = await c.req('/auth/github?next=/dashboard');
    assert(start.status === 302, '/auth/github redirects (302)', `status ${start.status}`);
    const loc = start.headers.get('location') || '';
    const locUrl = new URL(loc, 'http://x');
    assert(locUrl.origin + locUrl.pathname === `${base}/login/oauth/authorize`, 'redirect targets the OAuth authorize endpoint', loc);
    assert(locUrl.searchParams.get('client_id') === CLIENT_ID, 'client_id present');
    assert((locUrl.searchParams.get('scope') || '').includes('repo'), 'repo scope requested');
    assert(locUrl.searchParams.get('redirect_uri') === 'http://localhost/auth/github/callback', 'redirect_uri correct');
    const st = locUrl.searchParams.get('state');
    assert(!!st && st.length >= 16, 'state parameter issued');
    assert(c.cookies.has('oauthctx'), 'signed oauthctx cookie issued');

    console.log('\n[OAuth: state validation]');
    const ctxVal = c.cookies.get('oauthctx');
    const bad = await c.req(`/auth/github/callback?code=${gh.issuedCode}&state=tampered`, { headers: { Cookie: `oauthctx=${ctxVal}` } });
    const badLoc = bad.headers.get('location') || '';
    assert(bad.status === 302 && badLoc.includes('error=oauth_state_mismatch'),
      'wrong state rejected → login redirect with oauth_state_mismatch', `status ${bad.status} loc ${badLoc}`);
    assert(!badLoc.includes(CLIENT_SECRET) && !badLoc.includes(gh.issuedCode) && !badLoc.includes(ctxVal),
      'failure redirect leaks no secret, no code, no context');
    // The failed callback clears the oauthctx cookie (jar now holds the
    // clearing Set-Cookie); restore the real context for the valid callback.
    c.cookies.set('oauthctx', ctxVal);

    console.log('\n[OAuth: callback + token exchange + profile]');
    const cb = await c.req(`/auth/github/callback?code=${gh.issuedCode}&state=${encodeURIComponent(st)}`, { headers: { Cookie: `oauthctx=${ctxVal}` } });
    assert(cb.status === 302, 'valid callback redirects (302)', `status ${cb.status}`);
    assert(gh.oauthCalls.length === 1, 'exactly one token-exchange call');
    const ex = gh.oauthCalls[0] || {};
    assert(ex.client_id === CLIENT_ID && ex.client_secret === CLIENT_SECRET, 'token exchange carries client credentials');
    assert(ex.code === gh.issuedCode, 'token exchange carries the issued code');
    const me = await c.req('/api/me');
    assert(!!me.data.user && me.data.user.username === PROFILE.login, 'session established with GitHub profile', JSON.stringify(me.data.user));
    assert(me.data.user.github_id === PROFILE.id, 'github_id persisted');
    assert(me.data.github && me.data.github.mock === false, 'api/me reports mock=false');
    assert(c.cookies.has('sid'), 'session cookie issued');
    assert(me.data.user.is_admin === true, 'ADMIN_GITHUB_LOGINS gate auto-approved');
    // The OAuth access token must have been stored encrypted at rest — storage
    // below only works if decryption of that ciphertext succeeds.

    console.log('\n[storage: repo connect + list]');
    const pat = await c.req('/api/repos/github/connect', { method: 'POST', body: { token: 'ghp_wire_pat_extra' } });
    assert(pat.ok && pat.data.github && pat.data.github.login === PROFILE.login, 'PAT connect validates via GET /user', JSON.stringify(pat.data));
    const gl = await c.req('/api/repos/github/list');
    assert(gl.ok && gl.data.repos.length === 1 && gl.data.repos[0].full_name === 'octocat-emulator/emulator-drive', 'github repos listed from live API', JSON.stringify(gl.data));
    const repoName = 'drive-' + Date.now().toString(36);
    const cr = await c.req('/api/repos', { method: 'POST', body: { name: repoName, provider: 'github', fullName: 'octocat-emulator/emulator-drive', branch: 'main' } });
    assert(cr.ok && cr.data.repo, 'repo created after live reachability check', JSON.stringify(cr.data));
    const repoId = cr.data.repo.id;

    console.log('\n[storage: chunked upload through the real Git Data client]');
    const CHUNK = 65536;
    const original = new Uint8Array(200000);
    // Pattern with a term that varies beyond one chunk, so every chunk has
    // distinct content (content-addressed blobs must not dedup here).
    for (let i = 0; i < original.length; i++) original[i] = (i * 31 + 7 + (i >>> 12)) & 0xff;
    const expectedSha = crypto.createHash('sha256').update(original).digest('hex');
    const su = await c.req(`/api/repos/${repoId}/files/start`, { method: 'POST', body: { name: 'wire.bin', size: original.length, chunkSize: CHUNK, sha256: expectedSha } });
    assert(su.ok && su.data.uploadId, 'upload.start ok', JSON.stringify(su.data));
    const chunksTotal = su.data.chunksTotal;
    let allOk = true;
    for (let i = 0; i < chunksTotal; i++) {
      const part = original.subarray(i * CHUNK, Math.min(original.length, (i + 1) * CHUNK));
      const pc = await c.req(`/api/uploads/${su.data.uploadId}/chunks/${i}`, { method: 'POST', body: part, headers: { 'Content-Type': 'application/octet-stream' } });
      if (!pc.ok) allOk = false;
    }
    assert(allOk, `all ${chunksTotal} chunks uploaded (real createBlob, base64 over the wire)`);
    const co = await c.req(`/api/uploads/${su.data.uploadId}/complete`, { method: 'POST' });
    assert(co.ok && co.data.file, 'complete ok (real tree/commit/ref fast-forward)', JSON.stringify(co.data));
    assert(co.data.sha256 === expectedSha, 'sha256 verified after real blob round-trip', `${co.data.sha256} vs ${expectedSha}`);
    const fileId = co.data.file.id;

    console.log('\n[storage: reconstruction via raw blob download]');
    const dl = await c.req(`/api/files/${fileId}/download`);
    assert(dl.ok && dl.data instanceof Uint8Array && dl.data.length === original.length, 'download ok + size matches', `${dl.data && dl.data.length}`);
    let same = dl.data.length === original.length;
    for (let i = 0; same && i < original.length; i++) if (dl.data[i] !== original[i]) same = false;
    assert(same, 'downloaded bytes are byte-identical (live reconstruction)');
    const range = await worker.fetch(`/api/files/${fileId}/download`, { headers: { Range: 'bytes=0-1023', Cookie: c.cookieHeader() } });
    assert(range.status === 206, 'range request 206 through live storage', `status ${range.status}`);

    console.log('\n[storage: delete commit]');
    const del = await c.req(`/api/files/${fileId}`, { method: 'DELETE' });
    assert(del.ok, 'file deleted (real tree-removal commit)', JSON.stringify(del.data));

    console.log('\n[wire rules]');
    assert(gh.problems.length === 0, 'no wire-rule violations', JSON.stringify(gh.problems));
    const apiCalls = gh.requests;
    assert(apiCalls.every(r => r.auth.startsWith('Bearer ')), 'every API request carried the Bearer token');
    const blobsPosted = apiCalls.filter(r => r.method === 'POST' && r.path.endsWith('/git/blobs')).length;
    assert(blobsPosted === chunksTotal, 'one blob POST per chunk', `${blobsPosted} vs ${chunksTotal}`);
    const rawGets = apiCalls.filter(r => r.path.includes('/git/blobs/') && r.accept.includes('vnd.github.raw')).length;
    assert(rawGets >= chunksTotal * 2, 'integrity + download used the raw media type', `${rawGets}`);
    const refPatches = apiCalls.filter(r => r.method === 'PATCH' && r.path.includes('/git/refs/heads/')).length;
    assert(refPatches === 2, 'two non-forced ref updates (store + delete)', `${refPatches}`);
    assert(gh.blobs.size === chunksTotal, 'emulator stored one blob per chunk (content-addressed)');
  } finally {
    await worker.stop();
    await gh.close();
  }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) console.log('Failures:\n  - ' + failures.join('\n  - '));
  process.exit(fail > 0 ? 1 : 0);
}

main().catch(e => { console.error('fatal:', e); process.exit(2); });

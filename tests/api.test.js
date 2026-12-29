// GitCloud integration test.
//
// Runs the REAL Worker (via wrangler unstable_dev / Miniflare) against a local
// D1 database, with GITHUB_MOCK=1 so the GitHub Git Data API is emulated
// in-process. This exercises the full orchestrator — chunked upload, blob
// creation, tree+commit completion, reconstruction, streaming download with
// Range, delete, sharing (including EDITOR uploads by anonymous recipients into
// shared folders), files far beyond the former 100 MB cap, and the optional
// MAX_FILE_BYTES operator cap — end to end.
//
// The REAL GitHub API path is exercised at the protocol level by
// tests/github-wire.test.js (a local GitHub wire emulator, no credentials
// needed); tests/github.test.js remains as the live harness against
// api.github.com and auto-skips without creds.

import { unstable_dev } from 'wrangler';
import { execSync } from 'node:child_process';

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

let pass = 0, fail = 0;
const failures = [];
function assert(cond, name, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' — ' + detail : ''}`); console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

// Cookie jar + fetch wrapper.
class Client {
  constructor(worker) { this.worker = worker; this.cookies = new Map(); this.csrf = null; }
  cookieHeader() { return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '); }
  saveCookies(res) {
    const sc = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const c of sc) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      if (i > 0) { this.cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim()); }
    }
    if (this.cookies.has('_csrf')) this.csrf = decodeURIComponent(this.cookies.get('_csrf'));
  }
  async req(path, opts = {}) {
    opts.headers = opts.headers || {};
    const method = (opts.method || 'GET').toUpperCase();
    const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
    // Round 003: mirrors the narrowed server-side CSRF exemption
    // (src/lib/csrf.js) and the SPA client (public/js/api.js) — /auth/logout
    // is NOT exempt and must carry the CSRF header, like the real frontend.
    const exempt = ['/auth/github', '/auth/test-login', '/s/', '/api/share/'].some(p => path.startsWith(p));
    if (mutating && !exempt && this.csrf) opts.headers['X-CSRF-Token'] = this.csrf;
    if (this.cookies.size) opts.headers['Cookie'] = this.cookieHeader();
    let body = opts.body;
    if (body && typeof body === 'object' && !(body instanceof ArrayBuffer) && !(body instanceof Uint8Array) && !(body instanceof FormData)) {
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
    else if (ct.includes('octet-stream') || method === 'GET' && path.includes('/download')) data = new Uint8Array(await res.arrayBuffer());
    return { status: res.status, ok: res.ok, data, headers: res.headers };
  }
}

async function main() {
  console.log('Starting Worker (unstable_dev / Miniflare + local D1 + GITHUB_MOCK)…');
  // Fresh checkouts have an empty local D1 (unstable_dev does not auto-run
  // migrations) — apply them, idempotently, before booting.
  try {
    execSync('npx wrangler d1 migrations apply gitcloud-beta-v2 --local',
      { cwd: new URL('..', import.meta.url).pathname, stdio: 'pipe' });
  } catch (e) { console.log('! local migration apply failed (continuing):', e.message); }
  const worker = await unstable_dev('src/worker.js', { config: 'wrangler.jsonc', vars: VARS });
  const c = new Client(worker);

  try {
    console.log('\n[health]');
    const h = await c.req('/api/health');
    assert(h.ok && h.data.ok, 'health ok', JSON.stringify(h.data));

    console.log('\n[auth gate]');
    // No invite, non-admin → rejected.
    const r1 = await c.req('/auth/test-login', { method: 'POST', body: { login: 'random-visitor' } });
    assert(r1.status === 403, 'non-admin without invite rejected (403)', `status ${r1.status}`);
    // Admin auto-approved.
    const r2 = await c.req('/auth/test-login', { method: 'POST', body: { login: 'admin-tester' } });
    assert(r2.ok && r2.data.user, 'admin auto-approved + session', JSON.stringify(r2.data));
    const me = await c.req('/api/me');
    assert(!!me.data.user, 'session established (api/me)');
    assert(!!me.data.csrf, 'csrf token issued');

    console.log('\n[invite flow]');
    const inv = await c.req('/api/invites', { method: 'POST', body: { maxUses: 2, note: 'for invitee' } });
    assert(inv.ok && inv.data.invite && inv.data.invite.code, 'admin creates invite', JSON.stringify(inv.data));
    const code = inv.data.invite.code;
    // Fresh jar for the invitee (new session).
    const c2 = new Client(worker);
    const r3 = await c2.req('/auth/test-login', { method: 'POST', body: { login: 'invitee-' + Date.now().toString(36), invite: code } });
    assert(r3.ok, 'invitee logs in with valid code', JSON.stringify(r3.data));
    const me2 = await c2.req('/api/me');
    assert(!!me2.data.user, 'invitee session established');
    const inv2 = await c.req('/api/invites');
    assert(inv2.data.invites.find(i => i.code === code).use_count === 1, 'invite use_count incremented');

    console.log('\n[dashboard]');
    const d = await c.req('/api/dashboard');
    assert(d.ok && d.data.usage, 'dashboard returns usage', JSON.stringify(d.data.usage));

    console.log('\n[repos]');
    const repoName = 'drive-' + Date.now().toString(36);
    const cr = await c.req('/api/repos', { method: 'POST', body: { name: repoName, provider: 'github', fullName: 'tester/mock-repo', branch: 'main' } });
    assert(cr.ok && cr.data.repo, 'create github repo', cr.data && cr.data.error || JSON.stringify(cr.data && cr.data.repo && cr.data.repo.id));
    const repoId = cr.data.repo.id;
    const lr = await c.req('/api/repos');
    assert(lr.data.repos.length === 1 && lr.data.repos[0].id === repoId, 'repo appears in list');
    const gr = await c.req('/api/repos/' + repoId);
    assert(gr.ok && gr.data.repo.id === repoId, 'get repo by id');
    const ur = await c.req('/api/repos/' + repoId, { method: 'PATCH', body: { description: 'updated' } });
    assert(ur.ok && ur.data.repo.description === 'updated', 'update repo');
    const ghList = await c.req('/api/repos/github/list');
    assert(ghList.ok && Array.isArray(ghList.data.repos), 'github repos list', JSON.stringify(ghList.data));

    console.log('\n[folders]');
    const cf = await c.req(`/api/repos/${repoId}/folders`, { method: 'POST', body: { name: 'docs' } });
    assert(cf.ok && cf.data.folder, 'create folder', JSON.stringify(cf.data));
    const docsId = cf.data.folder.id;
    const cnf = await c.req(`/api/repos/${repoId}/folders`, { method: 'POST', body: { name: 'nested', parentId: docsId } });
    assert(cnf.ok, 'create nested folder', JSON.stringify(cnf.data));
    const lf = await c.req(`/api/repos/${repoId}/folders`);
    assert(lf.data.folders.length === 1 && lf.data.folders[0].name === 'docs', 'root has one subfolder');
    const rf = await c.req('/api/folders/' + docsId, { method: 'PATCH', body: { name: 'documentation' } });
    assert(rf.ok && rf.data.folder.name === 'documentation', 'rename folder');

    console.log('\n[upload: chunked]');
    const CHUNK = 65536;
    const original = new Uint8Array(200000);
    for (let i = 0; i < original.length; i++) original[i] = (i * 31 + 7) & 0xff;
    const crypto = globalThis.crypto;
    const expectedSha = [...new Uint8Array(await crypto.subtle.digest('SHA-256', original))].map(b => b.toString(16).padStart(2, '0')).join('');
    const chunksTotal = Math.ceil(original.length / CHUNK);
    const su = await c.req(`/api/repos/${repoId}/files/start`, { method: 'POST', body: { name: 'hello.bin', size: original.length, mimeType: 'application/octet-stream', folderId: docsId, chunkSize: CHUNK, sha256: expectedSha } });
    assert(su.ok && su.data.uploadId, 'upload.start ok', JSON.stringify(su.data));
    const uploadId = su.data.uploadId;
    assert(su.data.chunksTotal === chunksTotal, 'chunksTotal correct', `${su.data.chunksTotal} vs ${chunksTotal}`);
    let allReceived = true;
    for (let i = 0; i < chunksTotal; i++) {
      const start = i * CHUNK, end = Math.min(original.length, start + CHUNK);
      const pc = await c.req(`/api/uploads/${uploadId}/chunks/${i}`, { method: 'POST', body: original.subarray(start, end), headers: { 'Content-Type': 'application/octet-stream' } });
      if (!pc.ok) allReceived = false;
    }
    assert(allReceived, 'all chunks uploaded');

    console.log('\n[upload: status/resume]');
    const st = await c.req(`/api/uploads/${uploadId}`);
    assert(st.data.received.length === chunksTotal, 'status reports all chunks', JSON.stringify(st.data.received));

    console.log('\n[upload: complete + reconstruct]');
    const co = await c.req(`/api/uploads/${uploadId}/complete`, { method: 'POST' });
    assert(co.ok && co.data.file, 'complete ok', JSON.stringify(co.data));
    assert(co.data.size === original.length, 'reconstructed size matches', `${co.data.size} vs ${original.length}`);
    assert(co.data.sha256 && co.data.sha256.toLowerCase() === expectedSha.toLowerCase(), 'sha256 matches (integrity)', `${co.data.sha256} vs ${expectedSha}`);
    const fileId = co.data.file.id;

    console.log('\n[files]');
    const lf2 = await c.req(`/api/repos/${repoId}/files?folder=${docsId}`);
    assert(lf2.data.files.length === 1, 'one file in folder', JSON.stringify(lf2.data.files));
    const fm = await c.req('/api/files/' + fileId);
    assert(fm.ok && fm.data.file.id === fileId, 'file metadata');

    console.log('\n[download]');
    const dl = await c.req(`/api/files/${fileId}/download`);
    assert(dl.ok && dl.data instanceof Uint8Array && dl.data.length === original.length, 'download ok + size matches', `${dl.data && dl.data.length} vs ${original.length}`);
    let dlMatches = dl.data.length === original.length;
    for (let i = 0; dlMatches && i < original.length; i++) if (dl.data[i] !== original[i]) dlMatches = false;
    assert(dlMatches, 'downloaded bytes match original (reconstruction integrity)');
    const rangeRes = await c.worker.fetch(`/api/files/${fileId}/download`, { headers: { Range: 'bytes=0-1023', Cookie: c.cookieHeader() } });
    assert(rangeRes.status === 206, 'range request returns 206', `status ${rangeRes.status}`);
    const rangeBuf = new Uint8Array(await rangeRes.arrayBuffer());
    assert(rangeBuf.length === 1024, 'range body is 1024 bytes', `got ${rangeBuf.length}`);

    console.log('\n[file ops]');
    const rn = await c.req('/api/files/' + fileId, { method: 'PATCH', body: { name: 'renamed.bin' } });
    assert(rn.ok && rn.data.file.name === 'renamed.bin', 'rename file');
    const search = await c.req(`/api/repos/${repoId}/files?q=renamed`);
    assert(search.data.files.length === 1, 'search finds renamed file');

    console.log('\n[shares]');
    const sv = await c.req('/api/shares', { method: 'POST', body: { kind: 'file', fileId, permission: 'viewer', neverExpires: true } });
    assert(sv.ok && sv.data.share, 'create viewer share', JSON.stringify(sv.data));
    const tokenV = sv.data.share.token;
    // Recipient (fresh jar) reads metadata.
    const rc = new Client(worker);
    const sm = await rc.req(`/api/share/${tokenV}`);
    assert(sm.ok && sm.data.share, 'recipient reads share metadata', JSON.stringify(sm.data));
    const svdl = await rc.req(`/api/share/${tokenV}/download/${fileId}`);
    assert(svdl.status === 403, 'viewer cannot download (403)', `status ${svdl.status}`);

    const sd = await c.req('/api/shares', { method: 'POST', body: { kind: 'file', fileId, permission: 'downloader', ttlMs: 604800000 } });
    const tokenD = sd.data.share.token;
    const rc2 = new Client(worker);
    const sdl = await rc2.req(`/api/share/${tokenD}/download/${fileId}`);
    assert(sdl.ok && sdl.data instanceof Uint8Array && sdl.data.length === original.length, 'downloader can download', `status ${sdl.status}`);

    // Expiry: create a share expired immediately (ttlMs=1, wait).
    const se = await c.req('/api/shares', { method: 'POST', body: { kind: 'file', fileId, permission: 'downloader', ttlMs: 1 } });
    const tokenE = se.data.share.token;
    await new Promise(r => setTimeout(r, 1100));
    const seAcc = await (new Client(worker)).req(`/api/share/${tokenE}`);
    assert(seAcc.status === 410, 'expired share is gated (410)', `status ${seAcc.status}`);

    // Password share.
    const sp = await c.req('/api/shares', { method: 'POST', body: { kind: 'file', fileId, permission: 'downloader', password: 'secret123', neverExpires: true } });
    const tokenP = sp.data.share.token;
    const rc3 = new Client(worker);
    const spBefore = await rc3.req(`/api/share/${tokenP}`);
    assert(spBefore.status === 401, 'password share gated before unlock', `status ${spBefore.status}`);
    // Unlock via /s/:token/access form.
    const fd = new FormData(); fd.append('password', 'secret123');
    const unlock = await rc3.req(`/s/${tokenP}/access`, { method: 'POST', body: fd, redirect: 'manual' });
    assert(unlock.status === 302, 'unlock with correct password redirects (302)', `status ${unlock.status}`);
    const spAfter = await rc3.req(`/api/share/${tokenP}`);
    assert(spAfter.ok, 'password share accessible after unlock', `status ${spAfter.status}`);

    console.log('\n[revoke]');
    const sr = await c.req('/api/shares', { method: 'POST', body: { kind: 'file', fileId, permission: 'downloader', neverExpires: true } });
    const tokenR = sr.data.share.token;
    const shareId = sr.data.share.id;
    const rv = await c.req('/api/shares/' + shareId, { method: 'DELETE' });
    assert(rv.ok, 'revoke share');
    const rvAcc = await (new Client(worker)).req(`/api/share/${tokenR}`);
    assert(rvAcc.status === 410, 'revoked share is gated (410)', `status ${rvAcc.status}`);

    console.log('\n[quota + owner shares]');
    const acc = await c.req('/api/account');
    assert(acc.ok && acc.data.quota.used >= original.length, 'account shows usage', JSON.stringify(acc.data.quota));
    const ls = await c.req('/api/shares');
    assert(ls.ok && Array.isArray(ls.data.shares), 'owner sees their shares');

    console.log('\n[share editor upload: permissions]');
    // Editor upload into a shared folder is now implemented; permission gates first.
    const sfv = await c.req('/api/shares', { method: 'POST', body: { kind: 'folder', folderId: docsId, permission: 'viewer', neverExpires: true } });
    const tokenVF = sfv.data.share.token;
    const rcv = new Client(worker);
    const upV = await rcv.req(`/api/share/${tokenVF}/upload`, { method: 'POST', body: new Uint8Array([1, 2, 3]), headers: { 'Content-Type': 'application/octet-stream', 'X-File-Name': 'x.txt' } });
    assert(upV.status === 403 && upV.data.error === 'upload_not_allowed', 'viewer folder share cannot upload (403)', `status ${upV.status} ${JSON.stringify(upV.data)}`);
    const sfd = await c.req('/api/shares', { method: 'POST', body: { kind: 'folder', folderId: docsId, permission: 'downloader', neverExpires: true } });
    const upD = await (new Client(worker)).req(`/api/share/${sfd.data.share.token}/upload`, { method: 'POST', body: new Uint8Array([1, 2, 3]), headers: { 'Content-Type': 'application/octet-stream', 'X-File-Name': 'x.txt' } });
    assert(upD.status === 403 && upD.data.error === 'upload_not_allowed', 'downloader folder share cannot upload (403)', `status ${upD.status}`);
    const sfe = await c.req('/api/shares', { method: 'POST', body: { kind: 'file', fileId, permission: 'editor', neverExpires: true } });
    const upF = await (new Client(worker)).req(`/api/share/${sfe.data.share.token}/upload`, { method: 'POST', body: new Uint8Array([1, 2, 3]), headers: { 'Content-Type': 'application/octet-stream', 'X-File-Name': 'x.txt' } });
    assert(upF.status === 400 && upF.data.error === 'not_a_folder', 'editor on a file share is not uploadable (400)', `status ${upF.status}`);

    console.log('\n[share editor upload: single-shot]');
    const sed = await c.req('/api/shares', { method: 'POST', body: { kind: 'folder', folderId: docsId, permission: 'editor', neverExpires: true } });
    const tokenEd = sed.data.share.token;
    const rce = new Client(worker);
    // Landing page must offer the upload widget for editor folder shares.
    // Round 006: the widget is a static asset (CSP-safe external script), so
    // the landing references /js/share-upload.js and renders the controls.
    const landingE = await rce.req(`/s/${tokenEd}`);
    assert(landingE.ok && typeof landingE.data === 'string' && landingE.data.includes('/js/share-upload.js') && landingE.data.includes('id="uf-file"') && !landingE.data.includes('<script>'),
      'editor landing page offers the external chunked-upload widget (no inline script)');
    const content = new TextEncoder().encode('shared hello world from an anonymous editor recipient');
    const fd2 = new FormData(); fd2.append('file', new Blob([content], { type: 'application/octet-stream' }), 'from-recipient.txt');
    const up1 = await rce.req(`/api/share/${tokenEd}/upload`, { method: 'POST', body: fd2 });
    assert(up1.ok && up1.data.file && up1.data.file.name === 'from-recipient.txt' && up1.data.file.size === content.length, 'multipart single-shot upload by recipient', JSON.stringify(up1.data));
    const sharedId1 = up1.data && up1.data.file && up1.data.file.id;
    const raw2 = await rce.req(`/api/share/${tokenEd}/upload`, { method: 'POST', body: content, headers: { 'Content-Type': 'text/plain', 'X-File-Name': 'raw-upload.txt' } });
    assert(raw2.ok && raw2.data.file && raw2.data.file.name === 'raw-upload.txt', 'raw single-shot upload (x-file-name)', JSON.stringify(raw2.data));
    const lf3 = await c.req(`/api/repos/${repoId}/files?folder=${docsId}`);
    const names3 = (lf3.data.files || []).map(f => f.name);
    assert(names3.includes('from-recipient.txt') && names3.includes('raw-upload.txt'), 'owner sees recipient uploads in the shared folder', JSON.stringify(names3));
    const dlShare = await c.req(`/api/files/${sharedId1}/download`);
    assert(dlShare.ok && dlShare.data instanceof Uint8Array && dlShare.data.length === content.length, 'owner can download the recipient upload', `status ${dlShare.status}`);

    console.log('\n[share editor upload: chunked + resume]');
    const sdata = new Uint8Array(150000);
    for (let i = 0; i < sdata.length; i++) sdata[i] = (i * 17 + 3) & 0xff;
    const ssha = [...new Uint8Array(await crypto.subtle.digest('SHA-256', sdata))].map(b => b.toString(16).padStart(2, '0')).join('');
    const cs0 = await rce.req(`/api/share/${tokenEd}/upload/start`, { method: 'POST', body: { name: 'chunked-by-recipient.bin', size: sdata.length, mimeType: 'application/octet-stream', chunkSize: 65536, sha256: ssha } });
    assert(cs0.ok && cs0.data.uploadId, 'share upload.start ok', JSON.stringify(cs0.data));
    assert(cs0.data.chunksTotal === Math.ceil(sdata.length / 65536), 'share chunksTotal correct');
    const sUp = cs0.data.uploadId;
    let sPartial = true;
    for (let i = 0; i < 2; i++) {
      const pc = await rce.req(`/api/share/${tokenEd}/upload/${sUp}/chunks/${i}`, { method: 'POST', body: sdata.subarray(i * 65536, (i + 1) * 65536), headers: { 'Content-Type': 'application/octet-stream' } });
      if (!pc.ok) sPartial = false;
    }
    assert(sPartial, 'first share chunks uploaded');
    const sst = await rce.req(`/api/share/${tokenEd}/upload/${sUp}`);
    assert(sst.ok && sst.data.received.length === 2, 'share upload status is resumable', JSON.stringify(sst.data));
    let sRest = true;
    for (let i = 2; i < cs0.data.chunksTotal; i++) {
      const st0 = i * 65536, en0 = Math.min(sdata.length, st0 + 65536);
      const pc = await rce.req(`/api/share/${tokenEd}/upload/${sUp}/chunks/${i}`, { method: 'POST', body: sdata.subarray(st0, en0), headers: { 'Content-Type': 'application/octet-stream' } });
      if (!pc.ok) sRest = false;
    }
    assert(sRest, 'remaining share chunks uploaded');
    const sco = await rce.req(`/api/share/${tokenEd}/upload/${sUp}/complete`, { method: 'POST' });
    assert(sco.ok && sco.data.file && sco.data.file.name === 'chunked-by-recipient.bin', 'share upload.complete ok', JSON.stringify(sco.data));
    assert(sco.data.sha256 && sco.data.sha256.toLowerCase() === ssha, 'share upload integrity (sha256) verified', `${sco.data && sco.data.sha256}`);
    const dlS = await c.req(`/api/files/${sco.data.file.id}/download`);
    let sSame = dlS.ok && dlS.data.length === sdata.length;
    for (let i = 0; sSame && i < sdata.length; i++) if (dlS.data[i] !== sdata[i]) sSame = false;
    assert(sSame, 'recipient chunked upload reconstructs byte-identically for the owner');
    const bogus = await rce.req(`/api/share/${tokenEd}/upload/not-a-session/chunks/0`, { method: 'POST', body: new Uint8Array([1]), headers: { 'Content-Type': 'application/octet-stream' } });
    assert(bogus.status === 404, 'chunks for unknown session rejected (404)', `status ${bogus.status}`);
    // Quota pre-check at share upload start (owner's 2 GiB quota).
    const qstart = await rce.req(`/api/share/${tokenEd}/upload/start`, { method: 'POST', body: { name: 'toobig.bin', size: 3 * 1024 * 1024 * 1024, chunkSize: 65536 } });
    assert(qstart.status === 413 && qstart.data.error === 'quota_exceeded', 'share upload rejects beyond owner quota (413)', JSON.stringify(qstart.data));

    console.log('\n[large file: no 100 MB application-level cap]');
    // 105 MiB — beyond the previously documented 100 MB per-file cap. The file
    // is chunked into 8 MiB Git blobs; integrity relies on the client digest.
    const BIG = 105 * 1024 * 1024;
    const big = new Uint8Array(BIG);
    for (let i = 0; i < BIG; i += 4096) big[i] = (i / 4096) & 0xff;
    const bigSha = [...new Uint8Array(await crypto.subtle.digest('SHA-256', big))].map(b => b.toString(16).padStart(2, '0')).join('');
    const bsu = await c.req(`/api/repos/${repoId}/files/start`, { method: 'POST', body: { name: 'big-105MiB.bin', size: BIG, mimeType: 'application/octet-stream', chunkSize: 8388608, sha256: bigSha } });
    assert(bsu.ok && bsu.data.uploadId, 'startUpload accepts a file > 100 MB (no application cap)', JSON.stringify(bsu.data));
    assert(bsu.data.chunksTotal === Math.ceil(BIG / 8388608), 'big file chunk count correct', `${bsu.data.chunksTotal}`);
    let bigAll = true;
    for (let i = 0; i < bsu.data.chunksTotal; i++) {
      const st0 = i * 8388608, en0 = Math.min(BIG, st0 + 8388608);
      const pc = await c.req(`/api/uploads/${bsu.data.uploadId}/chunks/${i}`, { method: 'POST', body: big.subarray(st0, en0), headers: { 'Content-Type': 'application/octet-stream' } });
      if (!pc.ok) bigAll = false;
    }
    assert(bigAll, `all ${bsu.data.chunksTotal} 8 MiB chunks uploaded`);
    const bco = await c.req(`/api/uploads/${bsu.data.uploadId}/complete`, { method: 'POST' });
    assert(bco.ok && bco.data.file, 'big file complete ok', JSON.stringify(bco.data));
    assert(bco.data.size === BIG, 'big file size recorded exactly');
    assert(bco.data.sha256 && bco.data.sha256.toLowerCase() === bigSha, 'big file integrity via client digest', `${bco.data.sha256}`);
    const bdl = await c.req(`/api/files/${bco.data.file.id}/download`);
    assert(bdl.ok && bdl.data.length === BIG, 'big file downloads at full size', `${bdl.data && bdl.data.length}`);
    let bigSame = bdl.data.length === BIG;
    for (let i = 0; bigSame && i < BIG; i += 4096) if (bdl.data[i] !== big[i]) bigSame = false;
    assert(bigSame, 'big file byte-identical on reconstruction (sampled stride)');
    const bdel = await c.req(`/api/files/${bco.data.file.id}`, { method: 'DELETE' });
    assert(bdel.ok, 'big file deleted (reclaims all chunk blobs)');

    console.log('\n[cleanup]');
    const df = await c.req('/api/files/' + fileId, { method: 'DELETE' });
    assert(df.ok, 'delete file');
    const dfCheck = await c.req(`/api/files/${fileId}`);
    assert(dfCheck.status === 404, 'deleted file gone (404)', `status ${dfCheck.status}`);
    const dfo = await c.req('/api/folders/' + docsId, { method: 'DELETE' });
    assert(dfo.ok, 'delete folder recursively');
    const dr = await c.req('/api/repos/' + repoId, { method: 'DELETE' });
    assert(dr.ok, 'delete repo');
    const drCheck = await c.req('/api/repos');
    assert(drCheck.data.repos.length === 0, 'repo gone from list');

    console.log('\n[logout]');
    const lo = await c.req('/auth/logout', { method: 'POST' });
    assert(lo.ok, 'logout');
  } finally {
    await worker.stop();
  }

  console.log('\n[MAX_FILE_BYTES optional operator cap]');
  // The application no longer imposes a per-file limit by default. An operator
  // may still set MAX_FILE_BYTES; then startUpload rejects larger files.
  {
    const worker2 = await unstable_dev('src/worker.js', { config: 'wrangler.jsonc', vars: { ...VARS, MAX_FILE_BYTES: '1048576' } });
    const c9 = new Client(worker2);
    try {
      await c9.req('/auth/test-login', { method: 'POST', body: { login: 'admin-tester' } });
      const rid = (await c9.req('/api/repos', { method: 'POST', body: { name: 'drive-cap-' + Date.now().toString(36), provider: 'github', fullName: 'tester/mock-repo', branch: 'main' } })).data.repo.id;
      const rej = await c9.req(`/api/repos/${rid}/files/start`, { method: 'POST', body: { name: 'over-cap.bin', size: 2097152 } });
      assert(rej.status === 413 && rej.data.error === 'file_too_large', 'MAX_FILE_BYTES enforced when configured (413)', JSON.stringify(rej.data));
      const okk = await c9.req(`/api/repos/${rid}/files/start`, { method: 'POST', body: { name: 'under-cap.bin', size: 524288 } });
      assert(okk.ok, 'file under the configured cap accepted', JSON.stringify(okk.data));
      await c9.req('/api/repos/' + rid, { method: 'DELETE' });
    } finally {
      await worker2.stop();
    }
  }

  console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
  if (failures.length) { console.log('Failures:\n  - ' + failures.join('\n  - ')); }
  process.exit(fail > 0 ? 1 : 0);
}

main().catch(e => { console.error('fatal:', e); process.exit(2); });

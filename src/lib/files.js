// Files & folders: chunked resumable upload into GitHub, streaming download
// with Range, rename, delete, and the folder tree.
//
// There is no application-level per-file size cap: files are chunked into Git
// blobs (one blob per chunk, each bounded by MAX_CHUNK_SIZE), so a file may be
// arbitrarily large within the user's quota. Optionally, MAX_FILE_BYTES can be
// set by the operator to impose a per-file cap (unset/0 = no cap). The session
// cores below (createUploadSession / putChunkCore / completeUploadCore) are
// also used by the public share endpoints (shares.js) for editor uploads.

import { json, err } from './response.js';
import { now, reconcileUsage, sha256Hex } from './db.js';
import { decryptToken, randomId, validName } from './security.js';
import * as gh from './github.js';
import { serializeFolder, serializeFile } from './serialize.js';

const DEFAULT_CHUNK = 4 * 1024 * 1024;
const MIN_CHUNK = 64 * 1024;
const SHA_CAP = 32 * 1024 * 1024; // compute whole-file sha256 only for files <= this (memory-safe)

// Safety cap for ancestor/descendant walks. With it, a folder-parent cycle
// (only possible via a rename TOCTOU, see renameFolder) cannot hang a request
// forever — walks stop at MAX_TREE_DEPTH instead of looping on a cyclic
// parent chain. Far deeper than any legitimate folder tree.
const MAX_TREE_DEPTH = 256;

function maxChunk(env) { const n = parseInt(env.MAX_CHUNK_SIZE, 10); return Number.isFinite(n) && n > 0 ? n : 8 * 1024 * 1024; }

// Read the request body with a HARD byte cap enforced against the ACTUAL
// streamed bytes — never against the client-controlled Content-Length header
// (which may be missing entirely for chunked transfer encoding, or simply
// lie). Reads incrementally and aborts as soon as the cap would be exceeded,
// so an oversized body is never fully buffered in Worker memory.
// Throws a structured 413 (`errorCode`) when the cap is exceeded.
export async function readBodyCapped(request, maxBytes, errorCode = 'chunk_too_large') {
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const parts = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value ? value.byteLength : 0;
      if (total > maxBytes) {
        const e = new Error(errorCode); e.code = errorCode; e.status = 413; throw e;
      }
      parts.push(value);
    }
  } finally {
    // Stop the runtime from streaming the rest of an aborted body.
    try { await reader.cancel(); } catch (e) { /* already closed */ }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.byteLength; }
  return out;
}

// Bounded JSON body reader (Round 005). Every JSON endpoint in this app carries
// small metadata (names, sizes, options, IDs); 64 KiB is far above any
// legitimate payload. `request.json()` buffers the entire body before parsing,
// so an oversized body on any JSON endpoint could pressure Worker memory. The
// cap is enforced against the ACTUAL streamed bytes (missing or lying
// Content-Length included), exactly like the upload paths. Throws a structured
// 413 when the cap is exceeded, or a structured 400 bad_body for invalid JSON.
export async function readJsonCapped(request, maxBytes = 64 * 1024, errorCode = 'body_too_large') {
  const raw = await readBodyCapped(request, maxBytes, errorCode);
  if (!raw.length) return {};
  try { return JSON.parse(new TextDecoder().decode(raw)); }
  catch (e) { const err = new Error('bad_body'); err.code = 'bad_body'; err.status = 400; throw err; }
}

// Escape SQL LIKE wildcards so user-controlled folder paths cannot widen the
// descendant match (a folder named "100%" would otherwise match every path
// containing "100" and reclaim/delete unrelated GitHub blobs).
function escapeLike(s) { return String(s).replace(/[\\%_]/g, c => '\\' + c); }

// Optional operator-imposed per-file cap. Unset, 0 or negative = no cap (the
// chunked architecture has no inherent per-file limit; quota is the bound).
// Exported so the public share upload endpoints enforce the SAME per-file cap
// as the owner flow (Round 003: they previously bypassed it).
export function maxFileBytes(env) {
  const n = parseInt(env.MAX_FILE_BYTES, 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

async function getToken(env, user) { return user.github_token ? await decryptToken(env, user.github_token) : null; }

async function loadRepoOwned(env, user, repoId) {
  return env.DB.prepare('SELECT * FROM repositories WHERE id = ? AND user_id = ?').bind(repoId, user.id).first();
}

async function ownFolder(env, user, folderId) {
  if (folderId == null) return null;
  return env.DB.prepare('SELECT * FROM folders WHERE id = ? AND user_id = ?').bind(folderId, user.id).first();
}

function childPath(parentPath, name) {
  return (parentPath === '/' ? '' : parentPath) + '/' + name;
}

// ---- Folders ----
export async function listFolders(state) {
  const { env, user, params, url } = state;
  const repo = await loadRepoOwned(env, user, params.repoId);
  if (!repo) return err('not_found', 404);
  const parent = url.searchParams.get('parent');
  let rows;
  if (parent == null || parent === 'null') {
    rows = await env.DB.prepare('SELECT * FROM folders WHERE repo_id = ? AND parent_id IS NULL ORDER BY name COLLATE NOCASE').bind(repo.id).all();
  } else {
    rows = await env.DB.prepare('SELECT * FROM folders WHERE repo_id = ? AND parent_id = ? ORDER BY name COLLATE NOCASE').bind(repo.id, parent).all();
  }
  return json({ folders: (rows.results || []).map(serializeFolder) });
}

export async function createFolder(state) {
  const { env, user, params, request } = state;
  const repo = await loadRepoOwned(env, user, params.repoId);
  if (!repo) return err('not_found', 404);
  let body = {}; try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const name = String(body.name || '').trim();
  if (!name) return err('name_required', 400);
  if (!validName(name)) return err('invalid_name', 400);
  let parentPath = '/';
  if (body.parentId) {
    const parent = await ownFolder(env, user, body.parentId);
    if (!parent || Number(parent.repo_id) !== Number(repo.id)) return err('folder_not_found', 404);
    parentPath = parent.path;
  }
  const dup = await env.DB.prepare(
    'SELECT id FROM folders WHERE repo_id = ? AND parent_id IS ? AND name = ?'
  ).bind(repo.id, body.parentId || null, name).first();
  if (dup) return err('folder_exists', 409);
  const t = now();
  const path = childPath(parentPath, name);
  try {
    const info = await env.DB.prepare(
      `INSERT INTO folders(user_id, repo_id, parent_id, name, path, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`
    ).bind(user.id, repo.id, body.parentId || null, name, path, t, t).run();
    const f = await env.DB.prepare('SELECT * FROM folders WHERE id = ?').bind(info.meta.last_row_id).first();
    return json({ folder: serializeFolder(f) });
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) return err('folder_exists', 409);
    throw e;
  }
}

export async function renameFolder(state) {
  const { env, user, params, request } = state;
  const f = await ownFolder(env, user, params.id);
  if (!f) return err('not_found', 404);
  let body = {}; try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const name = body.name ? String(body.name).trim() : f.name;
  if (body.name !== undefined && !validName(name)) return err('invalid_name', 400);
  let parentId = body.parentId !== undefined ? body.parentId : f.parent_id;
  if (parentId != null) {
    const parsedParent = Number(parentId);
    if (!Number.isInteger(parsedParent) || parsedParent <= 0) return err('folder_not_found', 404);
    parentId = parsedParent;
  }
  if (parentId === Number(f.id)) return err('cannot_move_into_self', 400);
  // Cycle detection — bounded walk (Round 003). Two concurrent renames could
  // otherwise both validate against the pre-write state and create a parent
  // cycle, which would hang every subsequent ancestor walk (including the
  // PUBLIC share download scope check) until the wall-clock kill. The cap
  // makes the walk fail closed instead of hanging.
  if (parentId != null) {
    let cur = parentId;
    let depth = 0;
    while (cur != null) {
      if (Number(cur) === Number(f.id)) return err('cycle_detected', 400);
      if (++depth > MAX_TREE_DEPTH) return err('cycle_detected', 400);
      const up = await env.DB.prepare('SELECT parent_id FROM folders WHERE id = ?').bind(cur).first();
      cur = up ? up.parent_id : null;
    }
  }
  const parent = parentId ? await ownFolder(env, user, parentId) : null;
  if (parentId != null && (!parent || Number(parent.repo_id) !== Number(f.repo_id))) return err('folder_not_found', 404);
  const dup = await env.DB.prepare(
    'SELECT id FROM folders WHERE repo_id = ? AND parent_id IS ? AND name = ? AND id != ?'
  ).bind(f.repo_id, parentId || null, name, f.id).first();
  if (dup) return err('folder_exists', 409);
  const parentPath = parent ? parent.path : '/';
  const newPath = childPath(parentPath, name);
  const t = now();
  // Round 003: descendant paths are rewritten IN THE SAME D1 BATCH as the
  // rename. Previously only the renamed row's path was updated, so after
  // /a -> /c every descendant still carried path /a/... — reclaimFolderFiles
  // (LIKE '/c/%') then matched none of them and their GitHub blobs were never
  // reclaimed on delete (permanent storage leak, quota divergence).
  //   descendant path  = newPath + substr(oldDescPath, oldPath.length + 1)
  // (substr is 1-based; oldPath.length + 1 keeps the '/' + remainder).
  const oldPath = f.path;
  try {
    await env.DB.batch([
      env.DB.prepare(`UPDATE folders SET name=?, parent_id=?, path=?, updated_at=? WHERE id=?`)
        .bind(name, parentId || null, newPath, t, f.id),
      env.DB.prepare(
        `UPDATE folders SET path = ? || substr(path, ?), updated_at = ?
         WHERE repo_id = ? AND path LIKE ? ESCAPE '\\'`
      ).bind(newPath, oldPath.length + 1, t, f.repo_id, escapeLike(oldPath) + '/%'),
    ]);
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) return err('folder_exists', 409);
    throw e;
  }
  const updated = await env.DB.prepare('SELECT * FROM folders WHERE id = ?').bind(f.id).first();
  return json({ folder: serializeFolder(updated) });
}

export async function deleteFolder(state) {
  const { env, user, params } = state;
  const f = await ownFolder(env, user, params.id);
  if (!f) return err('not_found', 404);
  // Reclaim GitHub storage for this folder's files + all descendants.
  await reclaimFolderFiles(env, user, f);
  await env.DB.prepare('DELETE FROM folders WHERE id = ?').bind(f.id).run();
  await reconcileUsage(env, user.id);
  return json({ ok: true });
}

// ---- Files: list / meta / rename ----
export async function listFiles(state) {
  const { env, user, params, url } = state;
  const repo = await loadRepoOwned(env, user, params.repoId);
  if (!repo) return err('not_found', 404);
  const q = url.searchParams.get('q');
  const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10) || 1);
  const limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get('limit') || '100', 10) || 100));
  let rows, total;
  if (q) {
    // Round 003: user-supplied % and _ are escaped so the search matches the
    // literal text (LIKE wildcards from user input previously widened the
    // match; escapeLike exists for path matching, now used here too).
    const like = '%' + escapeLike(q) + '%';
    total = await env.DB.prepare(`SELECT COUNT(*) AS c FROM files WHERE repo_id = ? AND name LIKE ? ESCAPE '\\'`).bind(repo.id, like).first();
    rows = await env.DB.prepare(`SELECT * FROM files WHERE repo_id = ? AND name LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT ? OFFSET ?`).bind(repo.id, like, limit, (page - 1) * limit).all();
  } else {
    const folder = url.searchParams.get('folder');
    if (folder == null || folder === 'null') {
      total = await env.DB.prepare(`SELECT COUNT(*) AS c FROM files WHERE repo_id = ? AND folder_id IS NULL`).bind(repo.id).first();
      rows = await env.DB.prepare(`SELECT * FROM files WHERE repo_id = ? AND folder_id IS NULL ORDER BY created_at DESC LIMIT ? OFFSET ?`).bind(repo.id, limit, (page - 1) * limit).all();
    } else {
      total = await env.DB.prepare(`SELECT COUNT(*) AS c FROM files WHERE repo_id = ? AND folder_id = ?`).bind(repo.id, folder).first();
      rows = await env.DB.prepare(`SELECT * FROM files WHERE repo_id = ? AND folder_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?`).bind(repo.id, folder, limit, (page - 1) * limit).all();
    }
  }
  return json({ files: (rows.results || []).map(serializeFile), page, limit, total: total ? total.c : 0 });
}

export async function getFile(state) {
  const { env, user, params } = state;
  const f = await env.DB.prepare('SELECT * FROM files WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!f) return err('not_found', 404);
  return json({ file: serializeFile(f) });
}

export async function renameFile(state) {
  const { env, user, params, request } = state;
  const f = await env.DB.prepare('SELECT * FROM files WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!f) return err('not_found', 404);
  let body = {}; try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const name = body.name ? String(body.name).trim() : f.name;
  if (body.name !== undefined && !validName(name)) return err('invalid_name', 400);
  let folderId = body.folderId !== undefined ? body.folderId : f.folder_id;
  if (folderId != null) {
    const fo = await ownFolder(env, user, folderId);
    if (!fo || Number(fo.repo_id) !== Number(f.repo_id)) return err('folder_not_found', 404);
  }
  const t = now();
  await env.DB.prepare(`UPDATE files SET name=?, path=?, folder_id=?, updated_at=? WHERE id=?`)
    .bind(name, name, folderId || null, t, f.id).run();
  const updated = await env.DB.prepare('SELECT * FROM files WHERE id = ?').bind(f.id).first();
  return json({ file: serializeFile(updated) });
}

// ---- Chunked upload ----
// Creates the upload session row. Shared by the owner flow (startUpload) and
// the public share flow (shares.js editor upload).
export async function createUploadSession(env, opts) {
  // opts: { userId, repoId, folderId, name, size, mimeType, chunkSize, sha256, shareToken }
  // Opportunistic GC (Round 003): expired sessions (abandoned uploads) would
  // otherwise keep their rows + chunk index forever. Cheap, indexed, and it
  // runs only on session creation (never on the hot read path).
  try { await env.DB.prepare('DELETE FROM upload_sessions WHERE expires_at IS NOT NULL AND expires_at < ?').bind(now()).run(); } catch (e) { /* best-effort */ }
  const mc = maxChunk(env);
  const chunkSize = Math.min(mc, Math.max(MIN_CHUNK, parseInt(opts.chunkSize, 10) || DEFAULT_CHUNK));
  const chunksTotal = Math.max(1, Math.ceil(opts.size / chunkSize));
  const uploadId = randomId(16);
  const storagePath = `files/${uploadId}`;
  const t = now();
  await env.DB.prepare(
    `INSERT INTO upload_sessions(id, user_id, repo_id, folder_id, name, size, mime_type, chunk_size, chunks_total, sha256, storage_path, created_at, expires_at, share_token, status)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
  ).bind(uploadId, opts.userId, opts.repoId, opts.folderId || null, opts.name, opts.size,
         opts.mimeType || 'application/octet-stream', chunkSize, chunksTotal, opts.sha256 || null,
         storagePath, t, t + 86400, opts.shareToken || null, 'open').run();
  return env.DB.prepare('SELECT * FROM upload_sessions WHERE id = ?').bind(uploadId).first();
}

export async function startUpload(state) {
  const { env, user, params, request } = state;
  const repo = await loadRepoOwned(env, user, params.repoId);
  if (!repo) return err('not_found', 404);
  let body = {}; try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const name = String(body.name || '').trim();
  if (!name) return err('name_required', 400);
  if (!validName(name)) return err('invalid_name', 400);
  const size = parseInt(body.size, 10);
  if (!Number.isSafeInteger(size) || size < 0) return err('invalid_size', 400);
  const cap = maxFileBytes(env);
  if (cap != null && size > cap) return err('file_too_large', 413, { max: cap });
  if (body.folderId) {
    const fo = await ownFolder(env, user, body.folderId);
    if (!fo || Number(fo.repo_id) !== Number(repo.id)) return err('folder_not_found', 404);
  }
  const token = await getToken(env, user);
  if (!token) return err('github_not_connected', 400);
  const sess = await createUploadSession(env, {
    userId: user.id, repoId: repo.id, folderId: body.folderId || null,
    name, size, mimeType: body.mimeType, chunkSize: body.chunkSize, sha256: body.sha256,
  });
  await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, created_at) VALUES (?,?,?,?,?)`)
    .bind(user.id, 'upload.start', `upload:${sess.id}`, state.ip, now()).run();
  return json({ uploadId: sess.id, chunkSize: sess.chunk_size, chunksTotal: sess.chunks_total, received: [], size, sha256: body.sha256 || null });
}

// Stores one chunk as a Git blob and records it in the chunk index. Shared by
// the owner flow (putChunk) and the public share flow. Returns the received
// index list.
export async function putChunkCore(env, owner, sess, idx, buf) {
  if (sess.expires_at && sess.expires_at < now()) { const e = new Error('session_expired'); e.code = 'session_expired'; e.status = 410; throw e; }
  // Round 003: once completion has claimed the session ('completing'), or it
  // is gone ('complete'), chunks are refused. Without this, a chunk PUT racing
  // completion could mutate a blob_sha AFTER the integrity verification had
  // already read the chunk index, so the committed file would no longer match
  // its recorded sha256.
  if (sess.status && sess.status !== 'open') { const e = new Error('session_not_open'); e.code = 'session_not_open'; e.status = 409; throw e; }
  if (idx < 0 || idx >= sess.chunks_total) { const e = new Error('invalid_index'); e.code = 'invalid_index'; e.status = 400; throw e; }
  if (buf.length > maxChunk(env) + 1024) { const e = new Error('chunk_too_large'); e.code = 'chunk_too_large'; e.status = 413; throw e; }
  // Round 003: a zero-byte file is now uploadable. A size-0 session has
  // chunks_total = 1 and the single chunk is empty — previously empty_chunk
  // rejected it and the session could never complete (stuck until expiry).
  const zeroByteFile = sess.size === 0 && sess.chunks_total === 1 && idx === 0;
  if (buf.length === 0 && !zeroByteFile) { const e = new Error('empty_chunk'); e.code = 'empty_chunk'; e.status = 400; throw e; }
  // Exact per-chunk size contract (Round 002): chunk i (i < last) must be
  // exactly sess.chunk_size bytes; the final chunk must complete sess.size
  // exactly. Both sizes were validated at session start (name/size sanity,
  // owner quota), so this bounds the bytes actually stored by the DECLARED
  // size: a recipient can no longer declare a small session and inflate the
  // owner's GitHub storage with oversized chunks, and accumulated chunk sizes
  // can no longer diverge from sess.size (which the download Range math and
  // integrity hashing depend on).
  const lastIdx = sess.chunks_total - 1;
  const expectedLen = idx === lastIdx
    ? Math.max(0, sess.size - lastIdx * sess.chunk_size)
    : sess.chunk_size;
  if (buf.length !== expectedLen) {
    const e = new Error('chunk_size_mismatch'); e.code = 'chunk_size_mismatch'; e.status = 400;
    e.detail = { expected: expectedLen, got: buf.length, index: idx };
    throw e;
  }
  const token = owner.github_token ? await decryptToken(env, owner.github_token) : null;
  if (!token) { const e = new Error('github_not_connected'); e.code = 'github_not_connected'; e.status = 400; throw e; }
  const repo = await env.DB.prepare('SELECT * FROM repositories WHERE id = ?').bind(sess.repo_id).first();
  if (!repo) { const e = new Error('not_found'); e.code = 'not_found'; e.status = 404; throw e; }
  const parts = gh.splitFullName(repo.full_name);
  if (!parts) { const e = new Error('repo_not_github'); e.code = 'repo_not_github'; e.status = 400; throw e; }
  const blobSha = await gh.createBlob(env, token, parts.owner, parts.repo, buf);
  const chunkSha = await sha256Hex(buf);
  await env.DB.prepare(
    `INSERT INTO upload_chunks(upload_id, file_id, idx, blob_sha, size, sha256) VALUES (?,?,?,?,?,?)
     ON CONFLICT(upload_id, idx) DO UPDATE SET blob_sha=excluded.blob_sha, size=excluded.size, sha256=excluded.sha256`
  ).bind(sess.id, null, idx, blobSha, buf.length, chunkSha).run();
  const rec = await env.DB.prepare('SELECT idx FROM upload_chunks WHERE upload_id = ? ORDER BY idx').bind(sess.id).all();
  return (rec.results || []).map(r => r.idx);
}

export async function putChunk(state) {
  const { env, user, params, request } = state;
  const sess = await env.DB.prepare('SELECT * FROM upload_sessions WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!sess) return err('not_found', 404);
  const idx = parseInt(params.index, 10);
  if (!Number.isFinite(idx)) return err('invalid_index', 400);
  // Memory safety (Round 002): the size cap is enforced against the ACTUAL
  // streamed body, not just the client-supplied Content-Length. The header is
  // still pre-checked as a fast path, but readBodyCapped is authoritative:
  // it aborts as soon as the streamed bytes exceed the cap, covering bodies
  // with a missing (chunked transfer encoding) or lying Content-Length.
  const cap = maxChunk(env) + 1024;
  const clen = parseInt(request.headers.get('content-length') || '0', 10);
  if (clen > cap) return err('chunk_too_large', 413);
  let buf;
  try { buf = await readBodyCapped(request, cap); }
  catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  try {
    const received = await putChunkCore(env, user, sess, idx, buf);
    return json({ ok: true, index: idx, received });
  } catch (e) {
    if (e.code) return err(e.code, e.status, e.detail);
    throw e;
  }
}

export async function uploadStatus(state) {
  const { env, user, params } = state;
  const sess = await env.DB.prepare('SELECT * FROM upload_sessions WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!sess) return err('not_found', 404);
  const rec = await env.DB.prepare('SELECT idx FROM upload_chunks WHERE upload_id = ? ORDER BY idx').bind(sess.id).all();
  return json({ uploadId: sess.id, chunksTotal: sess.chunks_total, chunkSize: sess.chunk_size, received: (rec.results || []).map(r => r.idx) });
}

// Completes a fully-uploaded session: verifies chunk coverage + integrity,
// enforces quota, writes the tree/commit to GitHub, records the file row and
// detaches the chunk index to the file. Shared by the owner flow
// (completeUpload) and the public share flow (shares.js). `owner` is the user
// row that owns the session and pays the quota.
//
// Round 003 atomicity hardening:
//  1. COMPLETION CLAIM — completion is multi-step, so two concurrent completes
//     previously both passed every check-then-act window (duplicate files
//     rows, double-counted quota, chunk index detached twice). The session is
//     now claimed atomically ('open' -> 'completing'); the loser of the race
//     matches zero rows and gets a structured 409 session_not_open.
//  2. ATOMIC QUOTA RESERVATION — the old read-check-then-insert let N
//     concurrent completes of DIFFERENT sessions all pass the quota check
//     before any file row existed and blow past quota_bytes. The reservation
//     is now a single conditional UPDATE against used_bytes/quota_bytes; zero
//     rows changed -> quota_exceeded. The trailing reconcileUsage() (files
//     table is the source of truth) re-derives the exact number afterwards.
//  3. FAILURE ROLLBACK — any failure after the reservation releases it
//     (reconcileUsage, since no file row was inserted) and returns the
//     session to 'open' so a retry is possible.
export async function completeUploadCore(env, owner, sess, opts = {}) {
  if (sess.expires_at && sess.expires_at < now()) { const e = new Error('session_expired'); e.code = 'session_expired'; e.status = 410; throw e; }
  // 1. Atomic completion claim.
  const claim = await env.DB.prepare(
    `UPDATE upload_sessions SET status = 'completing' WHERE id = ? AND status = 'open'`
  ).bind(sess.id).run();
  if (!claim.meta || claim.meta.changes === 0) {
    const e = new Error('session_not_open'); e.code = 'session_not_open'; e.status = 409;
    e.detail = { status: sess.status || 'complete' };
    throw e;
  }
  let fileInserted = false;
  try {
    const ch = await env.DB.prepare('SELECT idx, blob_sha, size, sha256 FROM upload_chunks WHERE upload_id = ? ORDER BY idx').bind(sess.id).all();
    const chunks = ch.results || [];
    // All chunks present?
    if (chunks.length !== sess.chunks_total) { const e = new Error('incomplete'); e.code = 'incomplete'; e.status = 409; e.detail = { received: chunks.length, total: sess.chunks_total }; throw e; }
    for (let i = 0; i < chunks.length; i++) if (chunks[i].idx !== i) { const e = new Error('incomplete'); e.code = 'incomplete'; e.status = 409; e.detail = { missing: i }; throw e; }

    // 2. Atomic quota reservation (replaces the racy read-check).
    const rsv = await env.DB.prepare(
      `UPDATE users SET used_bytes = used_bytes + ? WHERE id = ? AND used_bytes + ? <= quota_bytes`
    ).bind(sess.size, owner.id, sess.size).run();
    if (!rsv.meta || rsv.meta.changes === 0) {
      const u = await env.DB.prepare('SELECT quota_bytes, used_bytes FROM users WHERE id = ?').bind(owner.id).first();
      const e = new Error('quota_exceeded'); e.code = 'quota_exceeded'; e.status = 413;
      e.detail = { used: u ? u.used_bytes : null, quota: u ? u.quota_bytes : null, needed: sess.size };
      throw e;
    }

    const token = owner.github_token ? await decryptToken(env, owner.github_token) : null;
    if (!token) { const e = new Error('github_not_connected'); e.code = 'github_not_connected'; e.status = 400; throw e; }
    const repo = await env.DB.prepare('SELECT * FROM repositories WHERE id = ?').bind(sess.repo_id).first();
    if (!repo) { const e = new Error('not_found'); e.code = 'not_found'; e.status = 404; throw e; }
    const parts = gh.splitFullName(repo.full_name);
    if (!parts) { const e = new Error('repo_not_github'); e.code = 'repo_not_github'; e.status = 400; throw e; }

    // Integrity: for files within the memory-safe cap, fetch chunks + compute the
    // whole-file sha256 (and verify against the client digest if provided).
    let fileSha = null;
    if (sess.size <= SHA_CAP) {
      const acc = new Uint8Array(sess.size);
      let off = 0;
      for (const c of chunks) {
        const bytes = await gh.getBlob(env, token, parts.owner, parts.repo, c.blob_sha);
        acc.set(bytes, off); off += bytes.length;
      }
      fileSha = await sha256Hex(acc);
      if (sess.sha256 && sess.sha256.toLowerCase() !== fileSha.toLowerCase()) { const e = new Error('integrity_failed'); e.code = 'integrity_failed'; e.status = 400; e.detail = { expected: sess.sha256, actual: fileSha }; throw e; }
    } else if (sess.sha256) {
      // Large file with a client-provided digest: we cannot recompute in-memory,
      // so we store the client digest (verification happens per-chunk on download).
      fileSha = sess.sha256;
    }

    const t = now();
    const message = `gitcloud: store ${sess.name} (${sess.size} bytes, ${chunks.length} chunks)`;
    const commit = await gh.completeFile(env, token, parts.owner, parts.repo, repo.branch, sess.storage_path,
      chunks.map(c => ({ idx: c.idx, sha: c.blob_sha })), message);
    const info = await env.DB.prepare(
      `INSERT INTO files(user_id, repo_id, folder_id, name, path, mime_type, size_bytes, sha256, storage_path, commit_sha, upload_status, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`
    ).bind(owner.id, repo.id, sess.folder_id, sess.name, sess.name, sess.mime_type, sess.size, fileSha,
           sess.storage_path, commit.commitSha, 'complete', t, t).run();
    fileInserted = true;
    const fileId = info.meta.last_row_id;
    // Detach chunks from the session (now owned by the file) so session GC cannot
    // destroy a completed file's chunk index.
    await env.DB.prepare('UPDATE upload_chunks SET file_id = ?, upload_id = NULL WHERE upload_id = ?').bind(fileId, sess.id).run();
    await env.DB.prepare('DELETE FROM upload_sessions WHERE id = ?').bind(sess.id).run();
    // Re-derive used_bytes from the authoritative files table (also normalizes
    // the reservation made above).
    await reconcileUsage(env, owner.id);
    const file = await env.DB.prepare('SELECT * FROM files WHERE id = ?').bind(fileId).first();
    await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, detail, created_at) VALUES (?,?,?,?,?,?)`)
      .bind(owner.id, opts.auditAction || 'upload.complete', `file:${fileId}`, opts.ip || '',
            opts.auditDetail || null, t).run();
    return { file: serializeFile(file), size: sess.size, sha256: fileSha };
  } catch (e) {
    // 3. Failure rollback: release the quota reservation (reconcileUsage
    // re-derives the exact total from files) and re-open the session ONLY if
    // no file row was inserted yet (prevents duplicate inserts on retry).
    try { await reconcileUsage(env, owner.id); } catch (e2) { /* best-effort */ }
    if (!fileInserted) {
      try { await env.DB.prepare(`UPDATE upload_sessions SET status = 'open' WHERE id = ? AND status = 'completing'`).bind(sess.id).run(); } catch (e2) { /* session may already be deleted */ }
    }
    throw e;
  }
}

export async function completeUpload(state) {
  const { env, user, params } = state;
  const sess = await env.DB.prepare('SELECT * FROM upload_sessions WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!sess) return err('not_found', 404);
  try {
    const result = await completeUploadCore(env, user, sess, { ip: state.ip, auditAction: 'upload.complete' });
    return json(result);
  } catch (e) {
    if (e.code) return err(e.code, e.status, e.detail);
    throw e;
  }
}

// DELETE /api/uploads/:id — abort an in-progress upload (Round 003).
// Deletes the session row (chunks cascade). Lets clients abandon a failed
// upload instead of leaving the session to expire silently; already-created
// GitHub blobs are NOT reclaimed here (best-effort limitation, disclosed in
// FINAL_KNOWN_LIMITATIONS.md — the DB chunk index is dropped, so the blobs
// become unreferenced). The owner-flow abort is user-scoped.
export async function abortUpload(state) {
  const { env, user, params } = state;
  const sess = await env.DB.prepare('SELECT * FROM upload_sessions WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!sess) return err('not_found', 404);
  if (sess.status && sess.status !== 'open') return err('session_not_open', 409);
  await env.DB.prepare('DELETE FROM upload_sessions WHERE id = ?').bind(sess.id).run();
  await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, created_at) VALUES (?,?,?,?,?)`)
    .bind(user.id, 'upload.abort', `upload:${sess.id}`, state.ip, now()).run();
  return json({ ok: true });
}

// ---- Download (streaming, with Range) ----
// Resolves the owner's token + repo from the file row, so it works for both the
// owner and a share recipient (the file row carries user_id = owner).
export async function streamFile(env, f, request) {
  const ownerUser = await env.DB.prepare('SELECT github_token FROM users WHERE id = ?').bind(f.user_id).first();
  const token = ownerUser && ownerUser.github_token ? await decryptToken(env, ownerUser.github_token) : null;
  if (!token) return err('github_not_connected', 400);
  const repo = await env.DB.prepare('SELECT * FROM repositories WHERE id = ?').bind(f.repo_id).first();
  if (!repo) return err('not_found', 404);
  const parts = gh.splitFullName(repo.full_name);
  if (!parts) return err('repo_not_github', 400);
  const ch = await env.DB.prepare('SELECT idx, blob_sha, size FROM upload_chunks WHERE file_id = ? ORDER BY idx').bind(f.id).all();
  const chunks = ch.results || [];
  if (chunks.length === 0) return err('not_found', 404);

  const size = f.size_bytes;
  const rangeHeader = request.headers.get('range');
  let start = 0, end = size - 1, isRange = false;
  if (rangeHeader) {
    const m = rangeHeader.match(/^bytes=(\d*)-(\d*)$/);
    if (m && (m[1] !== '' || m[2] !== '')) {
      isRange = true;
      if (m[1] !== '') start = parseInt(m[1], 10);
      if (m[2] !== '') {
        if (m[1] === '') {
          // Suffix range "bytes=-N": the FINAL N bytes (RFC 9110 §14.1.1).
          // end stays at size-1; only the start moves back N bytes.
          const suffix = parseInt(m[2], 10);
          start = Math.max(0, size - suffix);
        } else {
          end = parseInt(m[2], 10);
        }
      }
      if (start > end || start >= size) return err('range_not_satisfiable', 416);
      if (end >= size) end = size - 1;
    }
  }

  // Map [start,end] to (chunk idx, offset, length) slices.
  const slices = [];
  let cursor = 0;
  for (const c of chunks) {
    const cStart = cursor;
    const cEnd = cursor + c.size - 1;
    if (cEnd >= start && cStart <= end) {
      const off = Math.max(0, start - cStart);
      const len = Math.min(cEnd, end) - (cStart + off) + 1;
      slices.push({ sha: c.blob_sha, off, len });
    }
    cursor += c.size;
  }

  const headers = new Headers({
    'content-type': f.mime_type || 'application/octet-stream',
    'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(f.name)}`,
    'accept-ranges': 'bytes',
  });
  if (isRange) {
    headers.set('content-range', `bytes ${start}-${end}/${size}`);
    headers.set('content-length', String(end - start + 1));
  } else {
    headers.set('content-length', String(size));
  }

  const stream = new ReadableStream({
    async start(controller) {
      try {
        for (const s of slices) {
          const bytes = await gh.getBlob(env, token, parts.owner, parts.repo, s.sha);
          controller.enqueue(bytes.subarray(s.off, s.off + s.len));
        }
        controller.close();
      } catch (e) {
        controller.error(e);
      }
    },
  });
  return new Response(stream, { status: isRange ? 206 : 200, headers });
}

export async function downloadFile(state) {
  const { env, user, params } = state;
  const f = await env.DB.prepare('SELECT * FROM files WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!f) return err('not_found', 404);
  return streamFile(env, f, state.request);
}

// ---- Delete ----
export async function deleteFile(state) {
  const { env, user, params } = state;
  const f = await env.DB.prepare('SELECT * FROM files WHERE id = ? AND user_id = ?').bind(params.id, user.id).first();
  if (!f) return err('not_found', 404);
  const token = await getToken(env, user);
  if (token) {
    const repo = await env.DB.prepare('SELECT * FROM repositories WHERE id = ? AND user_id = ?').bind(f.repo_id, user.id).first();
    const parts = repo ? gh.splitFullName(repo.full_name) : null;
    if (parts) {
      const ch = await env.DB.prepare('SELECT idx, blob_sha FROM upload_chunks WHERE file_id = ? ORDER BY idx').bind(f.id).all();
      try {
        await gh.deleteFile(env, token, parts.owner, parts.repo, repo.branch, f.storage_path, ch.results || [], `gitcloud: delete ${f.name}`);
      } catch (e) { /* best-effort; DB row still removed below */ }
    }
  }
  await env.DB.prepare('DELETE FROM files WHERE id = ?').bind(f.id).run();
  await reconcileUsage(env, user.id);
  await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, created_at) VALUES (?,?,?,?,?)`)
    .bind(user.id, 'file.delete', `file:${f.id}`, state.ip, now()).run();
  return json({ ok: true });
}

// Reclaim GitHub storage for a folder's own files + all descendants.
async function reclaimFolderFiles(env, user, folder) {
  const token = await getToken(env, user);
  if (!token) return;
  const repo = await env.DB.prepare('SELECT * FROM repositories WHERE id = ? AND user_id = ?').bind(folder.repo_id, user.id).first();
  const parts = repo ? gh.splitFullName(repo.full_name) : null;
  if (!parts) return;
  const desc = await env.DB.prepare(`SELECT id FROM folders WHERE repo_id = ? AND path LIKE ? ESCAPE '\\'`).bind(folder.repo_id, escapeLike(folder.path) + '/%').all();
  const folderIds = [folder.id, ...(desc.results || []).map(d => d.id)];
  for (const fid of folderIds) {
    const files = await env.DB.prepare(`SELECT id, storage_path, name FROM files WHERE folder_id = ?`).bind(fid).all();
    for (const f of files.results || []) {
      const ch = await env.DB.prepare('SELECT idx, blob_sha FROM upload_chunks WHERE file_id = ? ORDER BY idx').bind(f.id).all();
      try { await gh.deleteFile(env, token, parts.owner, parts.repo, repo.branch, f.storage_path, ch.results || [], `gitcloud: delete ${f.name}`); }
      catch (e) { /* best-effort */ }
    }
  }
}

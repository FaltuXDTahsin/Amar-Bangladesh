// Repository management: connect/list/create/update/delete + GitHub connect.

import { json, err } from './response.js';
import { now, reconcileUsage } from './db.js';
import { decryptToken, encryptToken } from './security.js';
import { readJsonCapped } from './files.js';
import * as gh from './github.js';
import { serializeRepo } from './serialize.js';

async function getToken(env, user) {
  if (!user.github_token) return null;
  return await decryptToken(env, user.github_token);
}

async function repoUsage(env, repoId) {
  const row = await env.DB.prepare(
    `SELECT COALESCE(SUM(size_bytes),0) AS bytes, COUNT(*) AS cnt FROM files WHERE repo_id = ? AND upload_status = 'complete'`
  ).bind(repoId).first();
  const bytes = row ? row.bytes : 0;
  return { bytes, onDiskBytes: bytes, fileCount: row ? row.cnt : 0 };
}

async function loadRepoOwned(env, user, id) {
  const r = await env.DB.prepare('SELECT * FROM repositories WHERE id = ? AND user_id = ?').bind(id, user.id).first();
  return r;
}

export async function list(state) {
  const { env, user } = state;
  const { results } = await env.DB.prepare('SELECT * FROM repositories WHERE user_id = ? ORDER BY created_at ASC').bind(user.id).all();
  const repos = [];
  for (const r of results) repos.push(serializeRepo(r, await repoUsage(env, r.id)));
  return json({ repos, total: repos.length });
}

export async function create(state) {
  const { env, user, request } = state;
  let body = {};
  try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const name = String(body.name || '').trim();
  if (!name) return err('name_required', 400);
  const provider = body.provider === 'local' ? 'local' : 'github';
  const branch = String(body.branch || 'main').trim() || 'main';
  const fullName = String(body.fullName || '').trim();
  const parts = gh.splitFullName(fullName);
  if (provider === 'github' && !parts) return err('invalid_full_name', 400);

  // For GitHub-backed repos, verify reachability with the user's token.
  let githubRepoId = body.githubRepoId || null;
  if (provider === 'github') {
    const token = await getToken(env, user);
    if (!token) return err('github_not_connected', 400, 'Connect a GitHub account first.');
    try {
      await gh.ensureBranch(env, token, parts.owner, parts.repo, branch);
    } catch (e) {
      // Round 003: e.message previously leaked the constructed upstream path
      // (owner/repo/branch) plus up to 300 chars of GitHub's response body
      // into the API response. Log it server-side; return a static code.
      console.error('[gitcloud] repo reachability check failed:', e.status || 0, e.code || '');
      return err('github_repo_unreachable', 400, 'The repository could not be reached with the connected GitHub account. Check owner/repo/branch and token scope.');
    }
  }

  const t = now();
  let info;
  try {
    info = await env.DB.prepare(
      `INSERT INTO repositories(user_id, name, full_name, provider, github_repo_id, branch, description, storage_root, enabled, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`
    ).bind(user.id, name, fullName || null, provider, githubRepoId, branch, body.description || null, body.storageRoot || null, 1, t, t).run();
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) return err('repo_name_taken', 409);
    throw e;
  }
  const r = await env.DB.prepare('SELECT * FROM repositories WHERE id = ?').bind(info.meta.last_row_id).first();
  await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, created_at) VALUES (?,?,?,?,?)`)
    .bind(user.id, 'repo.create', `repo:${r.id}`, state.ip, t).run();
  return json({ repo: serializeRepo(r, await repoUsage(env, r.id)) });
}

export async function get(state) {
  const { env, user, params } = state;
  const r = await loadRepoOwned(env, user, params.id);
  if (!r) return err('not_found', 404);
  return json({ repo: serializeRepo(r, await repoUsage(env, r.id)) });
}

export async function update(state) {
  const { env, user, params, request } = state;
  const r = await loadRepoOwned(env, user, params.id);
  if (!r) return err('not_found', 404);
  let body = {};
  try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  // Light validation: names/branches must stay non-empty after trim; they are
  // stored fields used by the GitHub API layer.
  if (body.name !== undefined && !String(body.name).trim()) return err('name_required', 400);
  if (body.branch !== undefined && !String(body.branch).trim()) return err('branch_required', 400);
  const t = now();
  const fields = [];
  const args = [];
  for (const k of ['name', 'description', 'branch', 'storage_root']) {
    const val = k === 'storage_root' && body.storage_root === undefined ? body.storageRoot : body[k];
    if (val !== undefined) {
      fields.push(`${k} = ?`);
      args.push(val === null ? null : String(val).trim());
    }
  }
  if (body.enabled !== undefined) { fields.push('enabled = ?'); args.push(body.enabled ? 1 : 0); }
  fields.push('updated_at = ?'); args.push(t);
  args.push(r.id);
  try {
    await env.DB.prepare(`UPDATE repositories SET ${fields.join(', ')} WHERE id = ?`).bind(...args).run();
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) return err('repo_name_taken', 409);
    throw e;
  }
  const updated = await env.DB.prepare('SELECT * FROM repositories WHERE id = ?').bind(r.id).first();
  return json({ repo: serializeRepo(updated, await repoUsage(env, updated.id)) });
}

export async function remove(state) {
  const { env, user, params } = state;
  const r = await loadRepoOwned(env, user, params.id);
  if (!r) return err('not_found', 404);
  // Best-effort: remove each file's chunk subtree from GitHub.
  if (r.provider === 'github') {
    const token = await getToken(env, user);
    if (token) {
      const parts = gh.splitFullName(r.full_name);
      if (parts) {
        const files = await env.DB.prepare(`SELECT f.id, f.storage_path FROM files f WHERE f.repo_id = ?`).bind(r.id).all();
        for (const f of files.results || []) {
          const ch = await env.DB.prepare('SELECT idx, blob_sha FROM upload_chunks WHERE file_id = ? ORDER BY idx').bind(f.id).all();
          try { await gh.deleteFile(env, token, parts.owner, parts.repo, r.branch, f.storage_path, ch.results || [], `gitcloud: delete file on repo delete`); }
          catch (e) { /* best-effort */ }
        }
      }
    }
  }
  await env.DB.prepare('DELETE FROM repositories WHERE id = ?').bind(r.id).run();
  await reconcileUsage(env, user.id);
  await env.DB.prepare(`INSERT INTO audit_log(user_id, action, target, ip, created_at) VALUES (?,?,?,?,?)`)
    .bind(user.id, 'repo.delete', `repo:${r.id}`, state.ip, now()).run();
  return json({ ok: true });
}

// GET /api/repos/github/list — list the user's GitHub repositories.
export async function githubList(state) {
  const { env, user } = state;
  const token = await getToken(env, user);
  if (!token) return err('github_not_connected', 400);
  const repos = await gh.listRepos(env, token);
  return json({ repos });
}

// POST /api/repos/github/connect { token } — store a PAT (validated).
export async function githubConnect(state) {
  const { env, user, request } = state;
  let body = {};
  try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const token = String(body.token || '').trim();
  if (!token) return err('token_required', 400);
  let profile;
  try { profile = await gh.getUser(env, token); }
  catch (e) {
    // Round 003: no e.message passthrough (same leak class as repo create).
    console.error('[gitcloud] PAT validation failed: http_status=', e.status || 0);
    return err('github_token_invalid', 400, 'GitHub rejected this token.');
  }
  const enc = await encryptToken(env, token);
  await env.DB.prepare(
    `UPDATE users SET github_token=?, github_id=COALESCE(github_id,?), avatar_url=COALESCE(avatar_url,?), updated_at=? WHERE id=?`
  ).bind(enc, profile.id, profile.avatar_url, now(), user.id).run();
  return json({ ok: true, github: { login: profile.login, id: profile.id, avatar: profile.avatar_url } });
}

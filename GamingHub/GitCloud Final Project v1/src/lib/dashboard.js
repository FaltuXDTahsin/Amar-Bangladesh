// Dashboard, account, and admin invite management.

import { json, err } from './response.js';
import { reconcileUsage, now } from './db.js';
import * as invites from './invites.js';
import { readJsonCapped } from './files.js';

export async function dashboard(state) {
  const { env, user } = state;
  await reconcileUsage(env, user.id);
  const u = await env.DB.prepare('SELECT quota_bytes, used_bytes FROM users WHERE id = ?').bind(user.id).first();
  const used = u.used_bytes; const quota = u.quota_bytes;
  const free = Math.max(0, quota - used);
  const percent = quota ? Math.min(100, Math.round(used / quota * 100)) : 0;

  const counts = await env.DB.prepare(
    `SELECT
       (SELECT COUNT(*) FROM repositories WHERE user_id=?) AS repos,
       (SELECT COUNT(*) FROM files WHERE user_id=? AND upload_status='complete') AS files,
       (SELECT COUNT(*) FROM folders WHERE user_id=?) AS folders,
       (SELECT COUNT(*) FROM shares WHERE owner_id=?) AS shares`
  ).bind(user.id, user.id, user.id, user.id).first();

  const reposRes = await env.DB.prepare(
    `SELECT r.id, r.name, r.provider, r.full_name, r.enabled,
       (SELECT COUNT(*) FROM files WHERE repo_id=r.id AND upload_status='complete') AS file_count,
       (SELECT COALESCE(SUM(size_bytes),0) FROM files WHERE repo_id=r.id AND upload_status='complete') AS size_bytes
     FROM repositories r WHERE r.user_id=? ORDER BY r.created_at ASC`
  ).bind(user.id).all();
  const repos = (reposRes.results || []).map(r => ({
    id: r.id, name: r.name, provider: r.provider, fullName: r.full_name, enabled: !!r.enabled,
    fileCount: r.file_count, sizeBytes: r.size_bytes, onDiskBytes: r.size_bytes,
  }));

  const recent = await env.DB.prepare(
    `SELECT f.id, f.name, f.size_bytes, f.repo_id, f.created_at, r.name AS repo_name
     FROM files f LEFT JOIN repositories r ON r.id=f.repo_id
     WHERE f.user_id=? AND f.upload_status='complete'
     ORDER BY f.created_at DESC LIMIT 10`
  ).bind(user.id).all();

  const activity = await env.DB.prepare(
    `SELECT action, target, created_at FROM audit_log WHERE user_id=? ORDER BY created_at DESC LIMIT 15`
  ).bind(user.id).all();

  return json({
    usage: { used, quota, free, percent },
    counts: { repos: counts.repos, files: counts.files, folders: counts.folders, shares: counts.shares },
    repos,
    recent: (recent.results || []).map(r => ({ id: r.id, name: r.name, size_bytes: r.size_bytes, repo_id: r.repo_id, created_at: r.created_at, repo_name: r.repo_name })),
    activity: (activity.results || []).map(a => ({ action: a.action, target: a.target, created_at: a.created_at })),
  });
}

export async function account(state) {
  const { env, user } = state;
  await reconcileUsage(env, user.id);
  const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(user.id).first();
  return json({
    user: {
      id: u.id, username: u.username, display_name: u.display_name, email: u.email, avatar_url: u.avatar_url,
      quota_bytes: u.quota_bytes, used_bytes: u.used_bytes, github_id: u.github_id, is_admin: !!u.is_admin, created_at: u.created_at,
    },
    github: { connected: !!u.github_id },
    quota: { used: u.used_bytes, quota: u.quota_bytes },
  });
}

function requireAdmin(state) {
  if (!state.user || !state.user.is_admin) return err('forbidden', 403, 'Admin only.');
  return null;
}

export async function listInvites(state) {
  const e = requireAdmin(state); if (e) return e;
  const { env } = state;
  return json({ invites: await invites.listInvites(env) });
}

export async function createInvite(state) {
  const e = requireAdmin(state); if (e) return e;
  const { env, user, request } = state;
  let body = {};
  try { body = await readJsonCapped(request); } catch (e) { if (e.code) return err(e.code, e.status); throw e; }
  const maxUses = Math.max(1, parseInt(body.maxUses, 10) || 1);
  const note = body.note ? String(body.note).slice(0, 300) : null;
  const inv = await invites.createInvite(env, user.id, { maxUses, note });
  return json({ invite: inv });
}

export async function disableInvite(state) {
  const e = requireAdmin(state); if (e) return e;
  const { env, params } = state;
  await invites.disableInvite(env, params.code);
  return json({ ok: true });
}

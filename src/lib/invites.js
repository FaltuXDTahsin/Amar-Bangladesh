// Invitation codes — the registration gate. Random visitors cannot gain access;
// a user is approved only if they hold a valid invite code or are an
// administrator configured via ADMIN_GITHUB_LOGINS.

import { randomId } from './security.js';
import { now } from './db.js';

export async function createInvite(env, createdBy, { maxUses = 1, note = null } = {}) {
  // Round 003: 64-bit code (16 hex chars) instead of 48-bit. Online guessing
  // must traverse a full OAuth round-trip per attempt, but with no expiry on
  // invites the larger space materially raises the cost of a long-running
  // guessing campaign. (Invite expiry remains a documented non-goal for now:
  // it needs UI + admin workflow support.)
  const code = 'GC-' + randomId(16).toUpperCase();
  await env.DB.prepare(
    `INSERT INTO invites(code, created_by, max_uses, use_count, note, created_at, disabled)
     VALUES (?,?,?,?,?,?,?)`
  ).bind(code, createdBy || null, maxUses, 0, note, now(), 0).run();
  return firstByCode(env, code);
}

export async function listInvites(env) {
  const { results } = await env.DB.prepare(
    `SELECT code, created_by, max_uses, use_count, note, created_at, disabled FROM invites ORDER BY created_at DESC`
  ).all();
  return results;
}

export async function disableInvite(env, code) {
  await env.DB.prepare('UPDATE invites SET disabled = 1 WHERE code = ?').bind(code).run();
}

export async function firstByCode(env, code) {
  return env.DB.prepare('SELECT * FROM invites WHERE code = ?').bind(code).first();
}

// Is the code valid and still has uses remaining?
export function isValid(invite) {
  return !!invite && !invite.disabled && invite.use_count < invite.max_uses;
}

// Atomically consume one use. Returns true on success.
export async function consume(env, code) {
  const invite = await firstByCode(env, code);
  if (!isValid(invite)) return false;
  const res = await env.DB.prepare(
    `UPDATE invites SET use_count = use_count + 1 WHERE code = ? AND use_count < max_uses AND disabled = 0`
  ).bind(code).run();
  return (res.meta && res.meta.changes > 0);
}

export function adminLogins(env) {
  return (env.ADMIN_GITHUB_LOGINS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
}

export function isAdminLogin(env, login) {
  return !!login && adminLogins(env).includes(String(login).toLowerCase());
}

// D1 database helpers. All async (D1 is request/response over a binding).

export const now = () => Math.floor(Date.now() / 1000);

// Bind args safely. better-sqlite3 used `?` placeholders; D1 uses the same
// with `.bind(...args)`.
export async function first(env, sql, ...args) {
  return env.DB.prepare(sql).bind(...args).first();
}

export async function all(env, sql, ...args) {
  const r = await env.DB.prepare(sql).bind(...args).all();
  return r.results;
}

export async function run(env, sql, ...args) {
  return env.DB.prepare(sql).bind(...args).run();
}

export async function loadUser(env, userId) {
  return first(env,
    `SELECT id, github_id, username, display_name, email, avatar_url, github_token,
            quota_bytes, used_bytes, is_admin, approved, created_at, updated_at
     FROM users WHERE id = ?`, userId);
}

// Recompute used_bytes from the files table (authoritative source of truth).
export async function reconcileUsage(env, userId) {
  await env.DB.prepare(
    `UPDATE users SET used_bytes = COALESCE(
       (SELECT SUM(size_bytes) FROM files WHERE user_id = ? AND upload_status = 'complete'), 0)
     WHERE id = ?`
  ).bind(userId, userId).run();
}

// Hex sha256 of a Uint8Array/ArrayBuffer (for file integrity).
export async function sha256Hex(bytes) {
  const buf = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
  return [...digest].map(b => b.toString(16).padStart(2, '0')).join('');
}

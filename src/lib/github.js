// GitHub Git Data API client — chunked object storage in a GitHub repository.
//
// Storage model: a file's chunks are stored as Git blobs. On upload completion
// a single tree (referencing every chunk blob at `files/<fileId>/chunk-<idx>`)
// and a single commit are created and the branch ref is advanced — one commit
// per file, not per chunk. Download streams the chunk blobs in index order and
// concatenates them (reconstruction). Delete removes the `files/<fileId>/`
// subtree via a tree with null sha entries + one commit.
//
// When env.GITHUB_MOCK === '1' the same interface is backed by an in-process
// mock (githubMock.js) so the orchestrator can be tested without credentials.
//
// When GITHUB_MOCK is not set, the REAL client below runs. Its endpoints can
// be redirected with env.GITHUB_API_BASE (default https://api.github.com) —
// this supports GitHub Enterprise Server deployments and wire-level testing of
// the real code path (see tests/github-wire.test.js).

import { mock } from './githubMock.js';
import { mockModeActive } from './security.js';

const DEFAULT_API = 'https://api.github.com';

export function apiBase(env) {
  const b = String(env && env.GITHUB_API_BASE || '').trim().replace(/\/+$/, '');
  return b || DEFAULT_API;
}

function b64(bytes) {
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
}

async function gh(env, token, path, { method = 'GET', body, raw = false, accept } = {}) {
  const headers = {
    'Authorization': `Bearer ${token}`,
    'User-Agent': 'gitcloud-web',
    'Accept': accept || 'application/vnd.github+json',
  };
  if (body !== undefined && !raw) headers['Content-Type'] = 'application/json';
  const res = await fetch(apiBase(env) + path, {
    method,
    headers,
    body: body === undefined ? undefined : (raw ? body : JSON.stringify(body)),
  });
  if (!res.ok) {
    let detail = '';
    try { detail = (await res.text()).slice(0, 300); } catch (e) {}
    const e = new Error(`github ${method} ${path} -> ${res.status}: ${detail}`);
    e.status = res.status; e.githubDetail = detail;
    throw e;
  }
  if (raw) return res;
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) return res.json();
  return res.text();
}

const real = {
  async getUser(env, token) {
    const p = await gh(env, token, `/user`);
    return { id: p.id, login: p.login, name: p.name || p.login, email: p.email || null, avatar_url: p.avatar_url || null };
  },
  async listRepos(env, token) {
    const repos = await gh(env, token, '/user/repos?per_page=100&sort=updated');
    return repos.map(r => ({ id: r.id, name: r.name, full_name: r.full_name, default_branch: r.default_branch, private: r.private }));
  },
  async ensureBranch(env, token, owner, repo, branch) {
    // 404/403 -> throw (route maps to github_repo_unreachable)
    await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/branches/${encodeURIComponent(branch)}`);
    return true;
  },
  async createBlob(env, token, owner, repo, bytes) {
    const r = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/blobs`,
      { method: 'POST', body: { content: b64(bytes), encoding: 'base64' } });
    return r.sha;
  },
  async getBlob(env, token, owner, repo, sha) {
    // Raw media type returns the blob content as bytes directly.
    const res = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/blobs/${encodeURIComponent(sha)}`,
      { accept: 'application/vnd.github.raw', raw: true });
    return new Uint8Array(await res.arrayBuffer());
  },
  async completeFile(env, token, owner, repo, branch, filePath, chunks, message) {
    const ref = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/refs/heads/${encodeURIComponent(branch)}`);
    const parentSha = ref.object.sha;
    const parentCommit = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/commits/${encodeURIComponent(parentSha)}`);
    const baseTree = parentCommit.tree.sha;
    const tree = chunks.map(c => ({
      path: `${filePath}/chunk-${c.idx}`, mode: '100644', type: 'blob', sha: c.sha,
    }));
    const newTree = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees`,
      { method: 'POST', body: { base_tree: baseTree, tree } });
    const newCommit = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/commits`,
      { method: 'POST', body: { message, tree: newTree.sha, parents: [parentSha] } });
    await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/refs/heads/${encodeURIComponent(branch)}`,
      { method: 'PATCH', body: { sha: newCommit.sha, force: false } });
    return { commitSha: newCommit.sha };
  },
  async deleteFile(env, token, owner, repo, branch, filePath, chunks, message) {
    const ref = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/refs/heads/${encodeURIComponent(branch)}`);
    const parentSha = ref.object.sha;
    const parentCommit = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/commits/${encodeURIComponent(parentSha)}`);
    const baseTree = parentCommit.tree.sha;
    // null sha removes each path; one entry per chunk file under filePath/.
    const tree = chunks.map(c => ({
      path: `${filePath}/chunk-${c.idx}`, mode: '100644', type: 'blob', sha: null,
    }));
    const newTree = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees`,
      { method: 'POST', body: { base_tree: baseTree, tree } });
    const newCommit = await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/commits`,
      { method: 'POST', body: { message, tree: newTree.sha, parents: [parentSha] } });
    await gh(env, token, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/refs/heads/${encodeURIComponent(branch)}`,
      { method: 'PATCH', body: { sha: newCommit.sha, force: false } });
    return true;
  },
};

// Mock routing is gated on mockModeActive (explicit development + GITHUB_MOCK=1).
// In production — or any environment without an explicit NODE_ENV=development —
// the in-memory mock is NEVER selected, even if GITHUB_MOCK=1 is mistakenly set:
// a production deployment must fail safely against the real GitHub API (e.g.
// github_not_connected) instead of silently "storing" files in an in-process
// mock that evaporates on restart.
function api(env) { return mockModeActive(env) ? mock : real; }

// Test/diagnostic predicate: is the in-process mock backend selected for this
// environment? (Exported for the Round 002 production/mock regression matrix.)
export function usingMock(env) { return mockModeActive(env); }

export const getUser = (env, token) => api(env).getUser(env, token);
export const listRepos = (env, token) => api(env).listRepos(env, token);
export const ensureBranch = (env, token, owner, repo, branch) => api(env).ensureBranch(env, token, owner, repo, branch);
export const createBlob = (env, token, owner, repo, bytes) => api(env).createBlob(env, token, owner, repo, bytes);
export const getBlob = (env, token, owner, repo, sha) => api(env).getBlob(env, token, owner, repo, sha);
export const completeFile = (env, token, owner, repo, branch, filePath, chunks, message) =>
  api(env).completeFile(env, token, owner, repo, branch, filePath, chunks, message);
export const deleteFile = (env, token, owner, repo, branch, filePath, chunks, message) =>
  api(env).deleteFile(env, token, owner, repo, branch, filePath, chunks, message);

// Split "owner/repo" full name; returns {owner, repo} or null.
// Round 003: "." and ".." segments are rejected — they previously passed the
// [\w.-]+ regex and produced paths like /repos/../x/... (URL normalization
// then sent the request somewhere unintended). Defense in depth: the owner
// segment is also URI-encoded everywhere below.
export function splitFullName(fullName) {
  if (!fullName || typeof fullName !== 'string') return null;
  const m = fullName.trim().match(/^([\w.-]+)\/([\w.-]+)$/);
  if (!m) return null;
  if (m[1] === '.' || m[1] === '..' || m[2] === '.' || m[2] === '..') return null;
  return { owner: m[1], repo: m[2] };
}

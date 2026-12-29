// In-process mock of the GitHub Git Data API, used ONLY when env.GITHUB_MOCK
// === '1' (local tests / dev preview without credentials). It emulates blobs,
// trees, commits and refs so the chunked-storage orchestrator can be exercised
// end-to-end without touching the real GitHub API. Never active in production.

const blobs = new Map();      // sha -> Uint8Array (content-addressed)
const trees = new Map();      // treeSha -> Map(path -> { mode, type, sha })
const commits = new Map();    // commitSha -> { treeSha, parents, message }
const refs = new Map();       // `${owner}/${repo}:${branch}` -> commitSha (head)

function key(owner, repo, branch) { return `${owner}/${repo}:${branch}`; }

async function sha1(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const d = new Uint8Array(await crypto.subtle.digest('SHA-1', buf));
  return [...d].map(b => b.toString(16).padStart(2, '0')).join('');
}

function emptyTree() { return new Map(); }

function refHead(owner, repo, branch) {
  return refs.get(key(owner, repo, branch)); // commitSha or undefined
}

export const mock = {
  async getUser(_env, _token) {
    return { id: 101010, login: 'mock-user', name: 'Mock User', email: 'mock@example.com', avatar_url: 'https://mock/avatar.png' };
  },
  async listRepos(_env, _token) {
    return [
      { id: 1, name: 'mock-repo', full_name: 'mock-user/mock-repo', default_branch: 'main', private: false },
      { id: 2, name: 'mock-store', full_name: 'mock-user/mock-store', default_branch: 'main', private: true },
    ];
  },
  async ensureBranch(_env, _token, owner, repo, branch) {
    // Treat any owner/repo/branch as reachable in mock mode.
    if (!refs.has(key(owner, repo, branch))) {
      // Seed an empty initial commit so the ref exists.
      const tSha = 'tree-empty-' + Math.random().toString(36).slice(2, 10);
      trees.set(tSha, emptyTree());
      const cSha = 'commit-init-' + Math.random().toString(36).slice(2, 10);
      commits.set(cSha, { treeSha: tSha, parents: [], message: 'init' });
      refs.set(key(owner, repo, branch), cSha);
    }
    return true;
  },
  async createBlob(_env, _token, owner, repo, bytes) {
    // Real GitHub blob sha = sha1("blob <len>\0<content>").
    const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const header = new TextEncoder().encode(`blob ${u.length}\u0000`);
    const combined = new Uint8Array(header.length + u.length);
    combined.set(header, 0); combined.set(u, header.length);
    const sha = await sha1(combined);
    blobs.set(sha, u);
    return sha;
  },
  async getBlob(_env, _token, _owner, _repo, sha) {
    const b = blobs.get(sha);
    if (!b) { const e = new Error('blob not found'); e.status = 404; throw e; }
    return b;
  },
  async completeFile(env, _token, owner, repo, branch, filePath, chunks, message) {
    await this.ensureBranch(env, _token, owner, repo, branch);
    const headCommit = refHead(owner, repo, branch);
    const baseTreeSha = commits.get(headCommit).treeSha;
    const base = new Map(trees.get(baseTreeSha) || emptyTree());
    for (const c of chunks) base.set(`${filePath}/chunk-${c.idx}`, { mode: '100644', type: 'blob', sha: c.sha });
    const tSha = 'tree-' + Math.random().toString(36).slice(2, 12);
    trees.set(tSha, base);
    const cSha = 'commit-' + Math.random().toString(36).slice(2, 12);
    commits.set(cSha, { treeSha: tSha, parents: [headCommit], message });
    refs.set(key(owner, repo, branch), cSha);
    return { commitSha: cSha };
  },
  async deleteFile(env, _token, owner, repo, branch, filePath, _chunks, message) {
    await this.ensureBranch(env, _token, owner, repo, branch);
    const headCommit = refHead(owner, repo, branch);
    const baseTreeSha = commits.get(headCommit).treeSha;
    const base = new Map(trees.get(baseTreeSha) || emptyTree());
    const prefix = `${filePath}/`;
    for (const p of [...base.keys()]) if (p.startsWith(prefix)) base.delete(p);
    const tSha = 'tree-' + Math.random().toString(36).slice(2, 12);
    trees.set(tSha, base);
    const cSha = 'commit-' + Math.random().toString(36).slice(2, 12);
    commits.set(cSha, { treeSha: tSha, parents: [headCommit], message });
    refs.set(key(owner, repo, branch), cSha);
    return true;
  },
  // Test helper: reset state between test runs.
  _reset() { blobs.clear(); trees.clear(); commits.clear(); refs.clear(); },
};

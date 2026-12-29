/* GitCloud API client. Handles CSRF token, JSON + raw requests, and auth state. */
(function () {
  'use strict';
  const csrfCookie = () => {
    const m = document.cookie.match(/(?:^|;)\s*_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : '';
  };

  async function req(path, opts = {}) {
    opts.headers = opts.headers || {};
    const method = (opts.method || 'GET').toUpperCase();
    const mutating = !/^(GET|HEAD|OPTIONS)$/.test(method);
    // Round 003: matches the narrowed server-side CSRF exemption exactly
    // (src/lib/csrf.js) — /auth/logout is NOT exempt anymore, so mutating
    // requests to it must carry the X-CSRF-Token header.
    const csrfExempt = ['/auth/github', '/auth/test-login', '/s/', '/api/share/'].some(p => path.startsWith(p));
    if (mutating && !csrfExempt) {
      const tok = csrfCookie();
      if (tok) opts.headers['X-CSRF-Token'] = tok;
    }
    let body = opts.body;
    if (body && typeof body === 'object' && !(body instanceof ArrayBuffer) && !(body instanceof Blob) && !(body instanceof FormData) && !(body instanceof Uint8Array)) {
      opts.headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }
    opts.body = body;
    opts.credentials = 'same-origin';
    const res = await fetch(path, opts);
    const ct = res.headers.get('content-type') || '';
    let data = null;
    if (ct.includes('application/json')) data = await res.json();
    else if (ct.includes('text/')) data = await res.text();
    else { try { data = await res.text(); } catch { data = null; } }
    if (!res.ok) {
      const err = new Error((data && (data.error || data)) || ('HTTP ' + res.status));
      err.status = res.status; err.payload = data;
      throw err;
    }
    return data;
  }

  const API = {
    me: () => req('/api/me'),
    health: () => req('/api/health'),
    githubAuthUrl: (next, invite) => {
      const p = new URLSearchParams({ next: next || '/dashboard' });
      if (invite) p.set('invite', invite);
      return req(`/api/auth/github/url?${p.toString()}`);
    },
    testLogin: (body) => req('/auth/test-login', { method: 'POST', body }),
    logout: () => req('/auth/logout', { method: 'POST' }),
    dashboard: () => req('/api/dashboard'),
    account: () => req('/api/account'),
    listRepos: () => req('/api/repos'),
    getRepo: (id) => req('/api/repos/' + id),
    createRepo: (body) => req('/api/repos', { method: 'POST', body }),
    updateRepo: (id, body) => req('/api/repos/' + id, { method: 'PATCH', body }),
    deleteRepo: (id) => req('/api/repos/' + id, { method: 'DELETE' }),
    githubRepos: () => req('/api/repos/github/list'),
    githubConnect: (token) => req('/api/repos/github/connect', { method: 'POST', body: { token } }),
    listFolders: (repoId, parentId) => {
      const p = new URLSearchParams();
      if (parentId !== null && parentId !== undefined) p.set('parent', parentId);
      const qs = p.toString();
      return req(`/api/repos/${repoId}/folders` + (qs ? `?${qs}` : ''));
    },
    createFolder: (repoId, body) => req(`/api/repos/${repoId}/folders`, { method: 'POST', body }),
    renameFolder: (id, body) => req(`/api/folders/${id}`, { method: 'PATCH', body }),
    deleteFolder: (id) => req(`/api/folders/${id}`, { method: 'DELETE' }),
    listFiles: (repoId, folderId, q, page) => {
      const p = new URLSearchParams();
      if (folderId !== null && folderId !== undefined) p.set('folder', folderId);
      if (q) p.set('q', q);
      if (page) p.set('page', page);
      return req(`/api/repos/${repoId}/files?${p.toString()}`);
    },
    startUpload: (repoId, body) => req(`/api/repos/${repoId}/files/start`, { method: 'POST', body }),
    uploadStatus: (id) => req(`/api/uploads/${id}`),
    putChunk: (id, index, buf) => req(`/api/uploads/${id}/chunks/${index}`, { method: 'POST', body: buf, headers: { 'Content-Type': 'application/octet-stream' } }),
    completeUpload: (id) => req(`/api/uploads/${id}/complete`, { method: 'POST' }),
    downloadFile: (id) => { window.location.href = `/api/files/${id}/download`; },
    fileMeta: (id) => req(`/api/files/${id}`),
    renameFile: (id, body) => req(`/api/files/${id}`, { method: 'PATCH', body }),
    deleteFile: (id) => req(`/api/files/${id}`, { method: 'DELETE' }),
    listShares: () => req('/api/shares'),
    createShare: (body) => req('/api/shares', { method: 'POST', body }),
    updateShare: (id, body) => req(`/api/shares/${id}`, { method: 'PATCH', body }),
    revokeShare: (id) => req(`/api/shares/${id}`, { method: 'DELETE' }),
    listInvites: () => req('/api/invites'),
    createInvite: (body) => req('/api/invites', { method: 'POST', body }),
    disableInvite: (code) => req(`/api/invites/${encodeURIComponent(code)}`, { method: 'DELETE' }),
  };

  // Formatting helpers.
  const fmt = {
    bytes(n) {
      if (n == null || isNaN(n)) return '—';
      const u = ['B','KB','MB','GB','TB']; let i = 0; let v = n;
      while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
      return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
    },
    date(ts) { return ts ? new Date(ts * 1000).toLocaleString() : '—'; },
    rel(ts) {
      if (!ts) return '—';
      const s = (Date.now()/1000 - ts); const m = s/60, h = m/60, d = h/24;
      if (s < 60) return 'just now';
      if (m < 60) return Math.floor(m) + 'm ago';
      if (h < 24) return Math.floor(h) + 'h ago';
      if (d < 30) return Math.floor(d) + 'd ago';
      return new Date(ts*1000).toLocaleDateString();
    },
    icon(name, mime) {
      const ext = (name || '').split('.').pop().toLowerCase();
      if (['png','jpg','jpeg','gif','webp','svg','bmp'].includes(ext)) return '🖼️';
      if (['mp4','mov','mkv','avi','webm'].includes(ext)) return '🎬';
      if (['mp3','wav','flac','ogg','m4a'].includes(ext)) return '🎵';
      if (['zip','rar','7z','tar','gz'].includes(ext)) return '🗜️';
      if (['pdf'].includes(ext)) return '📕';
      if (['doc','docx','txt','md','rtf'].includes(ext)) return '📄';
      if (['xls','xlsx','csv'].includes(ext)) return '📊';
      if (['js','ts','py','go','rs','java','c','cpp','rb','json','yml','yaml','sh'].includes(ext)) return '📜';
      if (mime && mime.startsWith('image/')) return '🖼️';
      if (mime && mime.startsWith('video/')) return '🎬';
      if (mime && mime.startsWith('audio/')) return '🎵';
      return '📦';
    },
  };

  window.GC = { API, fmt, csrfCookie };
})();

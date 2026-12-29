/* GitCloud SPA: hash router + views. Vanilla JS, no framework. */
(function () {
  'use strict';
  const { API, fmt } = window.GC;
  const app = document.getElementById('app');
  const mainNav = document.getElementById('mainNav');
  const loginBtn = document.getElementById('loginBtn');
  const logoutBtn = document.getElementById('logoutBtn');
  const hamburger = document.getElementById('hamburger');
  const footerStatus = document.getElementById('footerStatus');

  let state = { user: null, csrf: null, github: { oauthConfigured: false, inviteGated: true, adminConfigured: false, mock: false } };

  // ---- Tiny helpers ----
  const h = (tag, attrs, ...kids) => {
    const el = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (k === 'class') el.className = v;
      else if (k === 'html') el.innerHTML = v;
      else if (k === 'on') for (const [evt, fn] of Object.entries(v)) el.addEventListener(evt, fn);
      else if (k.startsWith('data-')) el.setAttribute(k, v);
      else if (v !== null) {
        // Prefer the IDL property when it's writable (e.g. id, className, value),
        // but fall back to setAttribute for read-only getters like button.form.
        try { if (k in el) { el[k] = v; } else { el.setAttribute(k, v); } }
        catch { el.setAttribute(k, v); }
      }
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false || kid === true) continue;
      if (typeof kid === 'string' || typeof kid === 'number' || typeof kid === 'bigint') {
        el.appendChild(document.createTextNode(String(kid)));
      } else if (kid instanceof Node) {
        el.appendChild(kid);
      }
      // other object types are ignored
    }
    return el;
  };
  const el = (html) => { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstChild; };

  function toast(msg, type) {
    let wrap = document.querySelector('.toast-wrap');
    if (!wrap) { wrap = h('div', { class: 'toast-wrap' }); document.body.appendChild(wrap); }
    const t = h('div', { class: 'toast ' + (type || '') }, msg);
    wrap.appendChild(t);
    setTimeout(() => { t.style.opacity = '0'; setTimeout(() => t.remove(), 300); }, 3600);
  }

  function modal(title, contentNode, footerNode) {
    const card = h('div', { class: 'card' });
    card.appendChild(h('h3', {}, title, h('button', { class: 'closex', on: { click: () => m.remove() } }, '×')));
    card.appendChild(contentNode);
    if (footerNode) card.appendChild(h('div', { class: 'row', style: 'margin-top:14px' }, footerNode));
    const m = h('div', { class: 'modal', on: { click: (e) => { if (e.target === m) m.remove(); } } }, card);
    document.body.appendChild(m);
    return m;
  }

  function confirmDialog(text, onYes) {
    const m = modal('Confirm', h('p', { style: 'margin:0' }, text), [
      h('button', { class: 'btn ghost', on: { click: () => m.remove() } }, 'Cancel'),
      h('button', { class: 'btn danger', on: { click: () => { onYes(); m.remove(); } } }, 'Confirm'),
    ]);
  }

  function setNav(active) {
    [...mainNav.querySelectorAll('a')].forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#/' + active));
  }

  // ---- Auth ----
  async function refreshUser() {
    try {
      const me = await API.me();
      state.user = me.user; state.csrf = me.csrf;
      state.github = me.github || state.github;
    } catch { state.user = null; }
    const authed = !!state.user;
    mainNav.hidden = !authed;
    loginBtn.hidden = authed;
    hamburger.hidden = !authed;
    const invitesNav = document.getElementById('invitesNav');
    if (invitesNav) invitesNav.hidden = !(authed && state.user && state.user.is_admin);
    if (footerStatus) footerStatus.textContent = state.github.mock ? 'local mock mode (no real GitHub)' : '';
  }

  async function ensureAuth() {
    if (!state.user) await refreshUser();
    if (!state.user) { location.hash = '#/login'; return false; }
    return true;
  }

  // ---- Router ----
  function route() {
    const hash = location.hash.replace(/^#\/?/, '') || '';
    const [path, queryStr] = hash.split('?');
    const parts = path.split('/').filter(Boolean);
    const query = Object.fromEntries(new URLSearchParams(queryStr || ''));
    mainNav.classList.remove('open');
    render(parts, query);
  }

  async function render(parts, query) {
    app.innerHTML = '';
    const page = parts[0] || '';
    try {
      if (!page) return viewLanding();
      if (page === 'login') return viewLogin(query);
      if (!(await ensureAuth())) return;
      if (page === 'dashboard') return viewDashboard();
      if (page === 'repos') return parts[1] ? viewRepo(parts[1], query) : viewRepos();
      if (page === 'shares') return viewShares();
      if (page === 'invites') return viewInvites();
      if (page === 'account') return viewAccount();
      app.appendChild(h('div', { class: 'empty' }, h('div', { class: 'big' }, '🧭'), 'Page not found'));
    } catch (e) {
      app.appendChild(h('div', { class: 'card' }, h('h2', {}, 'Error'), h('p', { class: 'muted' }, e.message || 'Something went wrong')));
      console.error(e);
    }
  }

  // ---- Landing ----
  function viewLanding() {
    setNav('');
    const features = [
      ['☁️', 'GitHub as storage', 'Mount any repo as a drive. Multi-repository, multi-account.'],
      ['⚡', 'Chunked uploads', 'Big files split into chunks with bounded concurrency.'],
      ['🔁', 'Resumable transfers', 'Interrupted? Resume where you left off — chunks are skipped.'],
      ['🧩', 'Auto reconstruction', 'Chunks reassemble into the original file on completion.'],
      ['🔗', 'Secure sharing', 'Private links with viewer, downloader, editor permissions.'],
      ['📱', 'Mobile-ready', 'Responsive UI that works on phone, tablet and desktop.'],
    ];
    const featGrid = h('div', { class: 'feature-grid' },
      ...features.map(f => h('div', { class: 'feature' }, h('div', { class: 'ic' }, f[0]), h('h3', {}, f[1]), h('p', {}, f[2]))));
    app.appendChild(h('section', { class: 'hero' },
      h('div', { class: 'logo' }, '☁'),
      h('h1', {}, 'Turn GitHub into ', h('b', { style: 'color:var(--brand)' }, 'cloud storage')),
      h('p', { class: 'lead' }, 'GitCloud stores your files in connected GitHub repositories with chunked, resumable uploads and secure, expiring share links.'),
      h('div', { class: 'row', style: 'justify-content:center' },
        h('a', { class: 'btn primary', href: state.user ? '#/dashboard' : '#/login' }, state.user ? 'Open dashboard' : 'Get started'),
        h('a', { class: 'btn', href: '#/repos' }, 'Browse repositories')),
      featGrid));
  }

  // ---- Login ----
  function viewLogin(query) {
    setNav('');
    const next = query.next || '/dashboard';
    const card = h('div', { class: 'card login-card' });
    card.appendChild(h('h1', { style: 'font-size:24px' }, 'Sign in to GitCloud'));

    const errors = {
      invite_required: 'An invite code is required to create an account.',
      invite_invalid: 'That invite code is invalid, used up, or disabled.',
      // OAuth failure codes from /auth/github/callback (distinguishable on purpose).
      oauth_code_missing: 'GitHub did not return an authorization code. Please start the login again.',
      oauth_state_missing: 'The login context cookie was lost before GitHub redirected back. Start the login again from this page (not from a saved/bookmarked callback URL), and make sure your browser allows cookies for this site.',
      oauth_context_invalid: 'The login attempt expired or the server login-context secret (SESSION_SECRET) changed. Please start the login again.',
      oauth_state_mismatch: 'OAuth state mismatch — the login did not start and end on the same server context. Please try logging in again.',
      oauth_client_id_missing: 'Login is not configured on this deployment: GITHUB_CLIENT_ID is missing. The operator must set it (wrangler.jsonc vars or dashboard variable) and redeploy.',
      oauth_client_secret_missing: 'Login is not configured on this deployment: GITHUB_CLIENT_SECRET is missing. The operator must set it as a Worker secret (npx wrangler secret put GITHUB_CLIENT_SECRET).',
      // Missing encryption secrets — fail-fast codes thrown by /auth/github before the OAuth redirect.
      SHARE_TOKEN_SECRET_missing: 'Login is not configured on this deployment: SHARE_TOKEN_SECRET is missing. The operator must set it as a Worker secret (npx wrangler secret put SHARE_TOKEN_SECRET, openssl rand -hex 32).',
      SESSION_SECRET_missing: 'Login is not configured on this deployment: SESSION_SECRET is missing. The operator must set it as a Worker secret (npx wrangler secret put SESSION_SECRET, openssl rand -hex 32).',
      oauth_callback_invalid: 'Login is misconfigured: GITHUB_CALLBACK_URL is not a valid callback URL ending in /auth/github/callback.',
      oauth_callback_mismatch: 'Login is misconfigured: GITHUB_CALLBACK_URL does not match the URL registered on the GitHub OAuth App / this deployment.',
      oauth_client_credentials_invalid: 'GitHub rejected the client credentials: GITHUB_CLIENT_SECRET does not match GITHUB_CLIENT_ID on this deployment. The operator must re-set the secret for the same OAuth App.',
      oauth_code_invalid: 'The GitHub authorization code was invalid, already used, or expired (codes live ~10 minutes). Please start the login again.',
      oauth_token_exchange_failed: 'GitHub did not return an access token. The operator should check the Worker logs for the sanitized failure and verify the OAuth App settings.',
      oauth_token_network_error: 'Could not reach GitHub during login. Check connectivity and try again in a moment.',
      oauth_profile_failed: 'GitHub accepted the login but the profile lookup failed. Please try again.',
    };
    if (query.error) {
      const base = errors[query.error] || ('Login failed (' + query.error + '). Please start the login again.');
      const msg = query.reason ? base + ' — ' + query.reason : base;
      card.appendChild(h('div', { class: 'alert err', style: 'margin-bottom:12px' }, msg));
    }

    // Invite code (required for non-admins). Carried through the OAuth round-trip.
    const inviteInput = h('input', { class: 'input', name: 'invite', placeholder: 'GC-XXXXXXXX', autocomplete: 'off' });
    const ghHref = () => {
      const code = inviteInput.value.trim();
      const params = new URLSearchParams({ next });
      if (code) params.set('invite', code);
      return `/auth/github?${params}`;
    };
    const ghBtn = h('a', { class: 'btn primary', style: 'width:100%;justify-content:center', href: ghHref() }, '⌥ Continue with GitHub');
    inviteInput.addEventListener('input', () => { ghBtn.href = ghHref(); });

    card.appendChild(h('label', {}, 'Invite code (required unless you are an admin)', inviteInput));
    card.appendChild(h('p', { class: 'muted', style: 'font-size:12px;margin:2px 0 12px' },
      'Sign-in is by GitHub OAuth. New accounts need a valid invite code; administrators configured by the operator are auto-approved.'));
    card.appendChild(ghBtn);
    app.appendChild(card);
  }

  // ---- Dashboard ----
  async function viewDashboard() {
    setNav('dashboard');
    const d = await API.dashboard();
    const u = d.usage;
    app.appendChild(h('div', {},
      h('div', { class: 'section-title' }, h('h2', {}, 'Dashboard'), h('a', { class: 'btn primary sm', href: '#/repos' }, '+ Repository')),
      h('div', { class: 'grid cols-4', style: 'margin-bottom:16px' },
        statTile('Used', fmt.bytes(u.used), `${fmt.bytes(u.free)} free of ${fmt.bytes(u.quota)}`),
        statTile('Repositories', d.counts.repos, `${d.counts.files} files · ${d.counts.folders} folders`),
        statTile('Shares', d.counts.shares, 'active links'),
        statTile('Plan', 'Free', `${Math.round(u.percent)}% used`)),
      h('div', { class: 'card', style: 'margin-bottom:16px' },
        h('div', { style: 'display:flex;justify-content:space-between;margin-bottom:8px' }, h('span', {}, 'Storage usage'), h('span', { class: 'muted' }, `${fmt.bytes(u.used)} / ${fmt.bytes(u.quota)}`)),
        h('div', { class: 'bar ' + (u.percent > 85 ? 'warn' : '') }, h('span', { style: `width:${Math.min(100, u.percent)}%` }))),
      h('div', { class: 'grid cols-2' },
        h('div', { class: 'card' }, h('h3', {}, 'Repositories'), repoTable(d.repos)),
        h('div', { class: 'card' }, h('h3', {}, 'Recent files'), recentTable(d.recent)))));
  }

  function statTile(label, value, sub) {
    return h('div', { class: 'stat' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), h('div', { class: 'sub' }, sub));
  }

  function repoTable(repos) {
    if (!repos.length) return h('div', { class: 'empty' }, 'No repositories yet.');
    const t = h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Provider'), h('th', {}, 'Files'), h('th', {}, 'Size'))),
      h('tbody', {}, ...repos.map(r => h('tr', { on: { click: () => location.hash = `#/repos/${r.id}` }, style: 'cursor:pointer' },
        h('td', {}, h('div', { class: 'name' }, h('span', { class: 'ficon' }, r.provider === 'github' ? '🐙' : '💾'), r.name)),
        h('td', {}, h('span', { class: 'badge ' + (r.provider === 'github' ? 'brand' : '') }, r.provider)),
        h('td', {}, String(r.fileCount)),
        h('td', {}, fmt.bytes(r.sizeBytes))))));
    return h('div', { class: 'table-wrap' }, t);
  }

  function recentTable(rows) {
    if (!rows.length) return h('div', { class: 'empty' }, 'No files yet.');
    const t = h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Repo'), h('th', {}, 'Size'), h('th', {}, 'When'))),
      h('tbody', {}, ...rows.map(r => h('tr', {},
        h('td', {}, h('div', { class: 'name' }, h('span', { class: 'ficon' }, fmt.icon(r.name)), r.name)),
        h('td', {}, r.repo_name),
        h('td', {}, fmt.bytes(r.size_bytes)),
        h('td', {}, fmt.rel(r.created_at))))));
    return h('div', { class: 'table-wrap' }, t);
  }

  // ---- Repositories ----
  async function viewRepos() {
    setNav('repos');
    const { repos } = await API.listRepos();
    app.appendChild(h('div', {},
      h('div', { class: 'section-title' }, h('h2', {}, 'Repositories'), h('button', { class: 'btn primary sm', on: { click: () => repoModal() } }, '+ New repository')),
      repos.length ? h('div', { class: 'table-wrap' },
        h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Provider'), h('th', {}, 'Branch'), h('th', {}, 'Files'), h('th', {}, 'Size'), h('th', {}, 'Status'))),
          h('tbody', {}, ...repos.map(r => h('tr', { style: 'cursor:pointer', on: { click: () => location.hash = `#/repos/${r.id}` } },
            h('td', {}, h('div', { class: 'name' }, h('span', { class: 'ficon' }, r.provider === 'github' ? '🐙' : '💾'), r.name, r.fullName ? h('span', { class: 'muted', style: 'font-weight:400' }, ' · ' + r.fullName) : '')),
            h('td', {}, h('span', { class: 'badge ' + (r.provider === 'github' ? 'brand' : '') }, r.provider)),
            h('td', {}, r.branch || '—'),
            h('td', {}, String(r.usage.fileCount)),
            h('td', {}, fmt.bytes(r.usage.bytes)),
            h('td', {}, h('span', { class: 'badge ' + (r.enabled ? 'ok' : 'err') }, r.enabled ? 'active' : 'disabled'))))))) :
        h('div', { class: 'card empty' }, h('div', { class: 'big' }, '📭'), 'No repositories yet. Create one to start storing files.')));
  }

  function repoModal() {
    const form = h('form', { class: 'form', on: { submit: async (e) => {
      e.preventDefault();
      const body = { name: form.name.value.trim(), provider: 'github', fullName: form.fullName.value.trim(), branch: form.branch.value.trim() || 'main', description: form.desc.value.trim() || undefined };
      try { await API.createRepo(body); m.remove(); toast('Repository created', 'ok'); route(); }
      catch (err) { toast(err.message, 'err'); }
    } } },
      h('label', {}, 'Repository name', h('input', { class: 'input', name: 'name', placeholder: 'my-drive', required: true })),
      h('label', {}, 'GitHub full name (owner/repo)', h('input', { class: 'input', name: 'fullName', placeholder: 'ada/my-drive', required: true })),
      h('label', {}, 'Branch', h('input', { class: 'input', name: 'branch', placeholder: 'main' })),
      h('label', {}, 'Description', h('input', { class: 'input', name: 'desc', placeholder: 'optional' })),
      h('p', { class: 'muted', style: 'font-size:12px' }, 'Connects a GitHub repository you own. Your GitHub account must be linked (Account → GitHub connection).'));
    const m = modal('New repository', form, [h('button', { class: 'btn primary', on: { click: () => form.requestSubmit() } }, 'Create')]);
    form.id = 'repoForm';
  }

  // ---- Repo detail / file browser ----
  let browser = {};
  async function viewRepo(repoId, query) {
    setNav('repos');
    const { repo } = await API.fetchRepo(repoId);
    browser = { repoId, folderId: query.folder ? parseInt(query.folder, 10) : null, folderPath: [] };
    const root = h('div', {});
    root.appendChild(h('div', { class: 'section-title' },
      h('h2', {}, h('span', { class: 'ficon', style: 'display:inline-grid;vertical-align:middle;margin-right:8px' }, repo.provider === 'github' ? '🐙' : '💾'), repo.name,
        h('span', { class: 'badge ' + (repo.provider === 'github' ? 'brand' : ''), style: 'margin-left:8px' }, repo.provider)),
      h('div', { class: 'row' },
        h('button', { class: 'btn sm danger', on: { click: () => confirmDialog('Delete this repository and all its files?', async () => {
          try { await API.deleteRepo(repoId); toast('Repository deleted', 'ok'); location.hash = '#/repos'; } catch (e) { toast(e.message, 'err'); }
        }) } }, 'Delete'))));
    const panel = h('div', { class: 'card' });
    panel.appendChild(h('div', { class: 'toolbar' },
      h('div', { class: 'breadcrumb', id: 'crumb' }, 'Loading…'),
      h('div', { class: 'spacer' }),
      h('input', { class: 'input', style: 'max-width:200px', placeholder: 'Search files…', on: { input: (e) => { browser.q = e.target.value; renderFiles(panel); } } }),
      h('button', { class: 'btn sm', on: { click: () => folderModal(repoId, browser.folderId) } }, '📁 New folder'),
      h('button', { class: 'btn primary sm', on: { click: () => document.getElementById('dropzoneInput').click() } }, '⬆ Upload')));
    panel.appendChild(dropzone(repoId, () => renderFiles(panel)));
    panel.appendChild(h('div', { id: 'fileList' }));
    root.appendChild(panel);
    app.appendChild(root);
    await loadFolder(panel);
  }

  API.fetchRepo = async (id) => { return { repo: (await API.listRepos()).repos.find(r => String(r.id) === String(id)) }; };

  async function loadFolder(panel) {
    const [folders, files] = await Promise.all([
      API.listFolders(browser.repoId, browser.folderId),
      browser.q ? API.listFiles(browser.repoId, null, browser.q) : API.listFiles(browser.repoId, browser.folderId),
    ]);
    browser.folders = folders.folders; browser.files = files.files;
    renderCrumb(); renderFiles(panel);
  }

  function renderCrumb() {
    const c = document.getElementById('crumb'); if (!c) return;
    c.innerHTML = '';
    c.appendChild(h('a', { href: `#/repos/${browser.repoId}`, on: { click: () => { browser.folderId = null; browser.q = ''; loadFolder(document.querySelector('.card')); } } }, 'root'));
    // Walk ancestors (we only show current level + parent for simplicity).
    c.appendChild(document.createTextNode(' / '));
    if (browser.folderId) c.appendChild(h('span', { class: 'muted' }, 'folder #' + browser.folderId));
  }

  function renderFiles(panel) {
    const list = panel.querySelector('#fileList'); if (!list) return;
    list.innerHTML = '';
    const folders = browser.folders || [];
    const files = browser.files || [];
    if (!folders.length && !files.length) {
      list.appendChild(h('div', { class: 'empty' }, h('div', { class: 'big' }, '📂'), 'This folder is empty. Upload files or create a folder.'));
      return;
    }
    const rows = [];
    for (const f of folders) rows.push(h('tr', { style: 'cursor:pointer', on: { click: () => { browser.folderId = f.id; browser.q = ''; loadFolder(panel); } } },
      h('td', {}, h('div', { class: 'name' }, h('span', { class: 'ficon' }, '📁'), f.name)),
      h('td', {}, h('span', { class: 'tag' }, 'folder')),
      h('td', {}, '—'),
      h('td', {}, fmt.rel(f.updatedAt)),
      h('td', {}, h('div', { class: 'row', style: 'justify-content:flex-end' },
        h('button', { class: 'btn sm', on: { click: (e) => { e.stopPropagation(); shareModal('folder', f.id, f.name); } } }, '🔗'),
        h('button', { class: 'btn sm danger', on: { click: (e) => { e.stopPropagation(); confirmDialog('Delete folder "' + f.name + '" and everything inside?', async () => { try { await API.deleteFolder(f.id); toast('Folder deleted', 'ok'); await loadFolder(panel); } catch (er) { toast(er.message, 'err'); } }); } } }, '🗑')))));
    for (const f of files) rows.push(h('tr', {},
      h('td', {}, h('div', { class: 'name' }, h('span', { class: 'ficon' }, fmt.icon(f.name, f.mimeType)), f.name)),
      h('td', {}, h('span', { class: 'badge' }, f.status === 'complete' ? 'ready' : f.status)),
      h('td', {}, fmt.bytes(f.size)),
      h('td', {}, fmt.rel(f.createdAt)),
      h('td', {}, h('div', { class: 'row', style: 'justify-content:flex-end' },
        h('button', { class: 'btn sm', on: { click: () => API.downloadFile(f.id) } }, '⬇'),
        h('button', { class: 'btn sm', on: { click: () => shareModal('file', f.id, f.name) } }, '🔗'),
        h('button', { class: 'btn sm', on: { click: () => renameModal(f) } }, '✎'),
        h('button', { class: 'btn sm danger', on: { click: () => confirmDialog('Delete "' + f.name + '"?', async () => { try { await API.deleteFile(f.id); toast('Deleted', 'ok'); await loadFolder(panel); } catch (er) { toast(er.message, 'err'); } }) } }, '🗑')))));
    list.appendChild(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Status'), h('th', {}, 'Size'), h('th', {}, 'Modified'), h('th', { style: 'text-align:right' }, 'Actions'))),
      h('tbody', {}, ...rows))));
  }

  function dropzone(repoId, onDone) {
    const dz = h('div', { class: 'dropzone', on: {
      dragover: (e) => { e.preventDefault(); dz.classList.add('drag'); },
      dragleave: () => dz.classList.remove('drag'),
      drop: (e) => { e.preventDefault(); dz.classList.remove('drag'); handleFiles(Array.from(e.dataTransfer.files), repoId, queueEl); },
      click: () => document.getElementById('dropzoneInput').click(),
    } }, h('div', {}, '⬆ Drop files here or click to upload'), h('div', { class: 'hint' }, 'Large files are split into chunks and uploaded with resume support.'));
    const input = h('input', { id: 'dropzoneInput', type: 'file', multiple: true, style: 'display:none', on: { change: (e) => { handleFiles(Array.from(e.target.files), repoId, queueEl); e.target.value = ''; } } });
    const queueEl = h('div', { class: 'queue' });
    const wrap = h('div', {}, dz, input, queueEl);

    function handleFiles(files, repoId, queueEl) {
      if (!files.length) return;
      files.forEach(file => {
        const item = h('div', { class: 'qitem' },
          h('div', { class: 'qtop' }, h('div', { class: 'qname' }, `${fmt.icon(file.name)} ${file.name}`), h('div', { class: 'muted' }, fmt.bytes(file.size))),
          h('div', { class: 'qmeta', id: 'qmeta' }, 'Queued…'),
          h('div', { class: 'bar' }, h('span', { style: 'width:0%' })));
        queueEl.appendChild(item);
        runUpload(file, item);
      });
    }

    async function runUpload(file, item) {
      const meta = item.querySelector('#qmeta') || item.querySelector('.qmeta');
      const bar = item.querySelector('.bar > span');
      try {
        await window.GC.uploader.upload(file, { repoId, folderId: browser.folderId }, (p) => {
          bar.style.width = p.percent + '%';
          if (p.status === 'uploading') meta.textContent = `Uploading ${p.received}/${p.total} chunks · ${p.percent}%`;
          else if (p.status === 'reconstructing') meta.textContent = 'Reconstructing file…';
          else if (p.status === 'done') { meta.textContent = 'Done · ' + fmt.bytes(file.size); meta.style.color = 'var(--ok)'; }
        });
        toast(`Uploaded ${file.name}`, 'ok');
        await loadFolder(document.querySelector('.card'));
      } catch (e) {
        meta.textContent = 'Failed: ' + e.message; meta.style.color = 'var(--err)';
        toast(`Failed: ${file.name} — ${e.message}`, 'err');
      }
    }
    return wrap;
  }

  function folderModal(repoId, parentId) {
    const form = h('form', { class: 'form', on: { submit: async (e) => {
      e.preventDefault();
      try { await API.createFolder(repoId, { name: form.name.value.trim(), parentId: parentId || null }); m.remove(); toast('Folder created', 'ok'); await loadFolder(document.querySelector('.card')); }
      catch (er) { toast(er.message, 'err'); }
    } } }, h('label', {}, 'Folder name', h('input', { class: 'input', name: 'name', required: true, autofocus: true })));
    const m = modal('New folder', form, [h('button', { class: 'btn primary', on: { click: () => form.requestSubmit() } }, 'Create')]);
    setTimeout(() => form.name.focus(), 50);
  }

  function renameModal(file) {
    const form = h('form', { class: 'form', on: { submit: async (e) => {
      e.preventDefault();
      try { await API.renameFile(file.id, { name: form.name.value.trim() }); m.remove(); toast('Renamed', 'ok'); await loadFolder(document.querySelector('.card')); }
      catch (er) { toast(er.message, 'err'); }
    } } }, h('label', {}, 'New name', h('input', { class: 'input', name: 'name', value: file.name, required: true })));
    const m = modal('Rename file', form, [h('button', { class: 'btn primary', on: { click: () => form.requestSubmit() } }, 'Save')]);
    setTimeout(() => form.name.focus(), 50);
  }

  function shareModal(kind, id, name) {
    const form = h('form', { class: 'form', on: { submit: async (e) => {
      e.preventDefault();
      const body = { kind, permission: form.perm.value, neverExpires: form.never.checked };
      if (kind === 'file') body.fileId = id; else body.folderId = id;
      if (form.ttl.value) body.ttlMs = parseInt(form.ttl.value, 10);
      if (form.pw.value) body.password = form.pw.value;
      if (form.note.value) body.note = form.note.value;
      try {
        const { share, url } = await API.createShare(body);
        m.remove();
        const full = location.origin + url;
        showShareLink(share, full, name);
        toast('Share link created', 'ok');
      } catch (er) { toast(er.message, 'err'); }
    } } },
      h('p', { class: 'muted', style: 'margin:0' }, `Sharing ${kind}: ${name}`),
      h('label', {}, 'Permission', h('select', { class: 'input', name: 'perm' },
        h('option', { value: 'viewer' }, 'Viewer (view only)'),
        h('option', { value: 'downloader' }, 'Downloader (view + download)'),
        h('option', { value: 'editor' }, 'Editor (view + download + upload to folder)'))),
      h('div', { class: 'row' },
        h('label', {}, 'Expires in', h('select', { class: 'input', name: 'ttl' },
          h('option', { value: '' }, 'Default (7 days)'),
          h('option', { value: '3600000' }, '1 hour'),
          h('option', { value: '86400000' }, '1 day'),
          h('option', { value: '604800000' }, '7 days'),
          h('option', { value: '2592000000' }, '30 days'))),
        h('label', {}, 'Never expires', h('input', { type: 'checkbox', name: 'never', style: 'width:auto;margin-top:14px' }))),
      h('label', {}, 'Password (optional)', h('input', { class: 'input', name: 'pw', type: 'password', placeholder: 'leave blank for none' })),
      h('label', {}, 'Note (optional)', h('input', { class: 'input', name: 'note', placeholder: 'for your reference' })),
    );
    const m = modal('Create share link', form, [h('button', { class: 'btn primary', on: { click: () => form.requestSubmit() } }, 'Create link')]);
  }

  function showShareLink(share, url, name) {
    const body = h('div', {},
      h('p', { class: 'muted' }, `Share link for "${name}"`),
      h('input', { class: 'input', value: url, readonly: true, on: { click: (e) => e.target.select() } }),
      h('div', { class: 'row', style: 'margin-top:10px' },
        h('button', { class: 'btn primary', on: { click: () => { navigator.clipboard.writeText(url); toast('Copied', 'ok'); } } }, 'Copy link'),
        h('a', { class: 'btn', href: url, target: '_blank' }, 'Open')));
    modal('Share link ready', body);
  }

  // ---- Shares management ----
  async function viewShares() {
    setNav('shares');
    const { shares } = await API.listShares();
    const titleRow = h('div', { class: 'section-title' }, h('h2', {}, 'Shares'), h('span', { class: 'muted' }, `${shares.length} links`));
    let body;
    if (shares.length) {
      const rows = shares.map(s => {
        const linkCell = h('td', {},
          h('a', { href: `${location.origin}/s/${s.token}`, target: '_blank' }, '/s/' + s.token.slice(0, 10) + '…'));
        if (s.note) linkCell.appendChild(h('div', { class: 'muted', style: 'font-size:12px' }, s.note));
        const actions = h('td', {}, h('div', { class: 'row', style: 'justify-content:flex-end' },
          h('button', { class: 'btn sm', on: { click: () => navigator.clipboard.writeText(`${location.origin}/s/${s.token}`).then(() => toast('Copied', 'ok')) } }, 'Copy'),
          h('button', { class: 'btn sm danger', on: { click: () => confirmDialog('Revoke this share link?', async () => { try { await API.revokeShare(s.id); toast('Revoked', 'ok'); route(); } catch (e) { toast(e.message, 'err'); } }) } }, 'Revoke')));
        return h('tr', {},
          linkCell,
          h('td', {}, s.kind),
          h('td', {}, h('span', { class: 'badge brand' }, s.permission)),
          h('td', {}, s.expiresAt ? fmt.date(s.expiresAt) : 'never'),
          h('td', {}, s.maxUses ? `${s.useCount}/${s.maxUses}` : String(s.useCount)),
          h('td', {}, h('span', { class: 'badge ' + (s.revoked ? 'err' : 'ok') }, s.revoked ? 'revoked' : 'active')),
          actions);
      });
      const table = h('table', {},
        h('thead', {}, h('tr', {},
          h('th', {}, 'Link'), h('th', {}, 'Kind'), h('th', {}, 'Permission'),
          h('th', {}, 'Expires'), h('th', {}, 'Uses'), h('th', {}, 'Status'), h('th', {}, 'Actions'))),
        h('tbody', {}, ...rows));
      body = h('div', { class: 'table-wrap' }, table);
    } else {
      body = h('div', { class: 'card empty' }, h('div', { class: 'big' }, '🔗'), 'No share links yet. Create one from any file or folder.');
    }
    app.appendChild(h('div', {}, titleRow, body));
  }

  // ---- Account ----
  async function viewAccount() {
    setNav('account');
    const acc = await API.account();
    const u = acc.user;
    app.appendChild(h('div', {},
      h('div', { class: 'section-title' }, h('h2', {}, 'Account')),
      h('div', { class: 'grid cols-2' },
        h('div', { class: 'card' },
          h('h3', {}, 'Profile'),
          h('div', { class: 'row', style: 'align-items:center;margin-bottom:10px' },
            h('div', { class: 'ficon', style: 'width:42px;height:42px;font-size:20px' }, u.avatar_url ? '🖼️' : (u.username.slice(0,1).toUpperCase())),
            h('div', {}, h('div', { style: 'font-weight:600' }, u.display_name || u.username), h('div', { class: 'muted', style: 'font-size:13px' }, '@' + u.username))),
          h('div', { class: 'muted', style: 'font-size:13px' }, `Member since ${fmt.date(u.created_at)}`),
          h('div', { class: 'muted', style: 'font-size:13px' }, u.email || 'No email on file')),
        h('div', { class: 'card' },
          h('h3', {}, 'Storage quota'),
          h('div', { style: 'display:flex;justify-content:space-between;margin-bottom:8px' }, h('span', {}, fmt.bytes(u.used_bytes || acc.quota.used)), h('span', { class: 'muted' }, 'of ' + fmt.bytes(u.quota_bytes || acc.quota.quota))),
          h('div', { class: 'bar' }, h('span', { style: `width:${Math.min(100, (u.used_bytes/(u.quota_bytes||1))*100)}%` })),
          h('p', { class: 'muted', style: 'font-size:13px;margin-top:8px' }, 'Quota applies to the total bytes you store across connected repositories. Files are chunked into Git blobs, so there is no per-file size cap — your quota is the limit (repo sizes are subject to GitHub limits).'))),
      h('div', { class: 'card', style: 'margin-top:16px' },
        h('h3', {}, 'GitHub connection'),
        acc.github.connected
          ? h('div', {}, h('span', { class: 'badge ok' }, 'Connected'), h('p', { class: 'muted', style: 'font-size:13px;margin-top:6px' }, 'Your GitHub account is linked. You can connect repositories under Repositories.'))
          : ghConnectForm())));
  }

  function ghConnectForm() {
    const form = h('form', { class: 'form', on: { submit: async (e) => {
      e.preventDefault();
      try { await API.githubConnect(form.token.value.trim()); toast('GitHub connected', 'ok'); route(); }
      catch (er) { toast(er.message, 'err'); }
    } } },
      h('p', { class: 'muted', style: 'margin:0;font-size:13px' }, 'Paste a GitHub personal access token (scope: repo) to link your account and connect repositories. For OAuth sign-in instead, sign out and use “Continue with GitHub”.'),
      h('label', {}, 'GitHub token', h('input', { class: 'input', name: 'token', type: 'password', placeholder: 'ghp_…', required: true })),
      h('button', { class: 'btn primary', type: 'submit' }, 'Connect GitHub'));
    return form;
  }

  // ---- Invites (admin) ----
  async function viewInvites() {
    setNav('invites');
    if (!(state.user && state.user.is_admin)) {
      app.appendChild(h('div', { class: 'card' }, h('h2', {}, 'Admin only'), h('p', { class: 'muted' }, 'You need administrator access to manage invites.')));
      return;
    }
    let invites = [];
    try { invites = (await API.listInvites()).invites || []; }
    catch (e) { toast(e.message, 'err'); }
    const titleRow = h('div', { class: 'section-title' }, h('h2', {}, 'Invites'), h('button', { class: 'btn primary sm', on: { click: () => inviteModal(() => route()) } }, '+ New invite'));
    let body;
    if (invites.length) {
      const rows = invites.map(i => h('tr', {},
        h('td', {}, h('code', {}, i.code)),
        h('td', {}, String(i.use_count + ' / ' + i.max_uses)),
        h('td', {}, i.note ? h('span', { class: 'muted' }, i.note) : '—'),
        h('td', {}, fmt.rel(i.created_at)),
        h('td', {}, h('span', { class: 'badge ' + (i.disabled ? 'err' : 'ok') }, i.disabled ? 'disabled' : 'active')),
        h('td', {}, h('div', { class: 'row', style: 'justify-content:flex-end' },
          h('button', { class: 'btn sm', on: { click: () => { navigator.clipboard.writeText(location.origin + '/#/login'); navigator.clipboard.writeText(i.code).then(() => toast('Code copied: ' + i.code, 'ok')); } } }, 'Copy'),
          i.disabled ? null : h('button', { class: 'btn sm danger', on: { click: () => confirmDialog('Disable invite ' + i.code + '?', async () => { try { await API.disableInvite(i.code); toast('Disabled', 'ok'); route(); } catch (e) { toast(e.message, 'err'); } }) } }, 'Disable')))));
      body = h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Code'), h('th', {}, 'Uses'), h('th', {}, 'Note'), h('th', {}, 'Created'), h('th', {}, 'Status'), h('th', {}, 'Actions'))),
        h('tbody', {}, ...rows)));
    } else {
      body = h('div', { class: 'card empty' }, h('div', { class: 'big' }, '✉'), 'No invite codes yet. Create one to let a new user register.');
    }
    app.appendChild(h('div', {}, titleRow, body));
  }

  function inviteModal(onDone) {
    const form = h('form', { class: 'form', on: { submit: async (e) => {
      e.preventDefault();
      try { const r = await API.createInvite({ maxUses: parseInt(form.maxUses.value, 10) || 1, note: form.note.value.trim() || null }); m.remove(); showInviteCode(r.invite); onDone && onDone(); }
      catch (er) { toast(er.message, 'err'); }
    } } },
      h('label', {}, 'Max uses', h('input', { class: 'input', name: 'maxUses', type: 'number', value: '1', min: '1', required: true })),
      h('label', {}, 'Note (optional)', h('input', { class: 'input', name: 'note', placeholder: 'e.g. for alice' })));
    const m = modal('New invite', form, [h('button', { class: 'btn primary', on: { click: () => form.requestSubmit() } }, 'Create')]);
  }

  function showInviteCode(inv) {
    const body = h('div', {},
      h('p', { class: 'muted' }, 'Share this code with the person you want to invite. They enter it on the sign-in page.'),
      h('input', { class: 'input', value: inv.code, readonly: true, on: { click: (e) => e.target.select() } }),
      h('div', { class: 'row', style: 'margin-top:10px' },
        h('button', { class: 'btn primary', on: { click: () => { navigator.clipboard.writeText(inv.code); toast('Copied', 'ok'); } } }, 'Copy code')));
    modal('Invite created', body);
  }

  // ---- Wire up ----
  logoutBtn.addEventListener('click', async () => {
    try { await API.logout(); } catch {}
    await refreshUser(); location.hash = '#/';
  });
  hamburger.addEventListener('click', () => mainNav.classList.toggle('open'));

  window.addEventListener('hashchange', route);
  (async () => {
    await refreshUser();
    route();
    API.health().then(h => { if (footerStatus && h && h.mock) footerStatus.textContent = 'local mock mode (no real GitHub)'; }).catch(() => {});
  })();
})();

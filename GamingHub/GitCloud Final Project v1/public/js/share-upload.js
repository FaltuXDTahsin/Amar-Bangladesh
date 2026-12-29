// Share landing upload widget (Round 006).
//
// Externalized from the worker-generated /s/:token HTML so that page can carry
// a Content-Security-Policy with `script-src 'self'` — no inline script. The
// share token is passed via the script tag's data-token attribute (set by the
// server); the fallback derives it from the /s/<token> path.
//
// Security notes:
// - All UI updates use textContent (no innerHTML), so server-provided file
//   names/errors are never parsed as HTML.
// - Requests are same-origin only; the token is URL-encoded into path segments.
(function () {
  var script = document.currentScript;
  var token = (script && script.dataset && script.dataset.token) ||
    (location.pathname.split('/')[2] || '');
  var input = document.getElementById('uf-file');
  var btn = document.getElementById('uf-go');
  var status = document.getElementById('uf-status');
  if (!input || !btn || !status || !token) return;

  function set(t) { status.textContent = t; }
  function api(method, path, body, headers) {
    return fetch(path, { method: method, headers: headers || {}, body: body }).then(async function (r) {
      var data = null; try { data = await r.json(); } catch (e) {}
      if (!r.ok) throw new Error((data && data.error) || ('HTTP ' + r.status));
      return data;
    });
  }

  btn.addEventListener('click', function () {
    var file = input.files && input.files[0];
    if (!file) { set('Choose a file first.'); return; }
    btn.disabled = true;
    var CHUNK = 4 * 1024 * 1024, total = Math.max(1, Math.ceil(file.size / CHUNK));
    var base = '/api/share/' + encodeURIComponent(token) + '/upload';
    api('POST', base + '/start',
        JSON.stringify({ name: file.name, size: file.size, mimeType: file.type || 'application/octet-stream', chunkSize: CHUNK }),
        { 'Content-Type': 'application/json' })
      .then(function (s) {
        var cs = s.chunkSize || CHUNK;
        var pending = [], i;
        for (i = 0; i < s.chunksTotal; i++) pending.push(i);
        return pending.reduce(function (p, idx) {
          return p.then(function () {
            set('Uploading chunk ' + (idx + 1) + '/' + s.chunksTotal + '…');
            return file.slice(idx * cs, Math.min(file.size, (idx + 1) * cs)).arrayBuffer()
              .then(function (buf) { return api('POST', base + '/' + encodeURIComponent(s.uploadId) + '/chunks/' + idx, buf, { 'Content-Type': 'application/octet-stream' }); });
          });
        }, Promise.resolve()).then(function () { return s; });
      })
      .then(function (s) { set('Finalizing…'); return api('POST', base + '/' + encodeURIComponent(s.uploadId) + '/complete'); })
      .then(function (done) { set('✅ Uploaded “' + done.file.name + '” (' + done.size + ' bytes).'); btn.disabled = false; })
      .catch(function (e) { set('❌ ' + e.message); btn.disabled = false; });
  });
})();

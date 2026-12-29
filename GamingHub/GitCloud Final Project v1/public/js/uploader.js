/* GitCloud chunked + resumable uploader.
 * Splits a File into chunks, starts a resumable session, uploads chunks with
 * bounded concurrency, resumes by skipping chunks the server already has,
 * and finalizes (reconstruction) when done. Reports progress via callback. */
(function () {
  'use strict';
  const { API } = window.GC;

  const DEFAULT_CHUNK = 4 * 1024 * 1024; // 4 MiB
  const CONCURRENCY = 3;

  function chunkFile(file, chunkSize) {
    const cs = Math.max(64 * 1024, chunkSize || DEFAULT_CHUNK);
    const total = Math.max(1, Math.ceil(file.size / cs));
    const chunks = [];
    for (let i = 0; i < total; i++) {
      const start = i * cs;
      const end = Math.min(file.size, start + cs);
      chunks.push({ index: i, start, end, size: end - start });
    }
    return { chunkSize: cs, chunks };
  }

  async function pool(items, n, worker) {
    let cursor = 0;
    const runners = [];
    const launch = async () => {
      while (cursor < items.length) {
        const item = items[cursor++];
        await worker(item);
      }
    };
    for (let i = 0; i < Math.min(n, items.length); i++) runners.push(launch());
    await Promise.all(runners);
  }

  /**
   * Upload one file to a repo/folder.
   * @param {File} file
   * @param {object} ctx { repoId, folderId }
   * @param {function} onProgress ({received, total, percent, status, file})
   * @returns {object} completed file result
   */
  async function upload(file, ctx, onProgress) {
    let { chunkSize, chunks } = chunkFile(file, ctx.chunkSize);
    const session = await API.startUpload(ctx.repoId, {
      name: file.name, size: file.size, mimeType: file.type || 'application/octet-stream',
      folderId: ctx.folderId || null, chunkSize,
    });
    // Round 003: the server may CLAMP the requested chunk size
    // ([64KB, MAX_CHUNK_SIZE]); it previously returned session.chunk_size but
    // the uploader kept slicing at its own value, so with a low operator cap
    // every chunk failed the exact-size contract (chunk_size_mismatch) and
    // the whole upload died after retries. Re-slice to the server's value.
    if (session.chunkSize && session.chunkSize !== chunkSize) {
      const re = chunkFile(file, session.chunkSize);
      chunkSize = re.chunkSize;
      chunks = re.chunks;
    }

    // Resume: ask which chunks already exist server-side.
    let receivedSet = new Set(session.received || []);
    try {
      const status = await API.uploadStatus(session.uploadId);
      receivedSet = new Set(status.received || []);
    } catch (e) { /* ignore, will re-upload */ }

    const onProgressCb = onProgress || (() => {});
    onProgressCb({ status: 'uploading', received: receivedSet.size, total: chunks.length, percent: chunks.length ? Math.round(receivedSet.size/chunks.length*100) : 0, file });

    const pending = chunks.filter(c => !receivedSet.has(c.index));
    let done = receivedSet.size;

    await pool(pending, ctx.concurrency || CONCURRENCY, async (c) => {
      const buf = await file.slice(c.start, c.end).arrayBuffer();
      // Retry each chunk a few times on transient errors.
      let lastErr;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          await API.putChunk(session.uploadId, c.index, new Uint8Array(buf));
          done++;
          onProgressCb({ status: 'uploading', received: done, total: chunks.length, percent: Math.round(done/chunks.length*100), file });
          return;
        } catch (e) { lastErr = e; await new Promise(r => setTimeout(r, 400 * (attempt + 1))); }
      }
      throw lastErr;
    });

    onProgressCb({ status: 'reconstructing', received: chunks.length, total: chunks.length, percent: 100, file });
    const result = await API.completeUpload(session.uploadId);
    onProgressCb({ status: 'done', received: chunks.length, total: chunks.length, percent: 100, file, result });
    return result;
  }

  window.GC = window.GC || {};
  window.GC.uploader = { upload, chunkFile, DEFAULT_CHUNK };
})();

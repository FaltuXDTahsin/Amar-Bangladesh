# FINAL_KNOWN_LIMITATIONS — GitCloud Beta v2 (honest disclosure, Round 7 v2.7.0)

No claim of "safe to deploy" is made. The items below are real, known
limitations or environment-bound verification gaps. Everything actionable in
this cycle was fixed (see FINAL_SECURITY_AUDIT.md and
SECURITY_AUDIT_HISTORY.md Rounds 4–6); what remains is either inherent to the
architecture or requires resources this environment intentionally does not
have.

## Verification gaps (environment / credentials)

1. **Live GitHub API unverified.** `tests/github.test.js` requires real
   credentials (`GITHUB_TEST_TOKEN` / `GITHUB_TEST_OWNER` /
   `GITHUB_TEST_REPO`) that are intentionally never requested. The real OAuth
   + Git Data code path is exercised against a local protocol emulator
   (`tests/github-wire.test.js`, 37 assertions) and the OAuth flow against an
   emulator (60 assertions), but not against `api.github.com` in this
   environment.
2. **Rate-limiting bindings untestable under Miniflare.** `AUTH_RATE` /
   `SHARE_RATE` Workers bindings cannot be executed locally. The
   highest-risk path (share password guessing) is protected by the D1-backed
   limiter, which IS tested, including 12-way concurrency.
3. **No production deployment attempted.** No Cloudflare resources were
   created, modified or deployed. Production multi-isolate D1 behavior is
   verified only under local Miniflare (8-way and mixed races), not under
   production load.

## Architecture / design

4. **Viewer shares are API-enforced only.** "Viewer" permission blocks
   downloads at the GitCloud API, but the underlying blobs live in the
   owner's GitHub repository; anyone with read access to that repository can
   read them independently. Inherent to GitHub-backed storage.
5. **Share links and seen cookies are bearer capabilities.** The link grants
   access to anyone who has it. `use_count` is counted once per signed
   `seen_<token>` cookie "browser session" (6 h). A recipient can share that
   cookie and collapse two humans into one counted use. Inherent to anonymous
   (pre-auth) sharing.
6. **An exhausted share remains usable by an existing signed-cookie holder
   until the 6 h seen cookie expires.** This is the intended "one use per
   browser" semantics (R4-1): the holder already consumed a counted use, so
   they are not a new recipient. New visitors, forged, garbage and tampered
   cookies are rejected. To revoke everyone, the owner must revoke the share
   (or wait out the cookie TTL).
7. **Password rotation invalidates access cookies but not seen cookies.**
   Changing a share password immediately invalidates previously issued access
   cookies (R4-4), but a browser holding a valid seen cookie can re-enter the
   NEW password on an exhausted share; it cannot retain access without
   knowing the new password once its access cookie expires. Full revocation
   remains "revoke the share".
8. **The password brute-force limiter is per share+IP with a 15-minute
   window.** An attacker with many egress IPs spreads attempts across windows;
   the optional Workers rate-limiting bindings are the recommended additional
   layer (and are untestable here, see #2).

## Upload / storage

9. **Files >32 MiB: whole-file SHA-256 is not recomputed server-side**
   (memory safety); integrity rests on per-chunk digests and the
   client-provided digest.
10. **Single-shot share upload buffers up to a 64 MiB default cap**
    (`MAX_SHARE_UPLOAD_BYTES` override) in Worker memory, enforced against the
    ACTUAL streamed body. Chunked endpoints are the supported path for large
    files and enforce `MAX_CHUNK_SIZE` per chunk plus an exact per-chunk size
    contract.
11. **Aborted/expired upload sessions:** DB rows and the chunk index are
    deleted (abort endpoints + opportunistic GC), but already-created GitHub
    chunk blobs of an abandoned upload are NOT reclaimed — they remain as
    unreferenced objects in the owner's repository until a future GC feature.
12. **Zero-byte files are supported end-to-end, but the single-shot share
    upload endpoint still rejects empty bodies by design** (use the chunked
    path); this asymmetry is intentional.
13. **Folder-parent cycles** are prevented by a bounded, fail-closed walk
    rather than a DB constraint; the TOCTOU window between cycle-check and
    write is narrowed, not eliminated (the cap converts a cycle from a hang
    into request failures).

## Frontend / runtime

14. **`SESSION_SECRET` is declared in examples but unused by the session
    store** (sessions are opaque random ids in D1) — reserved for future
    cryptographic binding.
15. **Mock mode requires explicit `NODE_ENV=development` AND
    `GITHUB_MOCK=1`.** A NODE_ENV-unset dev environment that previously used
    `GITHUB_MOCK=1` must set `NODE_ENV=development` (secure-by-default change;
    `.dev.vars.example` shows both vars). In production a stray
    `GITHUB_MOCK=1` is ignored and logged loudly; `/auth/test-login` is 404.
16. **Share landing page has no application-level rate limit** beyond the
    optional bindings; the password endpoint is protected by the D1 limiter
    (see #2/#8).

## Resolved in Round 6 (no longer a limitation)

- Worker-generated HTML now carries a Content-Security-Policy
  (`default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; ...`)
  and the share landing upload widget is an external static script
  (`/js/share-upload.js`). The previous "CSP coverage is split" limitation is
  closed for worker-generated pages; static assets keep their own stricter CSP
  from `public/_headers`. Inline `<style>` blocks remain on the small
  landing/password pages, hence `style-src 'unsafe-inline'` (no inline script
  remains).

## API contract notes from Rounds 5–6 (behavior changes, not limitations)

- All JSON endpoints reject bodies over 64 KiB with `413 body_too_large`
  (previously the body was buffered in full before parsing).
- Recipient folder rows (`GET /api/share/:token`, `/list`) now contain only
  `id` + `name`; the owner-internal `path`/`parentId` are no longer exposed
  to anonymous recipients. Owner folder endpoints are unchanged.
- The share landing page loads the editor upload widget from
  `/js/share-upload.js` with a `data-token` attribute instead of an inline
  script; the page now sends a CSP header.

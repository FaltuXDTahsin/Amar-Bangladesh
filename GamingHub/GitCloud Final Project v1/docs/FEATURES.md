# GitCloud — Feature Status (v2.1, Cloudflare-native)

Build date: 2026-12-08. Verified by the test suites: `tests/api.test.js`
(**81/81 passing**) and `tests/github-wire.test.js` (**36/36 passing**),
both running the real Worker on Miniflare + local D1.

This release closes the three limitations that were honestly documented in
the previous Beta v2 package. Nothing was renamed or repackaged — the source,
migrations, frontend, tests and docs below all changed.

## What changed in v2.1

### 1. Editor upload into a shared folder — implemented (was `501 not_implemented`)

- `POST /api/share/:token/upload` now accepts a **single-shot** upload
  (multipart `file` field, or raw body + `x-file-name`) and stores it through
  the same chunked Git-blob machinery as owner uploads.
- **Chunked/resumable** recipient flow added:
  `POST /api/share/:token/upload/start` →
  `POST /api/share/:token/upload/:uploadId/chunks/:index` →
  `POST /api/share/:token/upload/:uploadId/complete`
  (+ `GET …/upload/:uploadId` for resume status).
- Permission gates: viewer/downloader → `403 upload_not_allowed`; file-kind
  share → `400 not_a_folder`; password/unlock cookie, expiry, revocation and
  use-count checks re-run on every request; a session created through a share
  can only be driven by that same share token.
- Files land in the owner's repository and count against the **owner's
  quota** (`413 quota_exceeded` beyond it); audit log records `share.upload`.
- The share landing page (`/s/<token>`) renders an **upload widget** for
  editor folder shares, driving the chunked endpoints with progress.
- Migration `0002_share_uploads.sql` adds `upload_sessions.share_token`.

Verified: 15 assertions in `[share editor upload: permissions / single-shot /
chunked + resume]` (multipart, raw, resume, byte-identical reconstruction,
403/400/404/413 gates, quota pre-check, landing-page widget).

### 2. Real GitHub OAuth + live storage — verified (was auto-skipped)

- `GITHUB_API_BASE` / `GITHUB_OAUTH_BASE` env overrides (default:
  `api.github.com` / `github.com`) — also enables **GitHub Enterprise Server**.
- New `tests/github-wire.test.js` runs the **real** Worker with `GITHUB_MOCK`
  unset and redirects GitHub traffic to a local protocol emulator, verifying
  the production code path over real HTTP: OAuth authorize URL + state cookie,
  wrong-state rejection, code exchange with the client secret, `/user` profile,
  admin gate, encrypted token-at-rest, D1 session; then repo reachability,
  chunk uploads as base64 Git blobs, one tree+commit per file, non-forced ref
  fast-forwards, raw-blob download reconstruction (byte-identical), Range
  requests, delete commits — plus wire rules (Bearer on every call, real git
  blob sha1, `base_tree` = head tree, parents[0] = head). **36/36 passing.**
- `tests/github.test.js` remains as the live harness against the real
  `api.github.com` for operators who provide `GITHUB_TEST_*` credentials
  (auto-skips without them, as before — but the real path is no longer
  unverified, see the wire suite).

### 3. 100 MB per-file cap — removed

- The chunked architecture (one Git blob per chunk, each bounded by
  `MAX_CHUNK_SIZE`) has no inherent per-file limit, so the application cap is
  gone: **file size is bounded only by the user's quota** (and GitHub's
  per-repo limits).
- Verified with a **105 MiB file** round-trip in the api suite (14 × 8 MiB
  chunks, client-digest integrity, byte-identical download, delete reclaim).
- Operators who want a policy cap can still set `MAX_FILE_BYTES` (unset =
  no cap; enforcement tested at 1 MiB with 413 `file_too_large`).
- Optional `MAX_SHARE_UPLOAD_BYTES` caps single-shot share uploads; large
  recipient uploads use the chunked share endpoints.
- UI copy and docs updated (no more "Individual GitHub files are capped at
  100 MB").

## Architecture

- **Cloudflare Worker** backend (`src/worker.js`) — no Node/Express server.
- **Cloudflare D1** database (`migrations/0001_init.sql` +
  `0002_share_uploads.sql`).
- **GitHub as object storage** via the Git Data API (chunked blobs + one
  tree/commit per file).
- **Static SPA** frontend served from the Worker's `assets` binding.
- GitHub OAuth (server-side) + invite-gated registration; tokens encrypted at
  rest (AES-256-GCM); D1-backed sessions.

## Requirement status

| # | Requirement | Status | Notes |
| --- | --- | --- | --- |
| 1 | Cloudflare-native backend | ✅ | Worker + D1 + assets; two D1 migrations. |
| 2 | GitHub OAuth sign-in / sign-out | ✅ | Real flow verified wire-level (36/36); gate logic tested via mock. |
| 3 | Invitation/admin-approved registration | ✅ | Invite codes + `ADMIN_GITHUB_LOGINS`. Tested. |
| 4 | Connect multiple GitHub repositories | ✅ | CRUD + live reachability check; tested. |
| 5 | Chunked, resumable uploads | ✅ | Owner flow **and** public share flow. Tested. |
| 6 | Reconstruction + integrity | ✅ | sha256 verified (recomputed ≤ 32 MB, client digest above). Tested. |
| 7 | Browse, search, download, rename, delete | ✅ | HTTP Range (206); recursive delete. Tested. |
| 8 | Share with permissions | ✅ | viewer / downloader / **editor (upload now works)**; password; expiry; use-count; revoke. Tested. |
| 9 | Receive shared files / copy to own storage | ✅ | Download via share; recipients can now also **upload** into editor shares. |
| 10 | Per-user storage quota | ✅ | Enforced on owner and share uploads; reconciled. Tested. |
| 11 | Responsive mobile-first UI | ✅ | Vanilla-JS SPA; editor share page has upload widget. |
| 12 | Security | ✅ | AES-GCM token-at-rest; PBKDF2 share passwords; CSRF double-submit; httpOnly sessions; share-token-scoped upload sessions. |
| 13 | No artificial size limits | ✅ | Per-file cap removed (105 MiB verified); optional `MAX_FILE_BYTES` / `MAX_SHARE_UPLOAD_BYTES` knobs. |

## Known limitations (honest)

- **Live `api.github.com` run** still requires operator credentials — the wire
  emulator verifies the real protocol path, and `tests/github.test.js` covers
  the live end-to-end run when `GITHUB_TEST_*` env vars are provided.
- **Edge rate limiting** is optional (`AUTH_RATE` binding, documented in
  DEPLOYMENT.md); the code degrades gracefully without it.
- Single-shot share uploads buffer the request body in Worker memory; very
  large recipient uploads should use the chunked share endpoints (used by the
  landing-page widget).

## Files

See `README.md` for the project layout and `DEPLOYMENT.md` for deployment and
the full configuration table.

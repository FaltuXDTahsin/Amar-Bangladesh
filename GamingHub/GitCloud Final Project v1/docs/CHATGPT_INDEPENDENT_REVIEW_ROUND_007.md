# GitCloud Beta v2 — Audit Round 007 (clean cycle, v2.7.0)

Date: 2026-12-12
Base version: v2.7.0 (gitcloud-beta-v2-round-006.zip)
Deliverable: v2.7.0 (audit-only, gitcloud-beta-v2-round-007.zip)

## Context

Round 007 is the post-fix clean-audit cycle required by the Master Engineering
Directive's stop condition. Round 006 fixed the last clearly actionable
documented gap (the inline share-landing widget that blocked a CSP). This
round performed two independent audit sweeps over the v2.7.0 tree. **No new
actionable findings. No production code changed.** The full suite passes with
481 tests on a fresh local D1, and the final ZIP was re-verified from the
extracted tree.

## Sweep A — authorization / session / sharing

Re-read and re-checked against the actual source:

- `resolveShare()` validates only existence, revocation and expiry.
- `authorizeShare()` validates the signed `seen_<token>` cookie BEFORE the
  max-uses gate; a valid cookie retains access on an exhausted share; forged,
  garbage and tampered cookies fall through to the unchanged atomic
  conditional UPDATE and are rejected once `use_count >= max_uses`.
- `landing()` and `access()` enforce exhaustion only for visitors without a
  valid signed cookie; password re-entry remains possible for existing
  recipients; new visitors get 410 with no access cookie.
- Password-rotation MAC is bound to the current `password_hash`.
- The password brute-force limiter is one serialized reservation before
  PBKDF2 (no read-then-upsert race).
- The owner-private `note` is not serialized to recipients; recipient folder
  rows contain only `id` + `name`.
- Every recipient route (`meta`, `list`, `download`, single-shot upload,
  chunked upload start/status/chunk/complete/abort) was re-checked for
  consistent authorization; all call `authorizeShare()`/`editorContext()`.
- Session/CSRF/mock containment and owner IDOR scoping re-verified; no
  regression from Rounds 1–6.

## Sweep B — transport / serialization / frontend / build

- `request.json()` no longer appears anywhere in `src/`; all 11 JSON call
  sites use `readJsonCapped()` (64 KiB cap on ACTUAL streamed bytes).
- `/s/:token/access` body capped at 4 KiB; chunk and single-shot upload paths
  use `readBodyCapped`; no `request.arrayBuffer()` remains on a body path.
- Worker-generated responses carry the CSP; the share landing widget is the
  external static script `/js/share-upload.js` (served, same-origin `fetch`,
  `textContent` only, no `innerHTML` assignment); no bare inline `<script>`
  remains on the landing page; static assets keep their `_headers` CSP.
- SQL remains fully parameterized; LIKE patterns escaped with
  `ESCAPE '\'`; dynamic SQL limited to column whitelists.
- `package.json` and `package-lock.json` are both at 2.7.0; no new
  dependencies, migrations, routes or secrets were introduced in Round 6/7.
- No `eval`, `document.write`, `new Function` or string-timer sinks in `src/`
  or `public/`.

## Observation recorded as INFO (not actionable)

`public/js/app.js` contains an unused `el()` template helper and an unused
`html:` branch in the `h()` helper (both would assign `innerHTML` if ever
called). Grep confirms zero call sites and zero `html:` usages; no user data
reaches either path. Removing dead code is cosmetic, not a security fix; it is
recorded for transparency and left in place to keep this round code-free.

## Test verification (fresh local D1)

| Suite | Result |
|---|---|
| api.test.js | 81 / 0 |
| github-wire.test.js | 37 / 0 |
| oauth-flow.test.js | 60 / 0 |
| security-regressions.test.js | 49 / 0 |
| round2-security.test.js | 70 / 0 |
| round3-security.test.js | 68 / 0 |
| round4-security.test.js | 77 / 0 |
| round5-security.test.js | 18 / 0 |
| round6-security.test.js | 21 / 0 |
| **Total** | **481 passed / 0 failed** |

Working tree: 481/0. The final ZIP was extracted to a clean directory and the
same full suite was executed from the extracted tree with its own fresh local
D1: also 481/0. The live-GitHub suite auto-skips without credentials and is
never reported as passing.

## Stop-condition assessment

- Consecutive audit cycles: Round 006's post-fix verification and Round 007's
  two sweeps produced no new actionable findings.
- All executable tests pass: 481/0 (working tree and extracted ZIP).
- Final ZIP integrity verified (`unzip -t` no errors; SHA-256 recorded).
- Remaining limitations documented in FINAL_KNOWN_LIMITATIONS.md.
- Non-executable tests disclosed (`tests/github.test.js` needs live
  credentials; Workers rate-limiting bindings untestable under Miniflare;
  browser-level widget click testing not possible without a DOM).

## Deployment posture (honest)

NOT VERIFIED — MORE WORK REQUIRED before any production deployment claim:
- No live Cloudflare deployment was attempted (per directive).
- Live GitHub API path remains verified only against the local protocol
  emulator until `tests/github.test.js` is run with real credentials.
- Production multi-isolate D1 behavior remains verified only under local
  Miniflare.

# FINAL_SECURITY_AUDIT — GitCloud Beta v2 (Round 7, v2.7.0)

## Round 7 — clean audit cycle (no code change)

Round 007 is the post-fix clean-audit cycle. Two independent sweeps over the
v2.7.0 tree found no new actionable findings:

- **Sweep A (authorization/session/sharing)** — `resolveShare()` validates
  only existence/revocation/expiry; `authorizeShare()` validates the signed
  seen cookie before the max-uses gate; the atomic conditional UPDATE is
  unchanged; landing/access enforce exhaustion only for visitors without a
  valid signed cookie; password-rotation MAC is bound to the current
  `password_hash`; the password limiter is one serialized reservation before
  PBKDF2; note privacy and folder-row minimization are in place; every
  recipient route re-checked.
- **Sweep B (transport/serialization/frontend/build)** — no `request.json()`
  remains in `src/` (all 11 call sites use `readJsonCapped`, 64 KiB cap on
  actual streamed bytes); `/s/:token/access` capped at 4 KiB; upload paths
  use `readBodyCapped`; worker responses carry the CSP; the landing widget is
  the external static script `/js/share-upload.js` (no inline script, no
  `innerHTML` assignment); SQL is parameterized; dependencies/lockfile are
  consistent at 2.7.0.
- **INFO (not actionable)** — `public/js/app.js` has an unused `el()` helper
  and an unused `html:` branch in `h()` (both would assign `innerHTML` if ever
  called); zero call sites, zero `html:` usages, no data flow. Recorded for
  transparency; no code change in this round.

No production code changed in Round 007. The full suite passes with 481 tests
on a fresh local D1 (working tree and extracted final ZIP).

## Round 6 final-pass review (retained)

Round 006 continued the autonomous audit loop after Rounds 004–005 fixed the
reviewed max_uses regression and six follow-up findings. The Round 006 sweep
targeted the last clearly actionable documented gap in the same risk class
(worker-generated HTML without a CSP) and re-verified the Round 004/005 fixes.
One finding (R6-1 LOW) was fixed with regression coverage; the full suite
passes with 481 tests on a fresh local D1.

### R6-1 — inline share-landing widget blocked a CSP (LOW) — FIXED
- The share landing page embedded the editor upload widget as an inline
  `<script>`, so worker-generated HTML could not carry a CSP with
  `script-src 'self'` (it would have blocked the widget). Any future escaping
  regression on that page would have had no CSP backstop.
- Fix: the widget now lives in the static asset `public/js/share-upload.js`
  and is loaded via `<script src="/js/share-upload.js" data-token="…"
  defer></script>` (token server-set and HTML-escaped; `/s/<token>` path
  fallback in the script). Worker-generated responses now carry
  `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src
  'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none';
  form-action 'self'`. Static assets keep their own stricter CSP from
  `public/_headers`; no inline script remains.
- Verified: landing has no bare inline `<script>`; the external script is
  served and uses same-origin `fetch`/`textContent` (no `innerHTML`); CSP is
  present on landing, password, exhausted and worker JSON; the widget's
  endpoints still work end to end. `tests/api.test.js` updated to the new
  architecture (same capability, stronger implementation).

### Round 005 findings — FIXED (retained summary)
- **R5-1 MEDIUM** — every JSON endpoint used `request.json()` (full-body
  buffering); now `readJsonCapped()` enforces a 64 KiB cap on ACTUAL streamed
  bytes (`413 body_too_large`, `400 bad_body`), applied to all 11 call sites.
- **R5-2 LOW** — recipient folder rows exposed the owner-internal
  `path`/`parentId`; `rowFolder()` now returns only `id` + `name`.

### Round 004 findings — FIXED (retained summary)
- **R4-1 HIGH (reviewed)** — `resolveShare()` no longer rejects exhausted
  shares; `authorizeShare()` validates the signed seen cookie before the
  max-uses gate; landing/access made consistent; atomic UPDATE preserved.
- **R4-2 MEDIUM** — password brute-force limiter atomic under concurrency.
- **R4-3 LOW** — owner-private note not serialized to recipients.
- **R4-4 LOW** — password rotation invalidates access cookies.
- **R4-5 LOW** — public `/s/:token/access` body capped at 4 KiB.

### Re-verified in this pass (no regression)
- **Round 004 fixes intact**: `resolveShare()` no longer rejects exhausted
  shares; `authorizeShare()` validates the signed seen cookie before the
  max-uses gate; landing/access enforce exhaustion only for visitors without a
  valid signed cookie; the atomic conditional use-count UPDATE is unchanged;
  the password brute-force limiter reserves an attempt atomically before
  PBKDF2; the owner-private note is not serialized to recipients; password
  rotation invalidates access cookies; `/s/:token/access` is size-capped.
- **Round 002/003 fixes intact**: HMAC-signed token-bound seen cookie,
  `readBodyCapped` on chunk and single-shot uploads, exact per-chunk size
  contract, mock containment (`mockModeActive` requires explicit
  `NODE_ENV=development`), production `/auth/test-login` 404, CSRF exemption
  narrowing, error sanitization, cache-control no-store, atomic
  completion/quota reservation, depth-capped walks, HttpOnly share cookies,
  PBKDF2 + safeEqual password verification.
- IDOR/ownership scoping on owner queries; share upload sessions bound to
  `share_token`; password gate uniform across meta/list/download/upload.
- SQL remains fully parameterized; dynamic SQL limited to column whitelists.
- Server-rendered share HTML is fully escaped; the landing upload widget is
  an external static script using same-origin `fetch` and `textContent` only.
- Worker-generated responses now carry a CSP (`default-src 'none'; script-src
  'self'; style-src 'unsafe-inline'; ...`); no inline script remains on the
  landing/password pages; static assets keep their `_headers` CSP.
- `request.json()` no longer appears anywhere in `src/` (only in the
  `readJsonCapped` explanatory comment).

### Residual (documented in FINAL_KNOWN_LIMITATIONS.md)
- Live GitHub API path verified only against the local protocol emulator.
- Workers rate-limiting bindings untestable under Miniflare.
- Share seen cookies are bearer artifacts with a 6 h TTL; an exhausted share
  stays accessible to a cookie holder until the cookie expires (by design —
  that holder already consumed a counted use).
- Aborted-upload GitHub blobs are not reclaimed (documented limitation).

Verdict: no known unresolved Critical or High findings after Round 007. All
findings from Rounds 004–006 are fixed and regression-tested, and Round 007's
two post-fix sweeps found no new actionable issues. This is not a production
security certification: no live Cloudflare deployment was attempted and the
live GitHub path remains unverified without credentials.

---

## Round 4 final-pass review (retained for history)

Round 003 was NOT APPROVED: `resolveShare()` still rejected every exhausted
share before `authorizeShare()` could validate an existing legitimate signed
seen cookie. Round 004 fixed that in the production source, audited every
recipient route for consistent authorization, and swept the changed area for
similar weaknesses. Five findings were tracked (R4-1 HIGH reviewed regression;
R4-2 MEDIUM, R4-3/R4-4/R4-5 LOW) and all five were fixed with regression
coverage (77 new tests; full suite 442/0 on a fresh local D1).

- **R4-1 HIGH** — `resolveShare()` now validates only existence/revocation/
  expiry; `authorizeShare()` validates the signed seen cookie BEFORE the
  max-uses gate (valid cookie retains access on an exhausted share; forged/
  garbage/tampered cookies fall through to the atomic conditional UPDATE and
  are rejected once exhausted); landing/access made consistent.
- **R4-2 MEDIUM** — password brute-force limiter made atomic under
  concurrency (single serialized reservation before PBKDF2).
- **R4-3 LOW** — owner-private share note no longer serialized to recipients.
- **R4-4 LOW** — password rotation invalidates previously issued access
  cookies (MAC bound to the current password hash).
- **R4-5 LOW** — public `/s/:token/access` body capped at 4 KiB on actual
  streamed bytes.

Verdict at Round 4: no known unresolved Critical or High findings; not a
production security certification.

# GitCloud Beta v2 — Independent Review Response — Round 004 (v2.5.0)

Date: 2026-12-12
Base version reviewed: v2.4.0 (gitcloud-beta-v2-round-003.zip)
Deliverable: v2.5.0 (gitcloud-beta-v2-round-004.zip)

## Review verdict addressed

The Round 003 deliverable was **NOT APPROVED** by the independent review. The
reviewer's finding was precise and correct:

> In `src/lib/shares.js`, `resolveShare()` STILL contains
> `if (s.max_uses != null && s.use_count >= s.max_uses)` — this rejects every
> exhausted share before `authorizeShare()` can validate an existing legitimate
> signed seen cookie.

Round 002 had fixed the *forgeable* seen-cookie bypass, but that fix still
evaluated `max_uses` inside `resolveShare()`, which is the shared resolver for
the landing page, the password gate AND every content endpoint. Once
`use_count` reached `max_uses`, every route threw `share_exhausted` before the
signed-cookie check could run. A recipient who had legitimately consumed one
counted use — and therefore held the unforgeable `seen_<token>` HMAC cookie —
was locked out the moment the limit was reached. That is the exact regression
the reviewer identified, and it was confirmed against the v2.4.0 source before
any edit.

## Root cause

Authorization ordering, not cryptography:

1. `resolveShare()` enforced `use_count >= max_uses` unconditionally.
2. `authorizeShare()` (the only place that validates the signed seen cookie)
   calls `resolveShare()` first — so the cookie check was unreachable for any
   exhausted share.
3. `landing()` and `access()` also call `resolveShare()`, so the landing page
   and password re-entry were blocked too.

The signed-cookie validation itself was sound (HMAC-SHA256 over `seen:<token>`,
compared with `safeEqual`); the defect was that the blanket rejection ran first.

## Fix (production source — not tests)

`src/lib/shares.js`:

1. **`resolveShare()` no longer checks `max_uses`.** It validates share
   existence, revocation and expiry only — those must apply to every caller.
2. **`authorizeShare()` validates the signed seen cookie BEFORE the max-uses
   gate:**
   - password gate first (password-protected shares still require the access
     cookie);
   - `seenCookieValid()` on the presented `seen_<token>` cookie;
   - **valid signature → return the share** (retained access, even when
     `use_count >= max_uses`);
   - otherwise → the single conditional atomic UPDATE
     `UPDATE shares SET use_count = use_count + 1 WHERE id = ? AND
     (max_uses IS NULL OR use_count < max_uses)`; zero changed rows →
     structured `410 share_exhausted`. Forged, garbage and tampered cookies
     fail the signature check and are counted/rejected like any new visitor.
3. **`landing()`** enforces exhaustion only for visitors WITHOUT a valid signed
   seen cookie. Existing recipients keep their landing page; new visitors get a
   410 exhausted page.
4. **`access()`** (password form) admits only an existing signed-cookie
   recipient on an exhausted share — so the password can be re-entered when the
   access cookie expires. New visitors are rejected before password
   verification and before brute-force bookkeeping.
5. **`meta`, `list`, `download` and every editor-upload route** call
   `authorizeShare()` and therefore inherit identical semantics. No route
   retains a separate max-uses check (verified by grep: the only remaining
   `use_count` comparison in `src/` is the conditional UPDATE and
   `shareExhausted()` helper).

The atomic conditional UPDATE is unchanged from Round 002, so concurrent
first-time requests still cannot overshoot `max_uses`. Retained accesses never
increment `use_count`.

## Follow-up audit findings in the same cycle (all FIXED)

After fixing the reviewed regression, the changed area and its callers were
audited for similar authorization/concurrency weaknesses. Four additional
issues were found and fixed before packaging:

- **R4-2 (MEDIUM) — password brute-force limiter bypass under concurrency.**
  The Round 003 limiter read the attempt counter and only wrote it after PBKDF2
  verification, with a read-then-upsert pattern. N parallel guesses all
  observed `attempts=0`, each ran PBKDF2, and each upsert reset the row to
  `attempts=1` — the limiter never reached lockout under parallel load.
  Fixed with one serialized D1 statement
  (`INSERT ... ON CONFLICT ... DO UPDATE ... RETURNING attempts`) that reserves
  an attempt BEFORE PBKDF2; each concurrent caller receives its own attempt
  number and the 11th+ is refused before verification. Regression: 12
  concurrent wrong passwords → exactly 10× 401 + 2× 429, and the limiter
  stays locked afterwards (old code returned 12× 401 and reset the counter).
- **R4-3 (LOW) — owner-private share note leaked to recipients.** The
  owner's "for your reference" note was included in every share serialization,
  so a recipient could read it via `GET /api/share/:token` (the landing page's
  "Open" link exposes that JSON). Recipient serialization now omits `note`;
  owner endpoints opt in explicitly.
- **R4-4 (LOW) — password rotation did not invalidate access cookies.** The
  access-cookie MAC covered only the share token, so changing the password left
  previously issued 24 h cookies valid. The MAC is now bound to the current
  `password_hash` (PBKDF2's random salt makes every change a new MAC input).
- **R4-5 (LOW) — unbounded form body on the public password endpoint.**
  `request.formData()` buffered the full client body before any size check.
  The body is now read through `readBodyCapped` (4 KiB, enforced on ACTUAL
  streamed bytes) and parsed from that bounded buffer; oversized bodies get
  413 before parsing.

## Regression tests added (77 — `tests/round4-security.test.js`)

Worker-level against a fresh local D1 (mock GitHub, explicit development):

- **R4-A** exhausted share + existing valid signed cookie: download, meta and
  landing all retained; `use_count` stays 1 (the exact reviewed regression).
- **R4-B** new visitor after exhaustion: download/meta 410 `share_exhausted`,
  landing 410 page, `use_count` unchanged.
- **R4-C** forged plain `seen_<token>=1`, garbage value, tampered signature and
  cross-share cookie replay: all 410 after exhaustion; no recount.
- **R4-D** password-protected share after exhaustion: existing access+seen
  cookies retained; new visitor landing is the exhausted page (not the
  password form); the CORRECT password from a new visitor returns 410 and sets
  no access cookie; access cookie alone (no seen cookie) is rejected; a valid
  seen cookie can re-enter the password on an exhausted share.
- **R4-E** expiry beats a valid seen cookie (download 410 `share_expired`,
  landing reports `share_expired`).
- **R4-F** revocation beats a valid seen cookie (download 410 `share_revoked`,
  landing reports `share_revoked`).
- **R4-G** concurrency: 8 parallel first-time requests at `max_uses=1` →
  exactly 1 grant / 7× 410 and `use_count === 1`; then 4 signed-cookie
  requests retained alongside 4 new visitors rejected, still `use_count === 1`.
- **R4-H** folder-share list route: first access consumes the use, signed
  cookie retained, new visitor 410.
- **R4-I** editor upload route: signed-cookie recipient retains upload after
  exhaustion, new visitor 410, no recount.
- **R4-J** unlimited shares still grant without counting; `max_uses=0` grants
  nothing (landing + download 410).
- **R4-K** password limiter under 12-way concurrency: exactly 10 requests
  reach PBKDF2 (401), 2 are refused pre-PBKDF2 (429), and the limiter stays
  locked afterwards.
- **R4-L** owner-private note: returned by owner endpoints, omitted from
  recipient `GET /api/share/:token`.
- **R4-M** password rotation invalidates the old access cookie and the old
  password; the new password issues a fresh working cookie.
- **R4-N** `/s/:token/access` accepts a normal form body and rejects a 100 KiB
  body with 413 before parsing.
- Static source anchors also assert the structural fix (no `share_exhausted`
  in `resolveShare`, seen-cookie validation ordered before the conditional
  UPDATE, atomic UPDATE text unchanged) so a future refactor cannot silently
  reintroduce the blanket rejection.

## Full-suite verification

| Suite | Result |
|---|---|
| `tests/api.test.js` | 81 passed / 0 failed |
| `tests/github-wire.test.js` | 37 passed / 0 failed |
| `tests/oauth-flow.test.js` | 60 passed / 0 failed |
| `tests/security-regressions.test.js` | 49 passed / 0 failed |
| `tests/round2-security.test.js` | 70 passed / 0 failed |
| `tests/round3-security.test.js` | 68 passed / 0 failed |
| `tests/round4-security.test.js` (NEW) | 77 passed / 0 failed |
| **Total** | **442 passed / 0 failed** |

Executed with `rm -rf .wrangler/state && npm test` (fresh local D1, all three
migrations applied by the suites). No test was deleted or weakened; the
changes are the new suite and the five production-source fixes.

## Honest disclosure

- Executed and passed: 442 tests, fresh local D1.
- Skipped (unchanged): `tests/github.test.js` (live GitHub API; requires
  credentials that are intentionally never requested). It auto-skips with a
  printed reason.
- Not executable here: Workers Rate Limiting bindings under Miniflare; the
  share-password limiter that matters is D1-backed and IS tested.
- No deployment was attempted and no real Cloudflare resources were modified.

## Deployment posture (honest)

NOT VERIFIED — MORE WORK REQUIRED before any production deployment claim:
- No live Cloudflare deployment was attempted (per directive).
- Live GitHub API path remains verified only against the local protocol
  emulator until `tests/github.test.js` is run with real credentials.
- The audit loop continues (Round 005+); the deliverable above is a
  checkpoint, not a security certification.

# GitCloud Beta v2 — Independent Review Response — Round 003 (v2.4.0)

Date: 2026-12-11
Base version reviewed: v2.3.0 (gitcloud-beta-v2-round-002.zip)
Deliverable: v2.4.0 (gitcloud-beta-v2-round-003.zip)

## Context

Round 003 was executed as a continuous autonomous audit cycle per the Master
Engineering Directive. Round 002's three review findings (F1 max-uses bypass,
F2 production mock containment, F3 chunk size validation) were verified as
fixed in the v2.3.0 baseline (all 297 Round-1/2 tests re-run green before any
new work). This round then performed a full self-audit of the ENTIRE codebase
with three independent auditor sweeps covering:

1. Sessions, auth, CSRF, invites, OAuth configuration (+ pipeline/route
   cross-check).
2. Files, shares, repos, serialization, dashboard, DB schema.
3. Frontend (SPA/api/uploader), response/router plumbing, GitHub client,
   mock, wrangler config, dependencies.

Every reported finding was re-verified against the actual source before any
code was changed (no blind patching). 24 findings were tracked as R3-1..R3-24.

## Findings → Fixes (summary; full table in SECURITY_AUDIT_HISTORY.md)

| ID | Severity | One-line disposition |
|---|---|---|
| R3-1 | HIGH | /api/me no longer returns the encrypted GitHub token — explicit field allowlist |
| R3-2 | HIGH | Share chunk endpoint now streams through readBodyCapped (Round 2's fix had silently not landed on THIS endpoint) |
| R3-3 | MEDIUM | Only structured errors (.code) reach clients; raw D1/GitHub text → server-side log + generic internal_error |
| R3-4 | MEDIUM | safeNextPath rejects tab/VT/FF (WHATWG-stripped open-redirect bypass) |
| R3-5 | MEDIUM | is_admin re-derived on every login — demotion via ADMIN_GITHUB_LOGINS now takes effect |
| R3-6 | MEDIUM | cache-control: no-store on all Worker-generated responses |
| R3-7 | MEDIUM | Atomic completion claim (status column, migration 0003) + atomic quota reservation + failure rollback |
| R3-8 | MEDIUM | Descendant paths rewritten in the rename batch; ancestor walks depth-capped fail-closed |
| R3-9 | MEDIUM | D1-backed share password limiter (10 fails / 15 min per share+IP), independent of optional bindings |
| R3-10 | LOW | parseCookies survives malformed % cookies (no more 500 lockout) |
| R3-11 | LOW | Logout CSRF closed (exemption narrowed; SPA + tests updated to the same contract) |
| R3-12 | LOW | sh_/seen_ share cookies HttpOnly |
| R3-13 | LOW | MAX_FILE_BYTES enforced on share upload entry points |
| R3-14 | LOW | Invite codes 48 → 64 bits |
| R3-15 | MEDIUM→LOW | Health: booleans for everyone, fingerprinting strings admin-only |
| R3-16 | LOW | Uploader re-slices to the server-clamped chunkSize |
| R3-17 | LOW | github.js URI-encodes owner everywhere; dot-segments rejected |
| R3-18 | LOW | Zero-byte uploads complete (empty blob committed) |
| R3-19 | LOW | User file search escapes LIKE wildcards |
| R3-20 | LOW | Upload abort endpoints (owner + share) + expired-session GC |
| R3-21 | LOW | api.js URLSearchParams; _headers COOP/CORP, dead CSP grant removed |
| R3-23 | LOW | Structured 400 for NaN/negative maxUses/expiresAt |
| R3-24 | LOW | package-lock.json re-synced (2.0.0 drift → 2.4.0) |

Four items were deliberately deferred with written reasons (see the
"Deliberately NOT fixed" section of SECURITY_AUDIT_HISTORY.md): share-landing
CSP refactor (existing escaping verified; documented limitation), D1 CHECK
constraint table rebuilds (high-risk/low-reward vs. app-level validation),
use_count consumption semantics (fail-safe direction), github.js fetch
timeouts (network behavior change; Workers limits already bound hang risk).

## Regression-sweep performed after each fix

- Callers/dependencies of every modified function were inspected (e.g. the
  completion-claim change was checked against BOTH owner and share flows and
  against the putChunkCore size contract; the CSRF exemption change was
  propagated to the SPA client and all three test clients).
- Similar-pattern search: grep for `request.arrayBuffer()` (no remaining
  unbounded reads on chunk paths), blanket CSRF exemptions, `e.message`
  passthroughs into err(), unbounded `while (cur != null)` walks.
- Existing features re-verified: the FULL suite (365 tests) passed on a fresh
  local D1, including all 119 Round-1/2 security regressions.
- No tests were removed and no assertions were weakened; the only assertion
  changes were behavioral-contract updates (is_admin boolean normalization,
  anonymous health string withholding, logout CSRF header), each now
  asserting the STRONGER behavior.

## Honest test disclosure

- Executed and passed: 365 (6 suites), fresh local D1, `npm test` order.
- Skipped: tests/github.test.js (live GitHub API; needs real credentials the
  environment intentionally never requests). It auto-skips and says so.
- Not executable here: Workers Rate Limiting bindings under Miniflare
  (mitigated: the new D1 limiter for share passwords IS tested); black-box
  observation of memory-buffering timing (verified via unit tests + code
  inspection instead).
- No test results are fabricated. Counts above are the literal output of the
  suites.

## Verification performed on this round

1. Fresh local D1 (3 migrations applied incl. new 0003) + full suite →
   365/0.
2. Reused-D1 robustness pass → round3 suite 68/0.
3. ZIP integrity re-verification: unzip the shipped artifact to a clean
   directory and re-run the full suite FROM THE EXTRACTED TREE (see
   TEST_HISTORY.md Round 3 for the exact commands and the checksums file).
4. SHA-256 of the ZIP recorded in gitcloud-beta-v2-round-003-SHA256.txt.

## Deployment posture (honest)

NOT VERIFIED — MORE WORK REQUIRED before any production deployment claim:
- No live Cloudflare deployment was attempted (per directive).
- Live GitHub API path remains verified only against the local protocol
  emulator until tests/github.test.js is run with real credentials.
- Rate-limiting bindings (optional, now non-critical for share passwords)
  still need real-tenant verification if the operator chooses to add them.

## Next-round pointers

Highest-value remaining hardening candidates (all documented, none blocking):
1. Move the share-landing upload widget to a static asset and emit CSP on
   worker-generated HTML (closes known-limitation #7).
2. D1 schema CHECK constraints + files-table uniqueness via migration-based
   table rebuild.
3. github.js fetch timeouts + transient-5xx retry with orphaned-blob
   accounting.
